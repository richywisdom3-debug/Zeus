"""MCP stdio server exposing the dynamic ZEUS integration tool catalogue.

Implements JSON-RPC 2.0 over newline-delimited stdio (with optional
Content-Length framing for clients that use it). stdout carries protocol
messages only; logs go to stderr.
"""
from __future__ import annotations

import json
import logging
import sys
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import OPENCOMPUTER_TESTED, __version__
from .errors import BadRequest, IntegrationError, NotFound, PermissionDenied
from .util import json_safe, truncate_text, utcnow

LOG = logging.getLogger("zeus_integration.mcp")


class JSONRPCError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.data = data


class MCPServer:
    def __init__(self, runtime, *, role: str = "operator",
                 stdin=None, stdout=None):
        self.runtime = runtime
        self.role = "observer" if role == "observer" else "operator"
        self.stdin = stdin or getattr(sys.stdin, "buffer", sys.stdin)
        self.stdout = stdout or getattr(sys.stdout, "buffer", sys.stdout)

    # ---- framing ------------------------------------------------------
    def _write(self, payload: dict) -> None:
        raw = (json.dumps(json_safe(payload), ensure_ascii=False,
                          separators=(",", ":")) + "\n").encode("utf-8")
        stream = self.stdout
        if hasattr(stream, "buffer") and not hasattr(stream, "write"):
            stream = stream.buffer
        try:
            stream.write(raw)
        except TypeError:
            stream.write(raw.decode("utf-8"))
        flush = getattr(stream, "flush", None)
        if callable(flush):
            flush()

    def _read(self) -> Any:
        stream = self.stdin
        while True:
            line = stream.readline()
            if line in (b"", ""):
                return None
            if isinstance(line, str):
                line_bytes = line.encode("utf-8")
            else:
                line_bytes = line
            stripped = line_bytes.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                try:
                    length = int(stripped.split(b":", 1)[1].strip())
                except (ValueError, IndexError):
                    raise JSONRPCError(-32700, "invalid Content-Length header") from None
                while True:
                    header = stream.readline()
                    if header in (b"\r\n", b"\n", b"", "\r\n", "\n", ""):
                        break
                body = stream.read(length)
                if isinstance(body, str):
                    body = body.encode("utf-8")
                try:
                    return json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise JSONRPCError(-32700, f"parse error: {exc}") from None
            try:
                return json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise JSONRPCError(-32700, f"parse error: {exc}") from None

    # ---- lifecycle ----------------------------------------------------
    def run(self) -> int:
        while True:
            try:
                message = self._read()
            except JSONRPCError as exc:
                self._write(_error_response(None, exc.code, exc.message))
                continue
            if message is None:
                break
            response = self.handle(message)
            if response is not None:
                self._write(response)
        return 0

    def handle(self, message: Any) -> dict | None:
        if not isinstance(message, dict):
            return _error_response(None, -32600, "invalid request")
        request_id = message.get("id")
        is_notification = "id" not in message
        method = message.get("method")
        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _error_response(request_id, -32600, "invalid request: missing method")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, (dict, list)):
            if is_notification:
                return None
            return _error_response(request_id, -32602, "params must be object or array")
        try:
            result = self._dispatch(method, params, is_notification)
        except JSONRPCError as exc:
            if is_notification:
                return None
            return _error_response(request_id, exc.code, exc.message, exc.data)
        except Exception as exc:
            LOG.exception("MCP method %s failed", method)
            if is_notification:
                return None
            return _error_response(request_id, -32603,
                                   f"internal error: {type(exc).__name__}: {exc}")
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    # ---- dispatch -----------------------------------------------------
    def _dispatch(self, method: str, params: Any, notification: bool) -> Any:
        params = params if isinstance(params, dict) else {}
        if method == "initialize":
            requested = str(params.get("protocolVersion") or "2024-11-05")
            return {
                "protocolVersion": requested,
                "capabilities": {
                    "tools": {"listChanged": True},
                    "resources": {"subscribe": False, "listChanged": True},
                    "logging": {},
                },
                "serverInfo": {"name": "zeus-integration",
                               "version": __version__},
                "instructions": (
                    "ZEUS v9.3 external operator interface. Use tools/list and "
                    "resources/read for dynamic discovery; tools/call executes "
                    "authorized ZEUS capabilities/agents/native orchestration. "
                    "operation is authenticated by this local process/token policy. "
                    "OpenComputer compatibility has not been tested because "
                    "OpenComputer is not installed/connected."
                ),
            }
        if method in ("notifications/initialized", "initialized",
                      "notifications/cancelled", "notifications/progress",
                      "notifications/roots/list_changed"):
            return {}
        if method == "ping":
            return {}
        if method in ("logging/setLevel",):
            return {}
        if method == "tools/list":
            self.runtime.registry.refresh()
            tools = []
            for tool in self.runtime.registry.list_tools():
                tools.append({
                    "name": tool["name"],
                    "description": tool["description"],
                    "inputSchema": tool["input_schema"],
                    "annotations": {
                        "readOnlyHint": bool(tool.get("read_only")),
                        "destructiveHint": bool(tool.get("dangerous")),
                        "openWorldHint": tool.get("kind") in ("boundary", "agent", "provider"),
                    },
                    "_meta": {
                        "category": tool.get("category"),
                        "categories": tool.get("categories"),
                        "kind": tool.get("kind"),
                        "source_module": tool.get("source_module"),
                        "requires_human": tool.get("requires_human"),
                        "mutating": tool.get("mutating"),
                    },
                })
            return {"tools": tools}
        if method == "tools/call":
            name = str(params.get("name") or "").strip()
            if not name:
                raise JSONRPCError(-32602, "tool name is required")
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                raise JSONRPCError(-32602, "arguments must be an object")
            spec = self.runtime.registry.resolve(name)
            if spec is None:
                raise JSONRPCError(-32602, f"unknown tool: {name}")
            try:
                result = self.runtime.call_tool(
                    spec.name, arguments, role=self.role,
                    actor=self.runtime.actor_for_role(self.role))
            except NotFound as exc:
                raise JSONRPCError(-32602, str(exc)) from None
            except IntegrationError as exc:
                error_payload = exc.as_dict()
                return {
                    "content": [{"type": "text",
                                 "text": json.dumps(error_payload, sort_keys=True)}],
                    "structuredContent": error_payload,
                    "isError": True,
                }
            except Exception as exc:
                error_payload = {"ok": False, "error": {
                    "code": "TOOL_ERROR",
                    "message": f"{type(exc).__name__}: {exc}"}}
                return {
                    "content": [{"type": "text",
                                 "text": json.dumps(error_payload, sort_keys=True)}],
                    "structuredContent": error_payload,
                    "isError": True,
                }
            content_text = json.dumps(json_safe(result), ensure_ascii=False,
                                      sort_keys=True)
            structured = result if isinstance(result, dict) else {"result": result}
            return {
                "content": [{"type": "text", "text": content_text}],
                "structuredContent": structured,
                "isError": False,
            }
        if method == "resources/list":
            return {"resources": self._resources_list()}
        if method == "resources/templates/list":
            return {"resourceTemplates": [
                {"uriTemplate": "zeus://tasks/{task_id}", "name": "Task status",
                 "description": "Status snapshot for one integration task",
                 "mimeType": "application/json"},
                {"uriTemplate": "zeus://tasks/{task_id}/result", "name": "Task result",
                 "description": "Full task result with steps and findings",
                 "mimeType": "application/json"},
                {"uriTemplate": "zeus://tasks/{task_id}/report", "name": "Task report",
                 "description": "Task report; append ?format=json|markdown|html",
                 "mimeType": "text/markdown"},
                {"uriTemplate": "zeus://tasks/{task_id}/logs", "name": "Task logs",
                 "description": "Task execution logs",
                 "mimeType": "application/json"},
            ]}
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if not uri:
                raise JSONRPCError(-32602, "uri is required")
            return self._resources_read(uri)
        if method == "prompts/list":
            return {"prompts": []}
        if method in ("completion/complete",):
            return {"completion": {"values": [], "total": 0, "hasMore": False}}
        raise JSONRPCError(-32601, f"method not found: {method}")

    # ---- resources ----------------------------------------------------
    def _resources_list(self) -> list[dict]:
        resources = [
            {"uri": "zeus://status", "name": "Integration status",
             "description": "Platform/integration status summary",
             "mimeType": "application/json"},
            {"uri": "zeus://discovery", "name": "Dynamic discovery",
             "description": "Live capabilities, agents, modules, tools and domains",
             "mimeType": "application/json"},
            {"uri": "zeus://tools", "name": "Tool catalogue",
             "description": "All dynamically discovered tools",
             "mimeType": "application/json"},
            {"uri": "zeus://tasks", "name": "Task list",
             "description": "Recent integration tasks",
             "mimeType": "application/json"},
            {"uri": "zeus://providers", "name": "Providers",
             "description": "Model provider profiles, selection and health",
             "mimeType": "application/json"},
            {"uri": "zeus://models", "name": "Models",
             "description": "Discovered models across configured providers",
             "mimeType": "application/json"},
        ]
        if getattr(self.runtime, "tasks", None) is not None:
            try:
                for task in self.runtime.tasks.list(limit=10):
                    resources.append({
                        "uri": f"zeus://tasks/{task['id']}",
                        "name": f"Task {task['id']} status",
                        "description": truncate_text(task.get("goal", ""), 120),
                        "mimeType": "application/json"})
            except Exception:
                pass
        return resources

    def _resources_read(self, uri: str) -> dict:
        parsed = urlparse(uri)
        if parsed.scheme != "zeus":
            raise JSONRPCError(-32002, f"resource not found: {uri}")
        path = (parsed.netloc + parsed.path).strip("/")
        query = {key: values[-1] if values else ""
                 for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        mime = "application/json"
        payload: Any
        if path == "status":
            payload = self.runtime.status()
        elif path == "discovery":
            payload = self.runtime.discover(refresh=False)
        elif path == "tools":
            self.runtime.registry.refresh()
            payload = {"tools": self.runtime.registry.list_tools()}
        elif path == "tasks":
            payload = {"tasks": self.runtime.tasks.list(limit=50)
                       if self.runtime.tasks else []}
        elif path == "providers":
            payload = self.runtime.providers.status()
        elif path == "models":
            payload = self.runtime.providers.list_models(
                refresh=False, ctx=getattr(self.runtime, "ctx", None))
        elif path.startswith("tasks/"):
            parts = path.split("/")
            if self.runtime.tasks is None:
                raise JSONRPCError(-32002, "task engine is not enabled")
            task_id = parts[1] if len(parts) > 1 else ""
            action = parts[2] if len(parts) > 2 else ""
            try:
                if not action:
                    payload = self.runtime.tasks.status(task_id)
                elif action == "result":
                    payload = self.runtime.tasks.result(task_id)
                elif action == "report":
                    fmt = query.get("format", "markdown").lower()
                    report = self.runtime.tasks.report(task_id, fmt=fmt)
                    payload = report
                    if fmt in ("markdown", "md"):
                        mime = "text/markdown"
                    elif fmt == "html":
                        mime = "text/html"
                elif action == "logs":
                    payload = self.runtime.tasks.logs(
                        task_id, limit=int(query.get("limit", 500) or 500),
                        since_id=int(query.get("since_id", 0) or 0))
                else:
                    raise JSONRPCError(-32002, f"resource not found: {uri}")
            except NotFound as exc:
                raise JSONRPCError(-32002, f"resource not found: {exc}") from None
        else:
            raise JSONRPCError(-32002, f"resource not found: {uri}")
        if mime != "application/json":
            text = payload.get("content", "") if isinstance(payload, dict) else str(payload)
        else:
            text = json.dumps(json_safe(payload), ensure_ascii=False, indent=2,
                              sort_keys=True)
        return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}


def _error_response(request_id: Any, code: int, message: str,
                    data: Any = None) -> dict:
    error: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        error["data"] = json_safe(data)
    return {"jsonrpc": "2.0", "id": request_id, "error": error}
