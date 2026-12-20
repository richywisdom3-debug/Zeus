"""Authenticated local HTTP API for the ZEUS integration layer.

Endpoints cover discovery, tool calls, task orchestration/monitoring/cancel,
results/reports/logs, provider selection/discovery and an optional
OpenAI-compatible model gateway for OpenComputer-style clients.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import __version__
from .discovery import describe_agents, describe_boundary, scan_modules
from .errors import (AuthenticationError, BadRequest, IntegrationError,
                     NotFound, PermissionDenied, ToolError)
from .native import _agents_list, _modules_list, discover_capabilities
from .util import json_safe, redact, utcnow

LOG = logging.getLogger("zeus_integration.http")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ZeusIntegration/" + __version__

    @property
    def runtime(self):
        return self.server.runtime  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        LOG.debug("%s - %s", self.address_string(), fmt % args)

    # ---- response helpers --------------------------------------------
    def _send(self, status: int, payload: Any) -> None:
        payload = json_safe(payload)
        if isinstance(payload, dict) and "ok" not in payload \
                and not self.path.startswith("/v1/"):
            payload["ok"] = True
        body = json.dumps(payload, ensure_ascii=False,
                          sort_keys=True).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json(self) -> dict:
        limit = int(self.runtime.config.get("server.max_body_bytes", 2 * 1024 * 1024)
                    or 2 * 1024 * 1024)
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return {}
        try:
            length = int(raw_length)
        except ValueError:
            raise BadRequest("invalid Content-Length") from None
        if length < 0 or length > limit:
            raise IntegrationError("request body too large", status=413,
                                   code="BODY_TOO_LARGE")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise BadRequest(f"invalid JSON body: {exc}") from None
        if not isinstance(payload, dict):
            raise BadRequest("JSON body must be an object")
        return payload

    def _auth(self, *, require_role: str | None = None) -> dict:
        record = self.runtime.auth.authenticate_bearer(
            self.headers.get("Authorization", ""))
        if require_role and record.get("role") != require_role:
            raise PermissionDenied(
                f"role {require_role} required for this endpoint")
        return record

    def _query(self) -> dict[str, str]:
        parsed = urlparse(self.path)
        raw = parse_qs(parsed.query, keep_blank_values=True)
        return {key: values[-1] if values else "" for key, values in raw.items()}

    def _route(self) -> tuple[str, str]:
        parsed = urlparse(self.path)
        path = unquote(parsed.path or "/")
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        return path, parsed.query

    def _tool(self, role: str, name: str, arguments: dict | None = None) -> Any:
        # Local-human attestation: set only by the operator's own UI
        # (OpenComputer) after a physical approval-button click. Honored
        # solely for gating.review.decide, and only for the operator role.
        human_attested = (
            role == "operator"
            and name == "gating.review.decide"
            and (self.headers.get("X-Zeus-Human-Approval") or "").strip() == "local-ui"
        )
        return self.runtime.call_tool(
            name, arguments or {}, role=role,
            actor=self.runtime.actor_for_role(role),
            human_attested=human_attested)

    # ---- verbs --------------------------------------------------------
    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_HEAD(self) -> None:
        self._dispatch("GET")

    def do_PUT(self) -> None:
        self._send(405, {"ok": False, "error": {"code": "METHOD_NOT_ALLOWED",
                                                "message": "method not allowed"}})

    def do_DELETE(self) -> None:
        self.do_PUT()

    def _dispatch(self, method: str) -> None:
        started = time.perf_counter()
        path, _raw_query = self._route()
        status = 200
        try:
            payload = self._handle(method, path)
            if isinstance(payload, tuple) and len(payload) == 2:
                status, payload = payload
            self._send(status, payload)
        except IntegrationError as exc:
            status = exc.status
            self._send(status, exc.as_dict())
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:
            status = 500
            LOG.exception("unhandled integration API error")
            self._send(500, {"ok": False, "error": {
                "code": "INTERNAL_ERROR",
                "message": f"{type(exc).__name__}: {exc}"}})
        finally:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            LOG.info("%s %s -> %s (%.2fms)", method, path, status, elapsed)

    # ---- route dispatch ----------------------------------------------
    def _handle(self, method: str, path: str) -> Any:
        if path == "/health" and method == "GET":
            return {
                "ok": True,
                "service": "zeus-integration",
                "version": __version__,
                "ready": self.runtime.ctx is not None,
                "opencomputer_tested": False,
                "ts": utcnow(),
            }
        query = self._query()
        # Everything else requires a bearer token.
        auth = self._auth()
        role = str(auth.get("role") or "operator")

        if path == "/api/v1/status" and method == "GET":
            return self.runtime.status()
        if path == "/api/v1/discover" and method == "GET":
            return self.runtime.discover(
                query=query.get("query", ""),
                refresh=query.get("refresh", "1").lower() not in ("0", "false", "no"))
        if path == "/api/v1/capabilities" and method == "GET":
            return discover_capabilities(self.runtime)
        if path in ("/api/v1/agents", "/api/v1/agents/list") and method == "GET":
            return _agents_list(self.runtime)
        if path.startswith("/api/v1/agents/") and method == "GET":
            name = path.split("/api/v1/agents/", 1)[1]
            return self._tool(role, "zeus.agents.describe", {"agent": name})
        if path in ("/api/v1/modules", "/api/v1/modules/list") and method == "GET":
            args = {key: query.get(key, "") for key in
                    ("category", "kind", "query") if query.get(key)}
            if query.get("refresh"):
                args["refresh"] = query["refresh"].lower() in ("1", "true", "yes")
            return self._tool(role, "zeus.modules.list", args)
        if path == "/api/v1/modules/describe" and method == "GET":
            args = {}
            if query.get("path"):
                args["path"] = query["path"]
            if query.get("name"):
                args["name"] = query["name"]
            return self._tool(role, "zeus.modules.describe", args)
        if path.startswith("/api/v1/modules/") and method == "GET":
            name = path.split("/api/v1/modules/", 1)[1]
            return self._tool(role, "zeus.modules.describe", {"name": name})

        # ---- dynamic tools -------------------------------------------
        if path == "/api/v1/tools" and method == "GET":
            if query.get("refresh", "1").lower() not in ("0", "false", "no"):
                self.runtime.registry.refresh()
            tools = self.runtime.registry.list_tools(
                category=query.get("category", ""),
                kind=query.get("kind", ""),
                query=query.get("query", ""))
            return {"tools": tools, "count": len(tools),
                    "categories": sorted({cat for tool in tools
                                          for cat in tool.get("categories", [])})}
        if path == "/api/v1/tools/describe" and method == "GET":
            name = query.get("name") or query.get("tool") or ""
            described = self.runtime.registry.describe_tool(name)
            if described is None:
                raise NotFound(f"unknown tool: {name}")
            return described
        if path.startswith("/api/v1/tools/") and method == "GET":
            name = path.split("/api/v1/tools/", 1)[1]
            described = self.runtime.registry.describe_tool(name)
            if described is None:
                raise NotFound(f"unknown tool: {name}")
            return described
        if path == "/api/v1/tools/call" and method == "POST":
            body = self._read_json()
            name = str(body.get("tool") or body.get("name") or "").strip()
            if not name:
                raise BadRequest("tool/name is required")
            arguments = body.get("arguments", body.get("args", {}))
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                raise BadRequest("arguments must be an object")
            result = self._tool(role, name, arguments)
            spec = self.runtime.registry.resolve(name)
            return {"ok": True, "tool": spec.name if spec else name,
                    "result": result}

        # ---- tasks / orchestration -----------------------------------
        if path in ("/api/v1/tasks", "/api/v1/orchestrate") and method == "POST":
            body = self._read_json()
            tool = "zeus.orchestrate" if path.endswith("/orchestrate") else "zeus.task.submit"
            return self._tool(role, tool, body)
        if path == "/api/v1/tasks" and method == "GET":
            return self._tool(role, "zeus.task.list", {
                "limit": query.get("limit", 50),
                "status": query.get("status", ""),
            })
        if path == "/api/v1/tasks/plan" and method == "POST":
            body = self._read_json()
            return self._tool(role, "zeus.task.plan", body)
        if path == "/api/v1/tasks/plan" and method == "GET":
            if not query.get("goal"):
                raise BadRequest("goal is required")
            return self._tool(role, "zeus.task.plan",
                              {"goal": query["goal"]})
        if path.startswith("/api/v1/tasks/"):
            rest = path[len("/api/v1/tasks/"):]
            parts = rest.split("/")
            task_id = parts[0]
            action = parts[1] if len(parts) > 1 else ""
            if not task_id:
                raise NotFound("task id missing")
            if action == "" and method == "GET":
                return self._tool(role, "zeus.task.status", {"task_id": task_id})
            if action in ("result", "results") and method == "GET":
                return self._tool(role, "zeus.task.result", {"task_id": task_id})
            if action == "report" and method == "GET":
                return self._tool(role, "zeus.task.report", {
                    "task_id": task_id, "format": query.get("format", "json")})
            if action == "logs" and method == "GET":
                return self._tool(role, "zeus.task.logs", {
                    "task_id": task_id,
                    "limit": query.get("limit", 500),
                    "since_id": query.get("since_id", 0)})
            if action == "status" and method == "GET":
                return self._tool(role, "zeus.task.status", {"task_id": task_id})
            if action == "cancel" and method == "POST":
                body = self._read_json()
                return self._tool(role, "zeus.task.cancel", {
                    "task_id": task_id, "reason": body.get("reason", "cancelled")})
            if action in ("reassess", "reassess/") and method == "POST":
                body = self._read_json()
                body["task_id"] = task_id
                return self._tool(role, "zeus.task.reassess", body)
            raise NotFound(f"unknown task endpoint: {path}")

        # Flat convenience aliases for result/report/logs/cancel/reassess.
        for prefix, tool_suffix, methods in (
                ("/api/v1/results/", "zeus.task.result", ("GET",)),
                ("/api/v1/report/", "zeus.task.report", ("GET",)),
                ("/api/v1/logs/", "zeus.task.logs", ("GET",)),
                ("/api/v1/cancel/", "zeus.task.cancel", ("POST",)),
                ("/api/v1/reassess/", "zeus.task.reassess", ("POST",))):
            if path.startswith(prefix) and method in methods:
                task_id = path[len(prefix):]
                if not task_id or "/" in task_id:
                    raise NotFound("task id missing")
                if tool_suffix == "zeus.task.report":
                    return self._tool(role, tool_suffix, {
                        "task_id": task_id, "format": query.get("format", "json")})
                if tool_suffix == "zeus.task.logs":
                    return self._tool(role, tool_suffix, {
                        "task_id": task_id,
                        "limit": query.get("limit", 500),
                        "since_id": query.get("since_id", 0)})
                if tool_suffix == "zeus.task.cancel":
                    body = self._read_json()
                    return self._tool(role, tool_suffix, {
                        "task_id": task_id, "reason": body.get("reason", "cancelled")})
                if tool_suffix == "zeus.task.reassess":
                    body = self._read_json()
                    body["task_id"] = task_id
                    return self._tool(role, tool_suffix, body)
                return self._tool(role, tool_suffix, {"task_id": task_id})

        # ---- projects ------------------------------------------------
        if path == "/api/v1/projects" and method == "GET":
            return self._tool(role, "zeus.projects.list", {})
        if path == "/api/v1/projects" and method == "POST":
            return self._tool(role, "zeus.projects.create", self._read_json())
        if path == "/api/v1/projects/current" and method == "GET":
            return self._tool(role, "zeus.projects.current", {})
        if path == "/api/v1/projects/select" and method == "POST":
            return self._tool(role, "zeus.projects.select", self._read_json())
        if path == "/api/v1/projects/scope" and method == "GET":
            args = {"project_id": query["project_id"]} if query.get("project_id") else {}
            return self._tool(role, "zeus.projects.scope.get", args)
        if path == "/api/v1/projects/scope" and method == "POST":
            return self._tool(role, "zeus.projects.scope.set", self._read_json())

        # ---- providers / models --------------------------------------
        if path == "/api/v1/providers" and method == "GET":
            return self._tool(role, "zeus.providers.list", {})
        if path == "/api/v1/providers/status" and method == "GET":
            args = {"provider": query["provider"]} if query.get("provider") else {}
            return self._tool(role, "zeus.providers.status", args)
        if path == "/api/v1/providers/discover" and method == "POST":
            return self._tool(role, "zeus.providers.discover", self._read_json())
        if path == "/api/v1/providers/select" and method == "POST":
            return self._tool(role, "zeus.providers.select", self._read_json())
        if path == "/api/v1/providers/reconnect" and method == "POST":
            return self._tool(role, "zeus.providers.reconnect", self._read_json())
        if path.startswith("/api/v1/providers/") and method == "GET":
            provider = path.split("/api/v1/providers/", 1)[1]
            return self._tool(role, "zeus.providers.status", {"provider": provider})
        if path == "/api/v1/models" and method == "GET":
            args: dict[str, Any] = {}
            if query.get("provider"):
                args["provider"] = query["provider"]
            if query.get("refresh"):
                args["refresh"] = query["refresh"].lower() in ("1", "true", "yes")
            return self._tool(role, "zeus.models.list", args)
        if path == "/api/v1/models/chat" and method == "POST":
            return self._tool(role, "zeus.models.chat", self._read_json())

        # ---- OpenAI-compatible model gateway (for OpenComputer) ------
        if path == "/v1/models" and method == "GET":
            self._auth(require_role="operator")
            return self.runtime.providers.openai_models(
                ctx=getattr(self.runtime, "ctx", None))
        if path == "/v1/chat/completions" and method == "POST":
            self._auth(require_role="operator")
            body = self._read_json()
            return self.runtime.providers.openai_gateway_chat(
                body, ctx=getattr(self.runtime, "ctx", None))

        raise NotFound(f"unknown endpoint: {method} {path}")


class IntegrationHttpServer:
    def __init__(self, runtime, *, host: str | None = None, port: int | None = None):
        self.runtime = runtime
        server_cfg = runtime.config.get("server", {}) or {}
        self.host = str(host if host is not None else server_cfg.get("host", "127.0.0.1"))
        self.port = int(port if port is not None else server_cfg.get("port", 8770))
        loopback = self.host in ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1")
        if not loopback and not bool(server_cfg.get("allow_remote", False)):
            raise BadRequest(
                "refusing to bind a non-loopback interface without "
                "server.allow_remote=true in integration config")
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _build(self) -> ThreadingHTTPServer:
        if self._httpd is not None:
            return self._httpd

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        httpd = _Server((self.host, self.port), _Handler)
        httpd.runtime = self.runtime  # type: ignore[attr-defined]
        self._httpd = httpd
        return httpd

    @property
    def base_url(self) -> str:
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def start_background(self) -> "IntegrationHttpServer":
        httpd = self._build()
        if self._thread is None:
            self._thread = threading.Thread(
                target=httpd.serve_forever, name="zeus-integration-http",
                daemon=True)
            self._thread.start()
        return self

    def serve_forever(self) -> None:
        httpd = self._build()
        try:
            httpd.serve_forever()
        finally:
            httpd.server_close()

    def shutdown(self) -> None:
        httpd = self._httpd
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
        self._httpd = None
        self._thread = None
