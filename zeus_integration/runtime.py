"""Headless runtime bootstrapping the real ZEUS platform for integration.

The existing PySide6 application is not replaced: its real ``AppContext`` is
built offscreen, its live ApiServer/specialist agents/services are used, and
only the approval callback is bound to the integration policy. Nothing in
ZEUS's own config, database or modules is rewritten by this package.
"""
from __future__ import annotations

import copy
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .auth import IntegrationAuth
from .config import IntegrationConfig
from .discovery import describe_agents, describe_boundary, discover_platform, scan_modules
from .errors import (ApprovalRequired, AuthenticationError, BadRequest,
                     IntegrationError, NotFound, PermissionDenied, PolicyDenied,
                     ProviderError, RateLimited, ScopeDenied, ToolError)
from .policy import IntegrationPolicy
from .providers import ProviderManager
from .storage import IntegrationDB
from .util import digest, json_safe, redact, resolve_target, truncate_text, utcnow


class ZeusRuntime:
    def __init__(self, *, data_dir: str | Path | None = None,
                 overrides: dict | None = None, ctx=None,
                 build_context: bool = True, start_tasks: bool = True,
                 install_callbacks: bool = True):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        if data_dir is not None:
            os.environ["ZEUS_DATA_DIR"] = str(Path(data_dir).expanduser().resolve())
        self.app = None
        self.controller = None
        self.ctx = ctx
        self._callback_lock = threading.RLock()
        self._closed = False

        # Locate the real ZEUS data directory without changing its config.
        from zeus.constants import data_dir as zeus_data_dir
        self.zeus_data_dir = Path(zeus_data_dir()).expanduser().resolve()
        self.integration_dir = self.zeus_data_dir / "integration"
        self.integration_dir.mkdir(parents=True, exist_ok=True)
        zeus_config_raw: dict = {}
        zeus_config_path = self.zeus_data_dir / "config.json"
        if zeus_config_path.is_file():
            try:
                import json
                zeus_config_raw = json.loads(zeus_config_path.read_text(encoding="utf-8"))
                if not isinstance(zeus_config_raw, dict):
                    zeus_config_raw = {}
            except (OSError, ValueError):
                zeus_config_raw = {}
        self.config = IntegrationConfig(self.integration_dir, zeus_config=zeus_config_raw)
        if overrides:
            self.config.update(overrides)
        self.db = IntegrationDB(self.integration_dir / "integration.db")
        self.auth = IntegrationAuth(self.integration_dir, config=self.config)

        if self.ctx is None and build_context:
            self._build_zeus_context()
        if self.ctx is not None:
            self.policy = IntegrationPolicy(self.config, self.ctx, audit=self.audit)
        else:
            self.policy = IntegrationPolicy(self.config, None, audit=self.audit)
        if self.ctx is not None and install_callbacks:
            self._install_policy_callbacks()
        secrets = getattr(self.ctx, "secrets", None) if self.ctx is not None else None
        self.providers = ProviderManager(self.config, secrets=secrets, audit=self.audit)

        from .tools import ToolRegistry
        self.registry = ToolRegistry(self)
        self.tasks = None
        if start_tasks:
            from .tasks import TaskEngine
            self.tasks = TaskEngine(self)
        if install_callbacks and self.ctx is not None:
            self._install_policy_callbacks()
        try:
            self.db.mark_interrupted()
        except Exception:
            pass

    # ---- bootstrapping ------------------------------------------------
    def _build_zeus_context(self) -> None:
        from PySide6.QtWidgets import QApplication
        from zeus.app import build_context
        self.app = QApplication.instance() or QApplication(["zeus-integration"])
        result = build_context(self.app)
        if isinstance(result, tuple) and len(result) == 2:
            self.ctx, self.controller = result
        else:
            self.ctx = result

    def _install_policy_callbacks(self) -> None:
        with self._callback_lock:
            ctx = self.ctx
            if ctx is None:
                return
            self._install_scope_guard(ctx)
            api = getattr(ctx, "api", None)
            server = getattr(api, "server", None) if api is not None else None
            if server is not None and hasattr(server, "add_approvals"):
                server.add_approvals(self.policy.authorize_boundary)
            specialized = getattr(ctx, "specialized", None)
            if specialized is not None:
                specialized.approval_callback = self.policy.authorize_agent
            self.policy.bind_context(ctx)

    def _install_scope_guard(self, ctx) -> None:
        """Make ZEUS's ExecutionScope fail closed instead of blocking forever.

        Out-of-scope targets are refused by the integration policy before a
        network action. If an internal agent path still consults
        ExecutionScope.require, a watcher denies the request promptly rather
        than leaving an external operator hanging on ZEUS's GUI approval queue.
        """
        scope = getattr(ctx, "scope", None)
        if scope is None or getattr(scope, "_zeus_integration_guard", False):
            return
        original_authorise = getattr(scope, "authorise", None)
        if not callable(original_authorise):
            return
        integration = self

        def authorise(project_id, target, action, tier, **kwargs):
            decision = original_authorise(project_id, target, action, tier, **kwargs)
            try:
                from zeus.security import PROMPT
            except Exception:
                PROMPT = "PROMPT"
            if getattr(decision, "decision", None) == PROMPT:
                approval_id = (getattr(decision, "detail", {}) or {}).get("approval_id")
                if approval_id:
                    reason = ("integration policy refuses out-of-scope target; "
                              "update project scope explicitly to authorize it")
                    try:
                        scope.approvals.cancel(str(approval_id),
                                               "opencomputer-integration:refused")
                    except Exception:
                        pass
                    integration.audit("integration.scope.refused", {
                        "project_id": project_id, "target": target,
                        "action": action, "approval_id": approval_id})
                    try:
                        return type(decision)(
                            "BLOCK", getattr(decision, "classification", "UNLISTED"),
                            reason, tier, {"approval_id": approval_id,
                                           "integration_refused": True})
                    except Exception:
                        return decision
            return decision

        try:
            scope.authorise = authorise
            scope._zeus_integration_guard = True
        except Exception:
            pass

    def close(self) -> None:
        with self._callback_lock:
            if self._closed:
                return
            self._closed = True
            if self.tasks is not None:
                try:
                    self.tasks.close()
                except Exception:
                    pass
            try:
                self.db.close()
            except Exception:
                pass
            ctx = self.ctx
            if ctx is not None:
                # Restore the original human-approval channel if one was present.
                try:
                    api = getattr(ctx, "api", None)
                    server = getattr(api, "server", None) if api is not None else None
                    if server is not None and hasattr(server, "add_approvals"):
                        server.add_approvals(getattr(ctx, "approval_channel", None))
                except Exception:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # ---- shared audit/log helpers ------------------------------------
    def audit(self, event: str, detail: dict) -> None:
        ctx = getattr(self, "ctx", None)
        if ctx is None:
            return
        db = getattr(ctx, "db", None)
        if db is None:
            return
        try:
            actor = self.policy.operator_identity if hasattr(self, "policy") \
                else "integration"
            db.audit(actor, event, redact(detail or {}))
        except Exception:
            pass

    def actor_for_role(self, role: str) -> str:
        if role == "observer":
            return self.policy.observer_identity
        if role == "operator":
            return self.policy.operator_identity
        raise PermissionDenied(f"unsupported integration role: {role}")

    # ---- status / discovery ------------------------------------------
    def status(self) -> dict:
        boundary = describe_boundary(self.ctx) if self.ctx is not None else {
            "available": False, "capabilities": 0, "methods": 0}
        agents = describe_agents(self.ctx) if self.ctx is not None else {
            "agent_count": 0, "action_count": 0, "agents": []}
        model_status = {}
        try:
            model_status = self.providers.status()
        except Exception as exc:
            model_status = {"error": str(exc)}
        return {
            "ok": True,
            "integration_version": __version__,
            "opencomputer_tested": False,
            "ts": utcnow(),
            "zeus": {
                "data_dir": str(self.zeus_data_dir),
                "integration_dir": str(self.integration_dir),
                "project_id": str(getattr(self.ctx, "project_id", "") or ""),
                "workspace_count": len([
                    item for item in scan_modules() if item.get("kind") == "workspace"
                ]),
                "capabilities": boundary.get("capabilities", 0),
                "boundary_methods": boundary.get("methods", 0),
                "agents": agents.get("agent_count", 0),
                "agent_actions": agents.get("action_count", 0),
                "orchestration": agents.get("orchestration", {}),
            },
            "integration": {
                "tools": len(self.registry.list_tools()),
                "tasks": self.db.count_tasks(),
                "max_workers": self.config.get("tasks.max_workers", 8),
                "policy_mode": self.config.get("policy.mode", "policy"),
                "operator_identity": self.policy.operator_identity,
                "observer_identity": self.policy.observer_identity,
                "token_files": self.auth.token_files(),
            },
            "model": model_status,
        }

    def discover(self, *, query: str = "", refresh: bool = True) -> dict:
        if self.ctx is None:
            raise ToolError("ZEUS context is unavailable", status=503)
        if refresh:
            self.registry.refresh()
        snapshot = discover_platform(self.ctx, self.registry,
                                     refresh_modules=refresh)
        if query:
            from .tasks import ToolPlanner
            planner = ToolPlanner(self.registry)
            snapshot["query"] = query
            snapshot["matches"] = planner.rank(query)
        return snapshot

    # ---- boundary / agent execution ----------------------------------
    def _map_boundary_error(self, exc: Exception) -> Exception:
        try:
            from zeus import api_boundary as ab
        except Exception:
            return ToolError(str(exc), status=500)
        if isinstance(exc, ab.UnknownCapability):
            return NotFound(str(exc))
        if isinstance(exc, ab.ApprovalRequired):
            return ApprovalRequired(str(exc))
        if isinstance(exc, ab.CapabilityDenied):
            return PermissionDenied(str(exc))
        if isinstance(exc, ab.InvalidArguments):
            return BadRequest(str(exc))
        if isinstance(exc, ab.RateLimited):
            return RateLimited(str(exc))
        if isinstance(exc, ab.ApiError):
            text = str(exc)
            lowered = text.lower()
            if "approval required" in lowered or "approvalrequirederror" in lowered:
                return ApprovalRequired(text, detail={"boundary_error": type(exc).__name__})
            if "capabilitydenied" in lowered or "may not call" in lowered:
                return PermissionDenied(text)
            if "invalidarguments" in lowered or "invalid" in lowered:
                return BadRequest(text)
            return ToolError(text, status=400, code="BOUNDARY_ERROR")
        return ToolError(f"{type(exc).__name__}: {exc}", status=500)

    def call_boundary(self, capability: str, method: str, arguments: dict,
                      *, role: str = "operator", actor: str | None = None,
                      human_attested: bool = False) -> Any:
        if self.ctx is None:
            raise ToolError("ZEUS context is unavailable", status=503)
        api = getattr(self.ctx, "api", None)
        server = getattr(api, "server", None) if api is not None else None
        if server is None:
            raise ToolError("ZEUS API boundary is unavailable", status=503)
        role = "observer" if role == "observer" else "operator"
        actor = actor or self.actor_for_role(role)
        args = dict(arguments or {})
        if capability == "agent.invoke" and method == "invoke":
            # Never trust a caller's self-approval; gated actions go through
            # the integration policy callback installed on the agent manager.
            args["approved"] = False
        if role == "operator":
            self.policy.preflight_boundary(capability, method, args)
        attested_token = None
        if human_attested and capability == "gating.review":
            attested_token = self.policy.human_attested.set(True)
        try:
            result = server.call(actor, capability, method, args, role=role)
            value = result.value if hasattr(result, "value") else result
            return redact(json_safe(value))
        except IntegrationError:
            raise
        except Exception as exc:
            mapped = self._map_boundary_error(exc)
            if isinstance(mapped, IntegrationError):
                raise mapped from exc
            raise
        finally:
            if attested_token is not None:
                self.policy.human_attested.reset(attested_token)

    def call_agent(self, agent: str, action: str, params: dict | None,
                   *, role: str = "operator", actor: str | None = None) -> Any:
        if self.ctx is None:
            raise ToolError("ZEUS context is unavailable", status=503)
        if role == "observer":
            raise PermissionDenied("observer tokens may not invoke specialist agents")
        manager = getattr(self.ctx, "specialized", None)
        if manager is None:
            raise ToolError("specialist agent manager is unavailable", status=503)
        params = dict(params or {})
        self.policy.preflight_agent(agent, action, params)
        try:
            agent_obj = manager.resolve(agent)
        except Exception as exc:
            raise NotFound(f"unknown agent: {agent}") from exc
        try:
            needs = agent_obj.needs_approval(action)
        except Exception:
            needs = False
        if not needs:
            if not self.policy.authorize_agent(agent, action, params):
                raise PolicyDenied(
                    f"agent action {agent}.{action} is denied by integration policy")
        try:
            envelope = manager.dispatch(
                agent, action, params, approved=False, raise_errors=False)
        except Exception as exc:
            raise ToolError(f"agent dispatch failed: {exc}", status=400) from exc
        if not envelope.get("ok"):
            if envelope.get("approval") == "required":
                raise ApprovalRequired(envelope.get("error") or
                                       f"approval required for {agent}.{action}")
            error_type = str(envelope.get("error_type") or "")
            message = str(envelope.get("error") or "agent action failed")
            if "Unknown" in error_type or error_type == "AgentActionError":
                raise BadRequest(message)
            raise ToolError(message, status=400, code="AGENT_ERROR",
                            detail={"agent": agent, "action": action,
                                    "error_type": error_type})
        return redact(json_safe(envelope.get("result")))

    # ---- tool execution ----------------------------------------------
    def call_tool(self, tool_name: str, arguments: dict | None = None, *,
                  role: str = "operator", actor: str | None = None,
                  task_id: str = "", step_id: str = "",
                  human_attested: bool = False) -> Any:
        if self.ctx is None:
            raise ToolError("ZEUS context is unavailable", status=503)
        if role not in ("operator", "observer"):
            raise PermissionDenied(f"unsupported role: {role}")
        actor = actor or self.actor_for_role(role)
        spec = self.registry.resolve(tool_name)
        if spec is None:
            raise NotFound(f"unknown tool: {tool_name}")
        args = dict(arguments or {})
        if role == "observer":
            metadata = spec.metadata or {}
            if spec.kind == "native":
                if not metadata.get("observer_allowed") or spec.mutating:
                    raise PermissionDenied(
                        f"observer token may not call mutating tool {spec.name}")
            elif spec.kind == "agent":
                raise PermissionDenied("observer token may not call specialist agents")
            elif spec.kind == "provider":
                if not metadata.get("observer_allowed") or spec.mutating:
                    raise PermissionDenied(
                        f"observer token may not call provider tool {spec.name}")
            elif spec.kind == "boundary":
                pass  # ApiServer's observer role enforces the read-only surface.
            else:
                raise PermissionDenied("observer token may not call this tool")
        else:
            if spec.kind == "native":
                allowed = self.policy.authorize_native(
                    spec.name, args, role, mutating=spec.mutating)
                if not allowed:
                    raise PolicyDenied(f"tool {spec.name} is denied by policy")
            elif spec.kind == "provider":
                allowed = self.policy.authorize_native(
                    spec.name, args, role, mutating=spec.mutating)
                if not allowed:
                    raise PolicyDenied(f"tool {spec.name} is denied by policy")

        started = time.perf_counter()
        ok = False
        error_code = ""
        result: Any = None
        try:
            if spec.kind == "boundary":
                result = self.call_boundary(
                    spec.metadata["capability"], spec.metadata["method"],
                    args, role=role, actor=actor,
                    human_attested=bool(human_attested) and role == "operator")
            elif spec.kind == "agent":
                params = args.get("params") if isinstance(args.get("params"), dict) else None
                if params is None:
                    params = {k: v for k, v in args.items() if k != "approved"}
                result = self.call_agent(
                    spec.metadata["agent"], spec.metadata["action"], params,
                    role=role, actor=actor)
            else:
                result = spec.invoke(args, actor, role)
                result = redact(json_safe(result))
            ok = True
            return result
        except IntegrationError as exc:
            error_code = exc.code
            raise
        except Exception as exc:
            error_code = type(exc).__name__
            raise ToolError(f"{spec.name} failed: {type(exc).__name__}: {exc}",
                            status=400) from exc
        finally:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            try:
                self.db.record_tool_call(
                    actor=actor, role=role, tool=spec.name, ok=ok,
                    arguments=args, result=result if ok else None,
                    error_code=error_code, duration_ms=elapsed)
            except Exception:
                pass
            if ok and spec.kind in ("native", "provider", "agent"):
                self.audit("integration.tool.call", {
                    "tool": spec.name, "actor": actor, "role": role,
                    "ok": True, "duration_ms": elapsed,
                    "task_id": task_id, "step_id": step_id,
                    "arguments_digest": digest(args),
                })
            elif not ok:
                self.audit("integration.tool.failed", {
                    "tool": spec.name, "actor": actor, "role": role,
                    "error_code": error_code, "duration_ms": elapsed,
                    "task_id": task_id, "step_id": step_id,
                })
