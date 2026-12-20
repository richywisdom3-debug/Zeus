"""Bind the real engines to :mod:`zeus.api_boundary` capabilities.

The interface imports :func:`build_backend` and receives an :class:`ApiClient`.
Nothing else in ``zeus.workspaces`` is expected to reach an engine directly for
the capabilities registered here; the server refuses calls by capability, so a
widget cannot escalate by reaching for an attribute.

Registered surface (all methods return plain dictionaries, never objects):

``system.status``            telemetry sample, uptime, process count
``engine.scan``              network scan + plan (tier-classified)
``engine.scope``             allow/deny preview for a target
``crypto.analyse``           cryptanalysis report for supplied text
``crypto.pqc``               post-quantum self test / backend status
``gating.pending``           outstanding approval requests
``gating.history``           decided approval requests
``gating.review``            approve or reject (human approval required)
``report.build``             evidence report over recorded findings
``self_protection.audit``    configuration and source audits
``agent.status``             orchestrator roles and routing
``agent.specialized``        specialized agents: list, describe, route, history
``agent.invoke``             run a specialized agent action (gated actions need approval)
``secrets.catalogue``        secret *names* and masks only
``vpn.status``               tunnel status, route check and capability probe
``vpn.control``              start or stop a generic OpenVPN / WireGuard tunnel
```

Secret *values* are never returned: ``secrets.catalogue`` redacts, and reading a
value is deliberately not exposed. Gating is separate from the boundary (it is
already fail-closed); ``gating.review`` additionally requires a human approval
recorded through the server's approval callback.
"""
from __future__ import annotations

from typing import Any, Callable

from .api_boundary import (
    ApiClient, ApiError, ApiServer, CapabilityDenied, InvalidArguments, Permission,
    is_agent,
)

__all__ = ["build_backend", "PERMISSIONS",
           "validate_desktop_target", "TARGETED_CONTROL"]


#: ``desktop.control`` methods that send input and therefore must name a window.
TARGETED_CONTROL = (
    "text", "key", "hotkey", "mouse_move", "mouse_click", "mouse_drag",
    "mouse_scroll", "focus",
)


def validate_desktop_target(arguments: dict[str, Any]) -> None:
    """Pre-flight check for a keyboard or pointer action.

    Runs after the role check and before the rate limit and the human gate, so a
    review is only ever asked for an action that names the window it will act
    on, and the text a person types can never be aimed at "whatever is focused".
    """
    title = arguments.get("title", "")
    if not isinstance(title, str) or len(title) > 256:
        raise InvalidArguments("title must be a string of at most 256 characters")
    pid = arguments.get("pid", 0)
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
        raise InvalidArguments("pid must be a positive integer")
    if not title.strip() and not pid:
        raise InvalidArguments(
            "a target window is required: pass title (part of the window title) "
            "or pid, so ZEUS focuses and verifies it before sending input")
    if "value" in arguments:
        value = arguments["value"]
        if not isinstance(value, str):
            raise InvalidArguments("value must be text")
        if len(value) > 20000:
            raise InvalidArguments("text is limited to 20000 characters per action")


PERMISSIONS = (
    Permission("system.status", "Telemetry and process state", ("sample", "processes")),
    Permission("engine.scan", "Network scan and attack plan", ("run",),
               rate_limit=(6, 60.0), dangerous=True),
    Permission("engine.scope", "Allow/deny preview for a target", ("preview",),
               rate_limit=(30, 60.0)),
    Permission("crypto.analyse", "Cryptanalysis of supplied data", ("run",),
               rate_limit=(60, 60.0)),
    Permission("crypto.pqc", "Post-quantum primitives", ("self_test", "backend")),
    Permission("gating.pending", "Outstanding approvals", ("list",)),
    Permission("gating.history", "Approval history", ("list",)),
    Permission("gating.review", "Approve or reject a request", ("decide",),
               requires_human=True, rate_limit=(20, 60.0)),
    Permission("report.build", "Evidence report", ("build",)),
    Permission("self_protection.audit", "Configuration and source audit",
               ("configuration", "source", "integrity")),
    Permission("agent.status", "Agent roles and routing", ("roles",)),
    Permission("agent.specialized", "Specialized agent registry and routing",
               ("list", "describe", "route", "history")),
    Permission("agent.invoke", "Invoke a specialized agent", ("invoke",),
               rate_limit=(120, 60.0)),
    Permission("vpn.status", "VPN tunnel and route inspection",
               ("status", "route", "capabilities")),
    Permission("vpn.control", "Start or stop OpenVPN/WireGuard tunnels",
               ("up", "down"), rate_limit=(20, 60.0), dangerous=True),
    Permission("secrets.catalogue", "Secret names and masks only", ("list",)),
    Permission("traffic.evidence", "Recorded traffic and evidence lineage", ("list",)),
    Permission("traffic.control", "Start or stop the loopback recorder", ("control",),
               requires_human=True, dangerous=True),
    Permission("campaign.intents", "Create or control a durable campaign",
               ("create", "control"), requires_human=True),
    Permission("campaign.read", "Campaign list and timeline", ("list", "timeline")),
    Permission("coverage.graph", "Asset coverage and reverse evidence anchors", ("coverage",)),
    Permission("desktop.launch", "Open an allowlisted desktop application",
               ("list", "open")),
    # Tier B: one approved local command per call. requires_human means the
    # boundary refuses until a human approves that exact call; the command can
    # never approve itself.
    Permission("desktop.command", "Run one approved local command",
               ("run",), requires_human=True, dangerous=True, rate_limit=(30, 60.0)),
    # Human-equivalent machine control. Every action is a separate method and
    # every one is gated: the boundary raises ApprovalRequired until a human
    # approves that exact call with those exact arguments. Keyboard and pointer
    # actions also name their window, which the handler focuses and verifies.
    Permission("desktop.control", "Mouse, keyboard, window and screen control "
               "(targeted, verified window)",
               ("status", "foreground", "focus", "mouse_move", "mouse_click",
                "mouse_drag", "mouse_scroll", "mouse_position", "text", "key",
                "hotkey", "windows", "window_focus", "window_minimize",
                "window_maximize", "window_move", "window_close", "screenshot"),
               requires_human=True, dangerous=True, rate_limit=(600, 60.0)),
    Permission("desktop.system", "Process list, termination, program launch and "
               "the installed-program index",
               ("processes", "kill", "open_app", "status", "find_apps"),
               requires_human=True, dangerous=True, rate_limit=(60, 60.0)),
    # Durable conversational mission. Preparing a mission plan and classifying
    # assets is internal work that never touches a network; the only approval
    # it can raise is a normal scope request when a host is not yet allowlisted.
    Permission("mission.read", "Conversational mission state and progress",
               ("status", "progress")),
    Permission("mission.intents", "Start, continue or redirect the mission",
               ("start", "continue", "propose", "reconcile", "pause"),
               rate_limit=(30, 60.0)),
)


def _require(arguments: dict[str, Any], name: str, types: type | tuple[type, ...],
             *, default: Any = None, required: bool = True) -> Any:
    if name not in arguments:
        if required:
            raise InvalidArguments(f"missing required argument {name!r}")
        return default
    value = arguments[name]
    if not isinstance(value, types):
        raise InvalidArguments(f"{name!r} must be {types}, got {type(value).__name__}")
    return value


def _as_dict(item: Any) -> dict[str, Any]:
    if hasattr(item, "as_dict"):
        return item.as_dict()
    if hasattr(item, "__dict__"):
        return dict(vars(item))
    return {"value": str(item)}


def _is_ip_literal(host: str) -> bool:
    """True when ``host`` is already an address, so no resolver is needed."""
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _resolve(target: str) -> list[str]:
    """Resolve a target to addresses for scope matching, never raising.

    Loopback names resolve locally; anything else goes to the system resolver.
    Failure returns an empty list, which makes the scope preview refuse.
    """
    import ipaddress
    import socket

    host = (target or "").strip().strip("[]")
    if not host:
        return []
    host = host.split("/")[0]
    if _is_ip_literal(host):
        return [host]
    local = {"localhost": "127.0.0.1", "localhost.localdomain": "127.0.0.1"}
    if host.lower() in local:
        return [local[host.lower()]]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    seen: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in seen:
            seen.append(address)
    return seen


def operator_identity(ctx: Any) -> str:
    """The human operator's identity for the boundary.

    Never derived from a callable or an agent alias: an interface that resolves
    to ``agent:*`` loses every capability that requires a human.
    """
    candidate = getattr(ctx, "operator_name", "") or getattr(ctx, "operator", "")
    if callable(candidate) or not isinstance(candidate, str) or is_agent(candidate):
        return "operator"
    return candidate.strip() or "operator"


def build_backend(ctx: Any, *,
                  approvals: Callable[[str], bool] | None = None,
                  actor: str | None = None) -> ApiClient:
    """Create the server, register the engines and return the interface's client.

    The client is bound to the ``operator`` role because this is the human
    operator's own process. That grant cannot be used to escalate: the server
    collapses any ``agent:*`` identity to the agent role before the requested
    role is considered, so passing an agent as ``actor`` still cannot review.

    ``approvals`` is the gate callback. The application passes an
    :class:`~zeus.approval_channel.ApprovalChannel`, so a ``requires_human``
    call parks until a human decides in the APPROVALS queue instead of being
    refused outright.
    """
    if approvals is None:
        approvals = getattr(ctx, "approval_channel", None)
    server = ApiServer(approvals=approvals)
    server.add_approvals(approvals)
    for permission in PERMISSIONS:
        server.register(permission)
    for method in TARGETED_CONTROL:
        server.set_validator("desktop.control", method, validate_desktop_target)

    # ---- system -------------------------------------------------------
    @server.expose("system.status", "sample")
    def system_sample() -> dict[str, Any]:
        return ctx.telemetry.sample().as_dict()

    @server.expose("system.status", "processes")
    def system_processes(arguments: dict[str, Any] | None = None) -> list[dict]:
        return ctx.telemetry.processes(limit=50)

    # ---- engine -------------------------------------------------------
    @server.expose("engine.scan", "run")
    def engine_scan(target: str, timeout: float = 0.55) -> dict[str, Any]:
        target = _require({"target": target}, "target", str)
        if len(target) > 512:
            raise InvalidArguments("target is too long")
        # Fail closed: without a scope guard installed there is no allowlist to
        # match against, so the scan is refused rather than sent unchecked.
        # AppContext always installs one; this guards every other caller.
        scope = getattr(ctx, "scope", None)
        if scope is None:
            raise ApiError(
                f"{target}: no execution scope is installed, refusing to send "
                "packets at a target")
        project_id = str(getattr(ctx, "project_id", "") or "")
        scope.require(
            project_id, target, f"TCP connect scan of {target}", "T1",
            reason="Network scan sends packets and must stay inside the authorised scope.",
            category="recon", ips=_resolve(target))
        result = ctx.engine.scan(target, timeout=float(timeout))
        # The engine returns a dataclass, not a mapping: ``dict(result)`` raised
        # "not iterable" and turned every successful scan into an ApiError.
        return _as_dict(result)

    @server.expose("engine.scope", "preview")
    def engine_scope(target: str, allow: list[str] | None = None,
                     deny: list[str] | None = None,
                     ips: list[str] | None = None) -> dict[str, Any]:
        target = _require({"target": target}, "target", str)
        # Resolved addresses are what a CIDR allowlist is matched against. When
        # the caller supplies none, resolve the target here so an allowlisted
        # host is not refused merely because the caller left ``ips`` out. A
        # resolution failure leaves the list empty and the preview then refuses,
        # which is the fail-closed outcome.
        addresses = [str(ip) for ip in (ips or []) if ip]
        if not addresses:
            addresses = _resolve(target)
        try:
            permitted, reason = ctx.engine.scope_preview(
                list(allow or []), list(deny or []), target, addresses)
        except (TypeError, ValueError) as exc:
            permitted, reason = False, (f"scope preview could not produce a "
                                        f"verdict ({type(exc).__name__}); refusing")
        # The preview must answer with an explicit verdict. Anything else — a
        # dict, None, a bare string — is treated as a refusal rather than being
        # coerced to a truthy "permitted", so a misbehaving engine cannot
        # silently widen scope.
        if not isinstance(permitted, bool):
            permitted, reason = False, ("scope preview returned no explicit "
                                        "verdict; refusing to widen scope")
        return {"permitted": permitted, "target": target,
                "addresses": addresses, "reason": str(reason)}

    # ---- crypto -------------------------------------------------------
    @server.expose("crypto.analyse", "run")
    def crypto_run(text: str, title: str = "") -> dict[str, Any]:
        text = _require({"text": text}, "text", str)
        if len(text) > 40_000:
            raise InvalidArguments("input is larger than 40 kB")
        return ctx.crypto.analyse(text, title)

    @server.expose("crypto.pqc", "self_test")
    def pqc_self_test() -> list[tuple[str, str]]:
        return ctx.crypto.pqc_self_test()

    @server.expose("crypto.pqc", "backend")
    def pqc_backend() -> list[tuple[str, str]]:
        return ctx.crypto.pqc_backend()

    # ---- gating --------------------------------------------------------
    @server.expose("gating.pending", "list")
    def gating_pending() -> list[dict[str, Any]]:
        return [request.as_dict() for request in ctx.approvals.pending()]

    @server.expose("gating.history", "list")
    def gating_history(limit: int = 100) -> list[dict[str, Any]]:
        return [request.as_dict() for request in ctx.approvals.history(int(limit))]

    @server.expose("gating.review", "decide")
    def gating_decide(approval_id: str, decision: str, comments: str = "") -> dict:
        approval_id = _require({"approval_id": approval_id}, "approval_id", str)
        decision = _require({"decision": decision}, "decision", str).lower()
        if decision not in {"approve", "reject"}:
            raise InvalidArguments("decision must be 'approve' or 'reject'")
        if decision == "approve":
            request = ctx.approvals.approve(approval_id, "operator", comments)
        else:
            request = ctx.approvals.reject(approval_id, "operator", comments)
        return request.as_dict()

    # ---- reporting -----------------------------------------------------
    @server.expose("report.build", "build")
    def report_build(limit: int = 200) -> dict[str, Any]:
        rows = ctx.findings(limit=int(limit))
        by_severity: dict[str, int] = {}
        for row in rows:
            key = str(row.get("severity") or "unknown").lower()
            by_severity[key] = by_severity.get(key, 0) + 1
        return {"findings": len(rows), "by_severity": by_severity,
                "project": ctx.project().get("name", "") if ctx.project() else ""}

    # ---- self protection ----------------------------------------------
    @server.expose("self_protection.audit", "configuration")
    def protection_configuration() -> list[dict[str, Any]]:
        from .self_protection import audit_configuration

        def flatten(node: Any, prefix: str = "") -> dict[str, Any]:
            out: dict[str, Any] = {}
            if isinstance(node, dict):
                for key, value in node.items():
                    out.update(flatten(value, f"{prefix}{key}."))
            else:
                out[prefix.rstrip(".") or "value"] = node
            return out

        return [_as_dict(finding) for finding in
                audit_configuration(flatten(ctx.config.snapshot()))]

    @server.expose("self_protection.audit", "source")
    def protection_source() -> list[dict[str, Any]]:
        from pathlib import Path

        from .self_protection import audit_source_for_secrets
        root = Path(__file__).resolve().parents[1]
        return [_as_dict(finding) for finding in audit_source_for_secrets(root)]

    @server.expose("self_protection.audit", "integrity")
    def protection_integrity() -> dict[str, Any]:
        from pathlib import Path

        from .self_protection import IntegrityMonitor
        monitor = IntegrityMonitor(None, Path(__file__).resolve().parents[1])
        diff = monitor.compare()
        return {"clean": bool(diff.clean), "summary": diff.summary(),
                "changed": [str(path) for path in getattr(diff, "changed", [])][:50]}

    # ---- agents --------------------------------------------------------
    @server.expose("agent.status", "roles")
    def agent_roles() -> dict[str, Any]:
        from .agents import ROLES, ROUTING
        return {"roles": sorted(ROLES), "routing": dict(ROUTING)}

    def _specialized_manager():
        manager = (getattr(ctx, "specialized", None)
                   or getattr(ctx, "specialized_agents", None))
        if manager is None:
            from .specialized_agents import build_manager
            manager = build_manager(ctx)
            for attribute in ("specialized", "specialized_agents"):
                try:
                    setattr(ctx, attribute, manager)
                except Exception:
                    pass
        return manager

    @server.expose("agent.specialized", "list")
    def specialized_list() -> list[dict[str, Any]]:
        return _specialized_manager().descriptions()

    @server.expose("agent.specialized", "describe")
    def specialized_describe(agent: str) -> dict[str, Any]:
        from .specialized_agents import AgentError
        agent = _require({"agent": agent}, "agent", str)
        try:
            return _specialized_manager().describe(agent)
        except AgentError as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("agent.specialized", "route")
    def specialized_route(task: str) -> dict[str, Any]:
        from .specialized_agents import AgentError
        task = _require({"task": task}, "task", str)
        if len(task) > 4000:
            raise InvalidArguments("task description is too long")
        try:
            return _specialized_manager().route(task)
        except AgentError as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("agent.specialized", "history")
    def specialized_history(limit: int = 50, agent: str = "") -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise InvalidArguments("'limit' must be an integer")
        limit = max(1, min(500, limit))
        if not isinstance(agent, str):
            raise InvalidArguments("'agent' must be a string")
        return _specialized_manager().history(limit, agent=agent or None)

    @server.expose("agent.invoke", "invoke")
    def specialized_invoke(agent: str, action: str,
                           params: dict[str, Any] | None = None,
                           approved: bool = False) -> dict[str, Any]:
        agent = _require({"agent": agent}, "agent", str)
        action = _require({"action": action}, "action", str)
        if params is not None and not isinstance(params, dict):
            raise InvalidArguments("'params' must be an object")
        if not isinstance(approved, bool):
            raise InvalidArguments("'approved' must be a boolean")
        manager = _specialized_manager()
        envelope = manager.dispatch(agent, action, params or {},
                                    approved=approved, raise_errors=True)
        manager.mark_run(envelope)
        return envelope

    # ---- VPN (generic OpenVPN / WireGuard) ----------------------------
    def _vpn_manager():
        manager = getattr(ctx, "vpn", None)
        if manager is None:
            from .vpn import VpnManager
            manager = VpnManager()
            try:
                ctx.vpn = manager
            except Exception:
                return manager
        return manager

    @server.expose("vpn.status", "status")
    def vpn_status() -> dict[str, Any]:
        return _vpn_manager().status()

    @server.expose("vpn.status", "route")
    def vpn_route(target: str) -> dict[str, Any]:
        target = _require({"target": target}, "target", str)
        if len(target) > 512 or not target.strip():
            raise InvalidArguments("target must be a non-empty host or address")
        from .vpn import VpnError
        try:
            return _vpn_manager().route(target)
        except VpnError as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("vpn.status", "capabilities")
    def vpn_capabilities() -> dict[str, Any]:
        return _vpn_manager().capabilities()

    @server.expose("vpn.control", "up")
    def vpn_up(config: str, auth_file: str = "", kind: str = "auto",
               timeout: float = 25.0) -> dict[str, Any]:
        config = _require({"config": config}, "config", str)
        if len(config) > 1024 or not config.strip():
            raise InvalidArguments("config must be a non-empty path")
        if not isinstance(auth_file, str) or len(auth_file) > 1024:
            raise InvalidArguments("auth_file must be a path string")
        if not isinstance(kind, str) or kind not in {"auto", "openvpn", "wireguard"}:
            raise InvalidArguments("kind must be auto, openvpn or wireguard")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise InvalidArguments("timeout must be a number")
        from .vpn import VpnError
        try:
            return _vpn_manager().up(config, auth_file=auth_file or None,
                                     kind=kind, timeout=float(timeout))
        except VpnError as exc:
            raise ApiError(f"vpn.up failed: {exc}") from exc

    @server.expose("vpn.control", "down")
    def vpn_down(config: str = "", interface: str = "") -> dict[str, Any]:
        if not isinstance(config, str) or len(config) > 1024:
            raise InvalidArguments("config must be a path string")
        if not isinstance(interface, str) or len(interface) > 64:
            raise InvalidArguments("interface must be a string")
        from .vpn import VpnError
        try:
            return _vpn_manager().down(config=config or None,
                                       interface=interface)
        except VpnError as exc:
            raise ApiError(f"vpn.down failed: {exc}") from exc

    # ---- secrets (never values) ---------------------------------------
    @server.expose("secrets.catalogue", "list")
    def secrets_list() -> list[dict[str, Any]]:
        if not ctx.secrets.available():
            return []
        return [{"name": key, "masked": ctx.secrets.masked(key)}
                for key in ctx.secrets.keys()]

    # ---- v10 integrated validation ------------------------------------
    def validation(arguments):
        project_id = arguments.get("project_id", "") or getattr(ctx, "project_id", "")
        service = ctx.validation.for_project(project_id)
        if service.db.query_one("SELECT 1 AS present FROM projects WHERE id=?", (project_id,)) is None:
            raise InvalidArguments("unknown project")
        return service

    @server.expose("traffic.evidence", "list")
    def traffic_list(project_id: str = "", limit: int = 200) -> list[dict]:
        _require({"limit": limit}, "limit", int)
        return validation(locals()).traffic_list(min(500, max(1, limit)))

    @server.expose("traffic.control", "control")
    def traffic_control(action: str, project_id: str = "") -> dict:
        if action not in ("start", "stop", "enable_https", "disable_https"):
            raise InvalidArguments("unknown recorder action")
        service = validation(locals())
        if action == "start":
            service.recorder.start()
        elif action == "stop":
            service.recorder.stop()
        elif action == "enable_https":
            service.recorder.enable_https()
        else:
            service.recorder.disable_https()
        return service.recorder.status()

    @server.expose("campaign.intents", "create")
    def campaign_create(goal: str, target: str, project_id: str = "", name: str = "Validation campaign",
                       max_steps: int = 4, budget_seconds: int = 60) -> dict:
        for key, value in (("goal", goal), ("target", target), ("name", name)):
            _require({key: value}, key, str)
        for key, value in (("max_steps", max_steps), ("budget_seconds", budget_seconds)):
            _require({key: value}, key, int)
        return validation(locals()).campaign_create(locals())

    @server.expose("campaign.intents", "control")
    def campaign_control(campaign_id: str, action: str, project_id: str = "") -> dict:
        campaign_id = _require({"campaign_id": campaign_id}, "campaign_id", str)
        return validation(locals()).campaign_action(campaign_id, action)

    @server.expose("campaign.read", "list")
    def campaign_list(project_id: str = "") -> list[dict]:
        return validation(locals()).campaign_list()

    @server.expose("campaign.read", "timeline")
    def campaign_timeline(campaign_id: str, project_id: str = "") -> list[dict]:
        return validation(locals()).campaign_timeline(campaign_id)

    @server.expose("coverage.graph", "coverage")
    def coverage_graph(project_id: str = "") -> dict:
        return validation(locals()).coverage()
    # ---- mission ------------------------------------------------------
    def _mission():
        engine = getattr(ctx, "mission", None)
        if engine is None:
            raise ApiError("mission engine is not installed")
        return engine

    @server.expose("mission.read", "status")
    def mission_status() -> dict:
        engine = _mission()
        engine.reconcile()
        return engine.snapshot()

    @server.expose("mission.read", "progress")
    def mission_progress() -> dict:
        engine = _mission()
        engine.reconcile()
        return {"text": engine.progress_text(), "snapshot": engine.snapshot()}

    @server.expose("mission.intents", "start")
    def mission_start(goal: str = "", programme: str = "", platform: str = "") -> dict:
        engine = _mission()
        if not isinstance(goal, str) or not isinstance(programme, str) or not isinstance(platform, str):
            raise InvalidArguments("goal, programme and platform must be strings")
        engine.start(goal=goal[:2000], programme=programme[:120],
                     platform=platform[:40])
        return engine.snapshot()

    @server.expose("mission.intents", "continue")
    def mission_continue() -> dict:
        engine = _mission()
        snap = engine.snapshot()
        if not snap.get("active"):
            engine.start()
            snap = engine.snapshot()
        elif snap.get("status") == "paused":
            # "continue" means resume: a paused mission stays the current
            # mission, so it is reactivated rather than returned still paused.
            engine.set_status("active")
            snap = engine.snapshot()
        # The mission arranges itself: recorded assets, findings and the
        # allowlist join the mission without the operator naming anything.
        engine.arrange()
        engine.reconcile()
        return {"text": engine.progress_text(), "snapshot": engine.snapshot()}

    @server.expose("mission.intents", "propose")
    def mission_propose(hosts: list[str]) -> dict:
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise InvalidArguments("hosts must be a list of strings")
        if len(hosts) > 64:
            raise InvalidArguments("too many hosts in one proposal")
        return _mission().propose(hosts)

    @server.expose("mission.intents", "reconcile")
    def mission_reconcile() -> dict:
        return _mission().reconcile()

    @server.expose("mission.intents", "pause")
    def mission_pause(status: str = "paused") -> dict:
        if status not in ("active", "paused", "completed"):
            raise InvalidArguments("status must be active, paused or completed")
        result = _mission().set_status(status)
        return result or {}


    # ---- allowlisted desktop apps (Tier A: never a shell) --------------
    def _launcher():
        from .launcher import Launcher
        return Launcher(getattr(ctx, "db", None), getattr(ctx, "project_id", ""))

    @server.expose("desktop.launch", "list")
    def desktop_list() -> list[dict]:
        return _launcher().list()

    @server.expose("desktop.launch", "open")
    def desktop_open(app: str) -> dict:
        from .launcher import LauncherError
        app = _require({"app": app}, "app", str)
        if len(app) > 64:
            raise InvalidArguments("application name is too long")
        try:
            return _launcher().open(app)
        except LauncherError as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.command", "run")
    def desktop_command(command: str, cwd: str = "", timeout: float = 0.0) -> dict:
        from .desktop_control import DesktopControlError
        from .desktop_control import control_class as _control_class
        command = _require({"command": command}, "command", str)
        control = _control_class()(getattr(ctx, "db", None), getattr(ctx, "config", None),
                                 getattr(ctx, "project_id", ""))
        try:
            return control.command(command, cwd=cwd if isinstance(cwd, str) else "",
                                   timeout=float(timeout) if timeout else None)
        except DesktopControlError as exc:
            raise InvalidArguments(str(exc)) from None

    # ---- human-equivalent desktop control -----------------------------
    def _desktop():
        from .desktop_control import DesktopControlError
        from .desktop_control import control_class as _control_class
        return _control_class()(getattr(ctx, "db", None), getattr(ctx, "config", None),
                              getattr(ctx, "project_id", "")), DesktopControlError

    def _window_target(title: str, pid: int = 0):
        """The window an action must act on, or ``InvalidArguments``.

        Every keyboard and pointer action names its window; the handler then
        focuses it and reads the title back before sending anything. A call
        without a target is refused here, before the approval gate, so a
        reviewer is never asked to approve input aimed at "whatever is focused".
        """
        from .desktop_control import Target
        target = Target.parse(title)
        if pid:
            target = Target(target.title, int(pid))
        if not target:
            raise InvalidArguments(
                "a target window is required (title, or title and pid); ZEUS will "
                "focus it and verify it before typing, clicking or keying")
        return target

    @server.expose("desktop.control", "status")
    def desktop_status() -> dict:
        control, _error = _desktop()
        return control.status()

    @server.expose("desktop.control", "foreground")
    def desktop_foreground() -> dict:
        control, error = _desktop()
        try:
            return control.foreground()
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "focus")
    def desktop_focus(title: str, pid: int = 0) -> dict:
        control, error = _desktop()
        try:
            return control.focus(_window_target(title, pid))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "mouse_move")
    def desktop_mouse_move(x: int, y: int, duration: float = 0.0,
                           title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.mouse_move(int(x), int(y), duration=float(duration),
                                      target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "mouse_position")
    def desktop_mouse_position() -> dict:
        control, error = _desktop()
        try:
            return control.mouse_position()
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "mouse_click")
    def desktop_mouse_click(x: int | None = None, y: int | None = None,
                            button: str = "left", clicks: int = 1,
                            title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.mouse_click(x, y, button=button, clicks=int(clicks),
                                       target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "mouse_drag")
    def desktop_mouse_drag(x1: int, y1: int, x2: int, y2: int,
                           title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.mouse_drag(int(x1), int(y1), int(x2), int(y2),
                                      target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "mouse_scroll")
    def desktop_mouse_scroll(amount: int, title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.mouse_scroll(int(amount), target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "text")
    def desktop_text(value: str, title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.text(str(value), target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "key")
    def desktop_key(name: str, title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.key(str(name), target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "hotkey")
    def desktop_hotkey(keys: list[str], title: str = "", pid: int = 0) -> dict:
        control, error = _desktop()
        target = _window_target(title, pid)
        try:
            return control.hotkey(*[str(key) for key in (keys or [])], target=target)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "windows")
    def desktop_windows() -> list[dict]:
        control, error = _desktop()
        try:
            return control.windows()
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "window_focus")
    def desktop_window_focus(title: str, pid: int = 0) -> dict:
        control, error = _desktop()
        try:
            return control.window_focus(_window_target(title, pid).title, pid=int(pid))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "window_minimize")
    def desktop_window_minimize(title: str) -> dict:
        control, error = _desktop()
        try:
            return control.window_minimize(str(title))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "window_maximize")
    def desktop_window_maximize(title: str) -> dict:
        control, error = _desktop()
        try:
            return control.window_maximize(str(title))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "window_move")
    def desktop_window_move(title: str, x: int, y: int,
                            width: int | None = None, height: int | None = None) -> dict:
        control, error = _desktop()
        try:
            return control.window_move(str(title), int(x), int(y), width, height)
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "window_close")
    def desktop_window_close(title: str) -> dict:
        control, error = _desktop()
        try:
            return control.window_close(str(title))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.control", "screenshot")
    def desktop_screenshot(path: str = "", region: str = "") -> dict:
        if getattr(ctx, "config", None) is not None:
            try:
                enabled = ctx.config.get("security.desktop_screenshots", False) is True
            except Exception:
                enabled = False
            if not enabled:
                raise InvalidArguments(
                    "screenshots are disabled (security.desktop_screenshots is false); "
                    "enable it with: python3 -m zeus --enable-screenshots")
        control, error = _desktop()
        try:
            return control.screenshot(path or "", region=region or "")
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.system", "status")
    def desktop_system_status() -> dict:
        control, _error = _desktop()
        return control.status()

    @server.expose("desktop.system", "processes")
    def desktop_processes(limit: int = 200) -> list[dict]:
        control, error = _desktop()
        try:
            return control.processes(limit=int(limit))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.system", "kill")
    def desktop_kill(pid: int) -> dict:
        control, error = _desktop()
        try:
            return control.process_kill(int(pid))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.system", "open_app")
    def desktop_open_app(app: str) -> dict:
        control, error = _desktop()
        try:
            return control.app_open(str(app))
        except error as exc:
            raise InvalidArguments(str(exc)) from None

    @server.expose("desktop.system", "find_apps")
    def desktop_find_apps(query: str = "", refresh: bool = False) -> list[dict]:
        from . import launcher
        try:
            if query:
                return launcher.search(str(query))
            return launcher.programme_index(refresh=bool(refresh))
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            raise ApiError(f"the program index could not be read: "
                           f"{type(exc).__name__}: {exc}") from None

    return ApiClient(server, actor or operator_identity(ctx), role="operator")


def require_human_review(request: dict[str, Any], reviewer: str) -> None:
    """Local helper mirroring the server's rule, for callers that batch reviews."""
    if is_agent(reviewer):
        raise CapabilityDenied(f"{reviewer!r} is not a human reviewer")
    if request.get("status") not in {"PENDING"}:
        raise InvalidArguments("only pending requests can be reviewed")
