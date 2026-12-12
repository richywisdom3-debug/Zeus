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
``secrets.catalogue``        secret *names* and masks only
```

Secret *values* are never returned: ``secrets.catalogue`` redacts, and reading a
value is deliberately not exposed. Gating is separate from the boundary (it is
already fail-closed); ``gating.review`` additionally requires a human approval
recorded through the server's approval callback.
"""
from __future__ import annotations

from typing import Any, Callable

from .api_boundary import (
    ApiClient, ApiServer, CapabilityDenied, InvalidArguments, Permission,
    is_agent,
)

__all__ = ["build_backend", "PERMISSIONS"]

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
    Permission("secrets.catalogue", "Secret names and masks only", ("list",)),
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
    """
    server = ApiServer(approvals=approvals)
    for permission in PERMISSIONS:
        server.register(permission)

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
        result = ctx.engine.scan(target, timeout=float(timeout))
        return result.as_dict() if hasattr(result, "as_dict") else dict(result)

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
        root = Path(__file__).resolve().parents[1] / "zeus"
        return [_as_dict(finding) for finding in audit_source_for_secrets(root)]

    @server.expose("self_protection.audit", "integrity")
    def protection_integrity() -> dict[str, Any]:
        from pathlib import Path

        from .self_protection import IntegrityMonitor
        monitor = IntegrityMonitor(None, Path(__file__).resolve().parents[1] / "zeus")
        diff = monitor.compare()
        return {"clean": diff.clean(), "summary": diff.summary(),
                "changed": [str(path) for path in getattr(diff, "changed", [])][:50]}

    # ---- agents --------------------------------------------------------
    @server.expose("agent.status", "roles")
    def agent_roles() -> dict[str, Any]:
        from .agents import ROLES, ROUTING
        return {"roles": sorted(ROLES), "routing": dict(ROUTING)}

    # ---- secrets (never values) ---------------------------------------
    @server.expose("secrets.catalogue", "list")
    def secrets_list() -> list[dict[str, Any]]:
        if not ctx.secrets.available():
            return []
        return [{"name": key, "masked": ctx.secrets.masked(key)}
                for key in ctx.secrets.keys()]

    return ApiClient(server, actor or operator_identity(ctx), role="operator")


def require_human_review(request: dict[str, Any], reviewer: str) -> None:
    """Local helper mirroring the server's rule, for callers that batch reviews."""
    if is_agent(reviewer):
        raise CapabilityDenied(f"{reviewer!r} is not a human reviewer")
    if request.get("status") not in {"PENDING"}:
        raise InvalidArguments("only pending requests can be reviewed")
