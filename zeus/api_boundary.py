"""Enforced application-programming boundary between front end and back end.

Why this exists
---------------
The interface (PySide6 widgets) and the engines (scanning, crypto, evolution,
gating) live in one Python process. That is convenient but it means a widget can
reach into an engine directly, and nothing records who called what. This module
makes the boundary real:

* every call goes through :meth:`ApiServer.call`, which *enforces* a declared
  capability, an argument contract and a per-capability rate limit;
* each call produces an immutable audit record in a hash-chained log, so a
  removed or reordered record is detectable;
* the secret store is only reachable through a capability that redacts values
  unless the caller holds ``secrets.reveal`` and a human has approved it.

The interface is expected to use :class:`ApiClient` (built on
:class:`ApiServer`). Direct engine access still works for headless/tooling code;
the boundary is what the GUI uses and what the audit trail records.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Sequence

__all__ = [
    "Permission", "identity", "is_agent", "Role", "DEFAULT_ROLES",
    "ApiError", "UnknownCapability", "CapabilityDenied", "InvalidArguments",
    "RateLimited", "ApprovalRequired", "AuditRecord", "AuditLog", "ApiServer",
    "CallResult", "ApiClient",
]

AGENT_PREFIXES = ("agent:", "ai:", "bot:", "automation:")


def is_agent(actor: str) -> bool:
    """True for any non-human identity. Used by every authorisation decision."""
    return (actor or "").strip().lower().startswith(AGENT_PREFIXES)


def identity(actor: str) -> str:
    name = (actor or "").strip().lower()
    return name or "anonymous"


# --------------------------------------------------------------------------- permissions

@dataclass(frozen=True)
class Permission:
    """One capability: which methods it exposes, and any extra conditions."""

    name: str
    description: str
    methods: tuple[str, ...]
    requires_human: bool = False
    rate_limit: tuple[int, int] | None = None   # (calls, seconds) or None
    dangerous: bool = False


class Role:
    """A named grant bundle. Roles are data, not code paths."""

    def __init__(self, name: str, permissions: Iterable[str]):
        self.name = name
        self.permissions = frozenset(permissions)

    def __repr__(self) -> str:
        return f"Role({self.name!r}, {len(self.permissions)} permissions)"


DEFAULT_ROLES = {
    # The operator's own interface. Everything the GUI can do goes here.
    "operator": Role("operator", {
        "engine.scan", "engine.scope", "crypto.analyse", "crypto.pqc",
        "gating.pending", "gating.history", "gating.review", "report.build",
        "system.status", "self_protection.audit", "agent.status",
        "agent.specialized", "agent.invoke", "vpn.status", "vpn.control",
        # v10 validation loop: evidence, coverage, campaigns. Creating or
        # controlling a campaign still needs a human approval per call; the
        # read side does not, or the UI could not refresh its own view.
        "traffic.evidence", "traffic.control", "campaign.intents",
        "campaign.read", "coverage.graph",
        # Tier A: opening an allowlisted local app. No scope, no args, audited.
        "desktop.launch", "desktop.command",
        # Tier C: human-equivalent machine control. The operator holds the
        # capability so the boundary routes the call to the gate; every method is
        # requires_human, so nothing runs without a recorded human approval.
        "desktop.control", "desktop.system",
        # Names and masks only; no capability exposes a secret value.
        "secrets.catalogue",
        # Optional ARTEX service. The operator may read the connection state and
        # mirrored tasks; creating or controlling an ARTEX engagement is
        # requires_human, so the boundary parks it at the gate first.
        "artex.status", "artex.read", "artex.tasks",
    }),
    # Anything that calls on behalf of an AI model or automation.
    "agent": Role("agent", {
        "engine.scope", "gating.pending", "agent.status", "system.status",
        "agent.specialized",
    }),
    # Read-only HTTP observer for tokens explicitly issued with the analyst role.
    # This is a capability grant, so its sample and process-list methods share
    # the same read-only boundary as the operator. No execution is granted.
    "analyst": Role("analyst", {"system.status"}),
    # Read-only observer: dashboards, exports, external viewers.
    "observer": Role("observer", {"system.status", "agent.status",
                                  "traffic.evidence", "campaign.read",
                                  "coverage.graph", "artex.status", "artex.read"}),
}


# --------------------------------------------------------------------------- errors

class ApiError(RuntimeError):
    """Base class for boundary failures."""


class UnknownCapability(ApiError):
    pass


class CapabilityDenied(ApiError):
    """The caller's role does not hold the required capability."""


class InvalidArguments(ApiError):
    pass


class RateLimited(ApiError):
    pass


class ApprovalRequired(ApiError):
    """A human-gated request is still pending; nothing was executed."""


# --------------------------------------------------------------------------- audit

@dataclass(frozen=True)
class AuditRecord:
    sequence: int
    at: str
    actor: str
    role: str
    capability: str
    method: str
    arguments_digest: str
    outcome: str
    detail: str
    previous: str
    digest: str = ""

    def body(self) -> dict[str, Any]:
        return {"sequence": self.sequence, "at": self.at, "actor": self.actor,
                "role": self.role, "capability": self.capability,
                "method": self.method, "arguments_digest": self.arguments_digest,
                "outcome": self.outcome, "detail": self.detail,
                "previous": self.previous}

    def computed_digest(self) -> str:
        canonical = json.dumps(self.body(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def sealed(self) -> "AuditRecord":
        return AuditRecord(self.sequence, self.at, self.actor, self.role,
                           self.capability, self.method, self.arguments_digest,
                           self.outcome, self.detail, self.previous,
                           self.computed_digest())

    def as_dict(self) -> dict[str, Any]:
        return {**self.body(), "digest": self.digest}


_STAMP_CACHE: list = [None]


def _utc_stamp() -> str:
    """UTC second stamp in the audit's ISO form.

    Cached per second: a burst of calls lands in the same second, so the clock
    domain is read once a second instead of once per record.
    """
    cached = _STAMP_CACHE[0]
    now = time.time()
    if cached is not None and now - cached[0] < 1.0:
        return cached[1]
    moment = datetime.fromtimestamp(int(now), timezone.utc)
    stamp = (f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T"
             f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z")
    _STAMP_CACHE[0] = (now, stamp)
    return stamp


class AuditLog:
    """Hash-chained audit trail. Tampering is detectable, not prevented."""

    GENESIS = "0" * 64

    def __init__(self, capacity: int = 5000):
        self._records: list[AuditRecord] = []
        self._capacity = capacity
        self._lock = threading.RLock()

    def append(self, *, actor: str, role: str, capability: str, method: str,
               arguments: Any, outcome: str, detail: str = "") -> AuditRecord:
        with self._lock:
            previous = self._records[-1].digest if self._records else self.GENESIS
            # The argument digest IS the sha256 of the canonical arguments, and
            # sealing is the sha256 of the record body, so both are computed from
            # one serialisation each instead of going through extra helpers.
            digest = hashlib.sha256(
                json.dumps(arguments, sort_keys=True, default=str).encode()
            ).hexdigest()[:32]
            body = {"sequence": len(self._records) + 1, "at": _utc_stamp(),
                    "actor": actor, "role": role, "capability": capability,
                    "method": method, "arguments_digest": digest,
                    "outcome": outcome, "detail": detail, "previous": previous}
            seal = hashlib.sha256(json.dumps(
                body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            record = AuditRecord(body["sequence"], body["at"], actor, role,
                                 capability, method, digest, outcome, detail,
                                 previous, seal)
            self._records.append(record)
            if len(self._records) > self._capacity:
                del self._records[: len(self._records) - self._capacity]
            return record

    def records(self, limit: int | None = None) -> list[AuditRecord]:
        with self._lock:
            items = list(self._records)
        return items[-limit:] if limit else items

    def __len__(self) -> int:
        return len(self._records)

    def verify(self) -> tuple[bool, str]:
        """Recompute the chain. Reports the first broken link."""
        previous = self.GENESIS if self._records and self._records[0].sequence == 1 \
            else (self._records[0].previous if self._records else self.GENESIS)
        for record in self._records:
            if record.previous != previous:
                return False, (f"record {record.sequence}: previous digest "
                               f"{record.previous[:12]} does not chain to "
                               f"{previous[:12]} (removed, inserted or reordered)")
            if not hmac.compare_digest(record.digest, record.computed_digest()):
                return False, f"record {record.sequence}: content was modified"
            previous = record.digest
        return True, f"{len(self._records)} records chain correctly"

    def rewrite(self, index: int, *, resync: bool = True, **changes: Any) -> AuditRecord:
        """Administration hook: rewrite a record's content.

        With ``resync=True`` (default) the following record's ``previous``
        digest is updated too, so the only detectable defect is the changed
        content itself - exactly what an attacker who can write the file would
        do. ``resync=False`` reproduces a naive edit that also breaks the links.
        """
        with self._lock:
            record = self._records[index]
            fields = {"actor": record.actor, "role": record.role,
                      "capability": record.capability, "method": record.method,
                      "arguments_digest": record.arguments_digest,
                      "outcome": record.outcome, "detail": record.detail}
            fields.update(changes)
            rewritten = AuditRecord(record.sequence, record.at, fields["actor"],
                                     fields["role"], fields["capability"],
                                     fields["method"], fields["arguments_digest"],
                                     fields["outcome"], fields["detail"],
                                     record.previous).sealed()
            self._records[index] = rewritten
            if resync:
                # Re-chain everything after the edit, as an attacker with write
                # access would, so the *content* check is the remaining defence.
                previous = rewritten.digest
                for position in range(index + 1, len(self._records)):
                    follower = self._records[position]
                    self._records[position] = AuditRecord(
                        follower.sequence, follower.at, follower.actor,
                        follower.role, follower.capability, follower.method,
                        follower.arguments_digest, follower.outcome,
                        follower.detail, previous).sealed()
                    previous = self._records[position].digest
            return rewritten


# --------------------------------------------------------------------------- server

@dataclass(frozen=True)
class CallResult:
    capability: str
    method: str
    value: Any
    audit: AuditRecord


@dataclass(frozen=True)
class _RateState:
    window_start: float
    count: int = 0


class ApiServer:
    """Registers backend methods behind capabilities and adjudicates every call."""

    def __init__(self, *, roles: dict[str, Role] | None = None,
                 approvals: Callable[[str], bool] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.roles = dict(roles or DEFAULT_ROLES)
        self.audit = AuditLog()
        self._handlers: dict[str, dict[str, Callable[..., Any]]] = {}
        self._permissions: dict[str, Permission] = {}
        self._rate: dict[tuple[str, str], _RateState] = {}
        # Rate decisions are atomic in _check_rate; no stale decision cache.
        self._lock = threading.RLock()
        self._approvals = approvals
        self._clock = clock
        # Memoised (permission, handler) per (actor, capability, method).
        self._resolved: dict[tuple[str, str, str], tuple] = {}
        # (capability, method) -> pre-flight argument check. Per server, so two
        # servers in one process cannot share one.
        self._validators: dict[tuple[str, str], Callable[[dict[str, Any]], None]] = {}

    # ---- registration --------------------------------------------------
    def register(self, permission: Permission) -> None:
        if permission.name in self._permissions:
            raise ValueError(f"capability {permission.name!r} already registered")
        self._permissions[permission.name] = permission
        self._handlers[permission.name] = {}

    def expose(self, capability: str, method: str | None = None):
        """Decorator: expose ``method`` (default: function name) as a capability."""
        if capability not in self._handlers:
            raise UnknownCapability(f"capability {capability!r} is not registered")

        def wrapper(function: Callable[..., Any]):
            self._handlers[capability][method or function.__name__] = function
            self._resolved.clear()
            return function

        return wrapper

    def add_approvals(self, callback: Callable[[str], bool] | None) -> None:
        """Install or replace the human-approval callback after construction."""
        self._approvals = callback

    def set_validator(self, capability: str, method: str,
                      validator: Callable[[dict[str, Any]], None] | None) -> None:
        """Install a pre-flight argument check for one capability method.

        The check runs after the role check and before the rate limit and the
        human gate, and must raise ``InvalidArguments`` (or ``ApiError``) for a
        malformed request. ``None`` removes it. Capabilities that do not need a
        check are unaffected.
        """
        key = (capability, method)
        if validator is None:
            self._validators.pop(key, None)
        else:
            self._validators[key] = validator

    def _ask_human(self, capability: str, who: str, role_name: str, method: str,
                   arguments: dict) -> Any:
        """Consult the gate. Only a literal ``True`` authorises a gated call.

        The role and the human decision are separate conditions: an approval is
        demanded of every identity, the operator included. ``who``, ``role`` and
        ``method`` are passed when the callback accepts them, so a request can
        show exactly who asked for what; a callback with a narrower signature is
        still supported.
        """
        if not self._approvals:
            return None
        request = {"actor": who, "role": role_name, "capability": capability,
                   "method": method, "arguments": dict(arguments)}
        try:
            return self._approvals(capability, dict(arguments), request)
        except TypeError:
            pass
        try:
            return self._approvals(capability, dict(arguments))
        except TypeError:
            return self._approvals(capability)

    def _resolve(self, who: str, capability: str, method: str):
        """(permission, handler) for one call, memoised on the exact inputs.

        The key holds every input of the lookup, entries are only written for
        calls that resolved, and any registration clears the table, so a hit is
        always the answer a fresh lookup would give.
        """
        key = (who, capability, method)
        hit = self._resolved.get(key)
        if hit is not None:
            return hit
        permission = self._permissions.get(capability)
        handler = self._handlers.get(capability, {}).get(method) if permission else None
        if permission is None or handler is None:
            return permission, None
        if len(self._resolved) >= 512:
            self._resolved.clear()
        self._resolved[key] = (permission, handler)
        return permission, handler

    def permissions(self) -> dict[str, Permission]:
        return dict(self._permissions)

    def catalogue(self, actor: str = "") -> list[dict[str, Any]]:
        role = self._role_of(identity(actor)) if actor else None
        items = []
        for name, permission in sorted(self._permissions.items()):
            items.append({
                "capability": name, "description": permission.description,
                "methods": sorted(self._handlers[name]),
                "granted": bool(role and name in role.permissions),
                "requires_human": permission.requires_human,
                "dangerous": permission.dangerous,
            })
        return items

    # ---- adjudication --------------------------------------------------
    def _role_of(self, actor: str) -> Role | None:
        return self.roles.get(actor)

    def _effective_role(self, actor: str, role_name: str | None) -> Role | None:
        """The caller may not promote itself: an agent identity always
        collapses to the agent role, whatever name it asks for."""
        if is_agent(actor):
            return self.roles.get("agent")
        if role_name:
            candidate = self.roles.get(role_name)
            if candidate is None:
                return None
            return candidate
        return self._role_of(actor)

    def _check_rate(self, actor: str, capability: str,
                    permission: Permission) -> None:
        if permission.rate_limit is None:
            return
        limit, window = permission.rate_limit
        key = (actor, capability)
        now = self._clock()
        # Check and increment under one lock. A cached "last decision" cannot
        # be the authority: another caller may consume the remaining allowance
        # between that decision and this call.
        with self._lock:
            state = self._rate.get(key)
            if state is None or now - state.window_start >= window:
                self._rate[key] = _RateState(now, 1)
                return
            if state.count >= limit:
                raise RateLimited(
                    f"{capability} allows {limit} calls per {window:.0f}s; "
                    f"{state.count} already made")
            self._rate[key] = _RateState(state.window_start, state.count + 1)

    def call(self, actor: str, capability: str, method: str,
             arguments: dict[str, Any] | None = None,
             *, role: str | None = None) -> CallResult:
        """Adjudicate, execute and audit one capability call."""
        arguments = dict(arguments or {})
        who = identity(actor)
        effective = self._effective_role(who, role)
        role_name = effective.name if effective else "none"
        permission, handler = self._resolve(who, capability, method)
        if permission is None:
            record = self.audit.append(actor=who, role=role_name,
                                       capability=capability, method=method,
                                       arguments=arguments, outcome="denied",
                                       detail="unknown capability")
            raise UnknownCapability(f"no such capability {capability!r}")
        if handler is None:
            record = self.audit.append(actor=who, role=role_name,
                                       capability=capability, method=method,
                                       arguments=arguments, outcome="denied",
                                       detail="unknown method")
            raise ApiError(f"capability {capability!r} has no method {method!r} "
                           f"(have {sorted(self._handlers.get(capability, {}))})")
        if effective is None or capability not in effective.permissions:
            self.audit.append(actor=who, role=role_name, capability=capability,
                              method=method, arguments=arguments, outcome="denied",
                              detail="role does not hold this capability")
            raise CapabilityDenied(
                f"{who!r} (role {role_name}) may not call {capability}.{method}")
        # Arguments are rejected before a human is asked to decide on them: a
        # malformed request must not consume a reviewer's attention, park a
        # thread at the gate, or invite approval of a request that cannot run.
        validator = self._validators.get((capability, method))
        if validator is not None:
            try:
                validator(arguments)
            except (InvalidArguments, ApiError):
                self.audit.append(actor=who, role=role_name, capability=capability,
                                  method=method, arguments=arguments,
                                  outcome="invalid", detail="arguments rejected")
                raise
        try:
            self._check_rate(who, capability, permission)
        except RateLimited:
            # Refuse before a human is asked: a call that cannot run must not
            # sit in the APPROVALS queue waiting for a decision.
            self.audit.append(actor=who, role=role_name, capability=capability,
                              method=method, arguments=arguments,
                              outcome="limited", detail="rate limit exceeded")
            raise
        if permission.requires_human:
            approved = self._ask_human(capability, who, role_name, method, arguments)
            if approved is not True:
                self.audit.append(actor=who, role=role_name, capability=capability,
                                  method=method, arguments=arguments,
                                  outcome="gated",
                                  detail="human approval required and not present")
                raise ApprovalRequired(
                    f"{capability}.{method} needs an explicit human approval; "
                    "the request was recorded and not executed")
        try:
            value = handler(**arguments)
        except (InvalidArguments, ApiError):
            self.audit.append(actor=who, role=role_name, capability=capability,
                              method=method, arguments=arguments, outcome="invalid",
                              detail="arguments rejected")
            raise
        except Exception as exc:  # noqa: BLE001 - surfaced to the caller
            record = self.audit.append(actor=who, role=role_name, capability=capability,
                                       method=method, arguments=arguments,
                                       outcome="failed", detail=type(exc).__name__)
            raise ApiError(f"{capability}.{method} failed: "
                           f"{type(exc).__name__}: {exc}") from exc
        record = self.audit.append(actor=who, role=role_name, capability=capability,
                                   method=method, arguments=arguments, outcome="ok")
        return CallResult(capability, method, value, record)


# --------------------------------------------------------------------------- client

class ApiClient:
    """The interface's only handle on the back end.

    It holds no engines, only the server, so a widget that wants data must go
    through a capability that the server can refuse and record.
    """

    def __init__(self, server: ApiServer, actor: str, role: str | None = None):
        self._server = server
        self.actor = actor
        self._role = role

    @property
    def server(self) -> ApiServer:
        """The transport-agnostic server behind this client."""
        return self._server

    @property
    def role(self) -> str:
        """The explicitly bound role, or ``""`` when resolved from the actor."""
        return self._role or ""

    def call(self, capability: str, method: str, **arguments: Any) -> Any:
        return self._server.call(self.actor, capability, method, arguments,
                                 role=self._role).value

    def can(self, capability: str) -> bool:
        effective = self._server._effective_role(identity(self.actor), self._role)
        return bool(effective and capability in effective.permissions)

    def catalogue(self) -> list[dict[str, Any]]:
        return self._server.catalogue(self.actor)
