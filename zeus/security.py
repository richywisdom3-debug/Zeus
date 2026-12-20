"""Single approval service implementing the normative ZEUS decision matrix.

Every potentially consequential operation is classified here. Failures resolve to
PROMPT, a denylist always wins, and auto-approve can never cover an unconfigured
project or a denylisted target.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import logging
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .config import Config
from .constants import AUTO_LEVELS, TIER_ORDER, TIERS
from .database import Database

PERMIT = "PERMIT"
PROMPT = "PROMPT"
BLOCK = "BLOCK"

# Guards the per-database scope-rule cache built by _rules_static.
_SCOPE_CACHE_LOCK = threading.Lock()


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_agent(actor: str) -> bool:
    """True for any non-human actor identity (``agent:``, ``ai:``, ``bot:``)."""
    name = (actor or "").strip().lower()
    return name.startswith(("agent:", "ai:", "bot:", "automation:"))


def normalise_host(value: str) -> str:
    raw = (value or "").strip()
    if "://" in raw:
        # Parse full URLs properly: userinfo (``allowed@evil``) must never be
        # mistaken for the host that will actually be contacted.
        from urllib.parse import urlsplit
        try:
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
        except ValueError:
            return ""
        return host.strip().lower().rstrip(".")
    value = raw.lower()
    value = value.split("/", 1)[0]
    if value.startswith("["):
        value = value[1:value.find("]")] if "]" in value else value[1:]
    elif value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    return value.rstrip(".")


@dataclass
class ApprovalRequest:
    id: str
    ts: str
    requester: str
    category: str
    action: str
    target: str
    scope: str
    tier: str
    classification: str
    reason: str = ""
    evidence: str = ""
    rollback: str = ""
    status: str = "PENDING"
    decision: str = ""
    reviewer: str = ""
    decided: str = ""
    comments: str = ""
    expires: str = ""
    auto: int = 0
    project_id: str = ""
    # The campaign this decision authorises, so the gate can hand the approved
    # work to the engine, and the execution outcome, so the gate can show it.
    campaign_id: str = ""
    execution_status: str = ""
    execution_detail: str = ""

    @classmethod
    def from_row(cls, row: dict) -> "ApprovalRequest":
        data = {k: ("" if row.get(k) is None else row.get(k))
                for k in cls.__dataclass_fields__}
        data["auto"] = int(row.get("auto", 0) or 0)
        return cls(**data)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Evaluation:
    decision: str
    classification: str
    reason: str
    tier: str
    detail: dict = field(default_factory=dict)


class ApprovalEngine:
    """Thread-safe approval queue used by the UI, workers and agents."""

    def __init__(self, db: Database, config: Config,
                 on_request: Callable[[ApprovalRequest], None] | None = None,
                 on_resolved: Callable[[ApprovalRequest], None] | None = None):
        self.db = db
        self.config = config
        self._on_request = on_request
        self._on_resolved = on_resolved
        self._lock = threading.RLock()
        self._waiters: dict[str, threading.Event] = {}
        self._cache: dict[str, ApprovalRequest] = {}
        self._consumers: list = []
        self._consumers_lock = threading.Lock()

    # ---- scope classification ----
    @staticmethod
    def _match_pattern(pattern: str, host: str, ips: list[str]) -> bool:
        pattern = (pattern or "").strip().lower()
        if not pattern:
            return False
        if "/" in pattern:
            try:
                network = ipaddress.ip_network(pattern, strict=False)
                return any(ipaddress.ip_address(ip) in network for ip in ips if _is_ip(ip))
            except ValueError:
                pass
        if pattern.startswith("*."):
            return host.endswith(pattern[1:]) and host != pattern[2:]
        return host == pattern or host.endswith("." + pattern)

    @staticmethod
    def _normalise_rules(allow, deny) -> tuple:
        """Pre-normalise a project's rules once, into buckets the hot path can
        test without allocating per pattern."""
        allow_exact: set[str] = set()
        allow_suffix: list[str] = []
        deny_exact: set[str] = set()
        deny_suffix: list[str] = []
        allow_slow: list[str] = []
        deny_slow: list[str] = []
        for pattern in allow or []:
            text = (pattern or "").strip().lower()
            if not text:
                continue
            if text.startswith("*."):
                allow_suffix.append(text[1:])
            elif "/" in text or "*" in text:
                allow_slow.append(text)
            else:
                allow_exact.add(text)
                allow_suffix.append("." + text)
        for pattern in deny or []:
            text = (pattern or "").strip().lower()
            if not text:
                continue
            if "/" in text or "*" in text:
                if text.startswith("*."):
                    deny_suffix.append(text[1:])
                else:
                    deny_slow.append(text)
            else:
                deny_exact.add(text)
                deny_suffix.append("." + text)
        deny_suffix.sort(key=len, reverse=True)
        return (tuple(allow_exact), tuple(allow_suffix), tuple(allow_slow),
                tuple(deny_exact), tuple(deny_suffix), tuple(deny_slow))

    def _rules(self, project_id: str) -> tuple:
        """Normalised rules for a project, cached on the database.

        The cache key is the rule text itself, so an edited allowlist changes the
        key and a stale entry can never be served.
        """
        return self._rules_static(self.db, project_id)

    @staticmethod
    def _rules_static(db, project_id: str) -> tuple:
        """Normalised rules for a project, cached on the database object.

        The cache key is the rule text itself, so an edited allowlist changes
        the key and a stale entry can never be served. One module-level lock
        guards it, so several engines can never race while building it.
        """
        project = db.project(project_id)
        raw = (tuple(project.get("allow") or ()), tuple(project.get("deny") or ()))
        cache = getattr(db, "_scope_rules_cache", None)
        if cache is None:
            cache = db._scope_rules_cache = {}
        hit = cache.get(project_id)
        if hit is not None and hit[0] == raw:
            return hit[1]
        rules = ApprovalEngine._normalise_rules(raw[0], raw[1])
        with _SCOPE_CACHE_LOCK:
            if len(cache) > 64:
                cache.clear()
            cache[project_id] = (raw, rules)
        return rules

    @staticmethod
    def _decide(rules: tuple, host: str, ips: list[str]) -> str:
        """One verdict for one host. The denylist always wins."""
        allow_exact, allow_suffix, allow_slow, deny_exact, deny_suffix, deny_slow = rules
        if host in deny_exact or (deny_suffix and host.endswith(deny_suffix)):
            return "DENYLISTED"
        for pattern in deny_slow:
            if ApprovalEngine._match_pattern(pattern, host, ips):
                return "DENYLISTED"
        if not (allow_exact or allow_suffix or allow_slow):
            return "UNCONFIGURED"
        if host in allow_exact or (allow_suffix and host.endswith(allow_suffix)):
            return "ALLOWLISTED"
        for pattern in allow_slow:
            if ApprovalEngine._match_pattern(pattern, host, ips):
                return "ALLOWLISTED"
        return "UNLISTED"

    def classify(self, project_id: str, target: str,
                 ips: list[str] | None = None) -> tuple[str, str]:
        try:
            host = normalise_host(target)
            ips = [str(i) for i in (ips or []) if i]
            # A bare IP target needs no resolution to match a CIDR rule. Without
            # this the common "allowlist a /16, scan an address inside it" case
            # was misreported as UNLISTED and forced a needless approval.
            if _is_ip(host) and host not in ips:
                ips.append(host)
            verdict = self._decide(self._rules(project_id), host, ips)
            if verdict == "DENYLISTED":
                return verdict, f"denylist rule matched {host}"
            if verdict == "UNCONFIGURED":
                return verdict, "no allowlist is configured for this project"
            if verdict == "ALLOWLISTED":
                return verdict, f"allowlist rule matched {host}"
            return verdict, f"{host} is not on the project allowlist"
        except Exception as exc:
            return "UNCONFIGURED", f"scope check failed closed: {exc}"

    # ---- decision matrix ----
    def evaluate(self, project_id: str, target: str, tier: str,
                 category: str = "task", ips: list[str] | None = None,
                 requester: str = "operator", action: str = "") -> Evaluation:
        if tier not in TIERS:
            return Evaluation(PROMPT, "UNCONFIGURED", "invalid risk tier; failing closed",
                              "T1", {"error": "invalid tier"})
        try:
            classification, why = self.classify(project_id, target, ips)
            if classification == "DENYLISTED":
                return Evaluation(BLOCK, classification,
                                  f"blocked: {why}; a denylist always wins", tier,
                                  {"override_available": True})
            if classification == "UNCONFIGURED":
                return Evaluation(PROMPT, classification,
                                  f"approval required: {why}", tier)
            if tier in ("T0", "T1"):
                if classification == "ALLOWLISTED":
                    return Evaluation(PERMIT, classification,
                                      f"permitted in approved scope ({why})", tier)
                if self._auto_covers(project_id, classification, tier):
                    return Evaluation(PERMIT, classification,
                                      f"auto-approved unlisted {tier} target ({why})", tier,
                                      {"auto": True})
                return Evaluation(PROMPT, classification,
                                  f"approval required: {why}", tier)
            # T2 and above are always their own decision; auto-approve only if
            # the operator deliberately enabled that exact tier.
            if self._auto_covers(project_id, classification, tier):
                return Evaluation(PERMIT, classification,
                                  f"auto-approved {tier} under explicit policy", tier,
                                  {"auto": True})
            return Evaluation(PROMPT, classification,
                              f"{tier} action requires explicit approval: {why}", tier)
        except Exception as exc:
            return Evaluation(PROMPT, "UNCONFIGURED",
                              f"approval check failed closed: {exc}", tier)

    def _auto_covers(self, project_id: str, classification: str, tier: str) -> bool:
        sec = self.config.get("security", {}) or {}
        level = str(sec.get("auto_approve_level", "OFF")).upper()
        if level not in AUTO_LEVELS or level == "OFF":
            return False
        # Anything outside the approved allowlist is a human decision, always.
        # Auto-approval can only ever cover targets the project allowlist has
        # already authorised; it can never stand in for a human on an unlisted
        # target or on a project with no allowlist at all.
        if classification != "ALLOWLISTED":
            return False
        if sec.get("auto_project_id") not in ("", project_id):
            return False
        if classification not in sec.get("auto_approve_classifications", []):
            return False
        if tier not in sec.get("auto_approve_tiers", []):
            return False
        if tier in ("T4", "T5") and not sec.get("dangerous_auto_confirmed", False):
            return False
        return True

    @staticmethod
    def within_allowlist(project_id: str, target: str, ips: list[str] | None = None,
                         db: Database | None = None) -> bool:
        """True only when the target is positively matched by the allowlist.

        This is the single predicate every execution path must consult before
        touching a target. It fails closed: an empty allowlist, an unmatched
        host, a denylist match or any exception all return ``False``.
        """
        if db is None:
            return False
        try:
            rules = ApprovalEngine._rules_static(db, project_id)
        except Exception:
            return False
        host = normalise_host(target)
        ips = [str(i) for i in (ips or []) if i]
        return ApprovalEngine._decide(rules, host, ips) == "ALLOWLISTED"

    # ---- requests ----
    def submit(self, *, project_id: str, requester: str, category: str, action: str,
               target: str, tier: str, reason: str = "", scope: str = "",
               evidence: str = "", rollback: str = "", expires: str = "",
               ips: list[str] | None = None,
               timeout: float | None = None,
               campaign_id: str = "") -> ApprovalRequest:
        evaluation = self.evaluate(project_id, target, tier, category, ips, requester, action)
        req = ApprovalRequest(
            id="apr-" + uuid.uuid4().hex[:12], ts=_utc(), requester=requester,
            category=category, action=action, target=target,
            scope=scope or target, tier=tier, classification=evaluation.classification,
            reason=reason or evaluation.reason, evidence=evidence, rollback=rollback,
            expires=expires, project_id=project_id, campaign_id=campaign_id,
        )
        if evaluation.decision == PERMIT:
            req.status = "APPROVED"
            req.decision = "PERMIT"
            req.reviewer = "policy"
            req.decided = _utc()
            req.auto = 1 if evaluation.detail.get("auto") else 0
        elif evaluation.decision == BLOCK:
            req.status = "BLOCKED"
            req.decision = BLOCK
            req.comments = evaluation.reason
        else:
            req.status = "PENDING"
        self.db.add_approval(req.as_dict())
        self.db.audit(requester, f"approval.{req.status.lower()}", {
            "id": req.id, "tier": req.tier, "classification": req.classification,
            "action": action, "target": target, "reason": req.reason,
        })
        with self._lock:
            self._cache[req.id] = req
            self._waiters[req.id] = threading.Event()
        if req.status == "PENDING":
            self._notify(self._on_request, req)
        else:
            self._notify(self._on_resolved, req)
        if req.status == "PENDING" and timeout and timeout > 0:
            self._waiters[req.id].wait(timeout)
            current = self.get(req.id)
            if current and current.status == "PENDING":
                self.reject(req.id, "system:timeout", "approval expired")
                current = self.get(req.id)
            return current or req
        return req

    def _notify(self, callback: Callable[[ApprovalRequest], None] | None,
                req: ApprovalRequest) -> None:
        if callback is not None:
            try:
                callback(req)
            except Exception:
                logging.getLogger("zeus.security").warning(
                    "approval callback failed for %s", req.id, exc_info=True)
        for consumer in self.consumers():
            try:
                consumer(req)
            except Exception:
                # A decision that reached the database but not its consumer is a
                # bug worth seeing: silence here hides a parked call forever.
                logging.getLogger("zeus.security").warning(
                    "approval consumer %r failed for %s", consumer, req.id,
                    exc_info=True)

    def set_on_resolved(self, callback: Callable[[ApprovalRequest], None] | None) -> None:
        """Install the consumer that turns a human decision into engine work.

        The gate is only a decision recorder on its own: without a consumer an
        approved request changes a row and nothing runs. The application wires
        the campaign dispatcher here (see ``zeus.validation``), so an approval
        reaches the engine even when no worker thread is waiting on it.

        Adding a consumer never drops the ones already registered: use
        :meth:`attach_consumer` for that. This method replaces only the private
        callback slot, which stays for callers that want a single listener.
        """
        self._on_resolved = callback

    def attach_consumer(self, consumer) -> object:
        """Register an additional consumer of every resolved request.

        Consumers are kept for the life of the gate, so a later ``install()``
        or ``set_on_resolved`` can never silently unhook machine control: a
        parked desktop call would otherwise wait for a decision nobody delivers.
        """
        if consumer is None:
            return None
        with self._consumers_lock:
            if consumer not in self._consumers:
                self._consumers.append(consumer)
        return consumer

    def detach_consumer(self, consumer) -> bool:
        with self._consumers_lock:
            if consumer in self._consumers:
                self._consumers.remove(consumer)
                return True
        return False

    def consumers(self) -> list:
        with self._consumers_lock:
            return list(self._consumers)

    def record_execution(self, approval_id: str, status: str, detail: str = "") -> None:
        """Store what the engine did with this decision, for the gate to show."""
        note = str(detail or "")[:500]
        status = str(status or "")[:40]
        try:
            self.db.update_approval(approval_id, execution_status=status,
                                    execution_detail=note)
            self.db.add_approval_event(approval_id, "EXECUTION", "engine", note)
        finally:
            self._invalidate(approval_id)

    def get(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            if approval_id in self._cache:
                return self._cache[approval_id]
        row = self.db.query_one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if not row:
            return None
        req = ApprovalRequest.from_row(row)
        with self._lock:
            self._cache[req.id] = req
        return req

    def pending(self) -> list[ApprovalRequest]:
        rows = self.db.approvals("PENDING", 500)
        reqs = [ApprovalRequest.from_row(r) for r in rows]
        return sorted(reqs, key=lambda r: (-TIER_ORDER.get(r.tier, 0), r.ts))

    def pending_count(self) -> int:
        row = self.db.query_one("SELECT COUNT(*) AS n FROM approvals WHERE status='PENDING'")
        return int(row["n"]) if row else 0

    def history(self, limit: int = 300) -> list[ApprovalRequest]:
        return [ApprovalRequest.from_row(r) for r in self.db.approvals(None, limit)]

    def _invalidate(self, approval_id: str) -> None:
        with self._lock:
            self._cache.pop(approval_id, None)

    def approve(self, approval_id: str, reviewer: str = "operator",
                comments: str = "", remember: str = "") -> ApprovalRequest:
        req = self.get(approval_id)
        if not req:
            raise KeyError(approval_id)
        if req.status != "PENDING":
            raise ValueError(f"request is {req.status}, not pending")
        # A human decision is the whole point of the gate: no agent identity may
        # act as reviewer, whether for its own request or anyone else's.
        if _is_agent(reviewer):
            raise PermissionError("an agent cannot approve a request; a human must decide")
        if req.requester.startswith("agent:") and reviewer == req.requester:
            raise PermissionError("an agent cannot approve its own request")
        self.db.update_approval(approval_id, status="APPROVED", decision="APPROVE",
                                reviewer=reviewer, decided=_utc(), comments=comments)
        self.db.add_approval_event(approval_id, "APPROVE", reviewer,
                                   comments=comments, remembered=remember)
        self.db.audit(reviewer, "approval.approved", {
            "id": approval_id, "tier": req.tier, "classification": req.classification,
            "action": req.action, "remember": remember,
        })
        self._invalidate(approval_id)
        updated = self.get(approval_id)
        assert updated
        self._wake(approval_id)
        self._notify(self._on_resolved, updated)
        return updated

    def reject(self, approval_id: str, reviewer: str = "operator",
               comments: str = "") -> ApprovalRequest:
        req = self.get(approval_id)
        if not req:
            raise KeyError(approval_id)
        if req.status != "PENDING":
            raise ValueError(f"request is {req.status}, not pending")
        self.db.update_approval(approval_id, status="REJECTED", decision="REJECT",
                                reviewer=reviewer, decided=_utc(), comments=comments)
        self.db.add_approval_event(approval_id, "REJECT", reviewer, comments=comments)
        self.db.audit(reviewer, "approval.rejected", {
            "id": approval_id, "reason": comments, "action": req.action,
        })
        self._invalidate(approval_id)
        updated = self.get(approval_id)
        assert updated
        self._wake(approval_id)
        self._notify(self._on_resolved, updated)
        return updated

    def cancel(self, approval_id: str, requester: str = "operator") -> ApprovalRequest:
        req = self.get(approval_id)
        if not req:
            raise KeyError(approval_id)
        if req.status != "PENDING":
            return req
        self.db.update_approval(approval_id, status="CANCELLED", decision="CANCEL",
                                reviewer=requester, decided=_utc())
        self.db.add_approval_event(approval_id, "CANCEL", requester)
        self.db.audit(requester, "approval.cancelled", {"id": approval_id})
        self._invalidate(approval_id)
        updated = self.get(approval_id)
        assert updated
        self._wake(approval_id)
        self._notify(self._on_resolved, updated)
        return updated

    def wait(self, approval_id: str, timeout: float | None = None) -> ApprovalRequest | None:
        """Block until the request resolves or the configured timeout expires.

        When ``security.approval_timeout_seconds`` is greater than zero it bounds
        the wait (and a shorter explicit ``timeout`` still wins). On expiry the
        request is expired and rejected, so it can never be approved later.
        """
        req = self.get(approval_id)
        if not req:
            return None
        if req.status != "PENDING":
            return req
        configured = self._timeout_seconds()
        limits = [value for value in (timeout, configured) if value is not None]
        limit = min(limits) if limits else None
        with self._lock:
            event = self._waiters.setdefault(approval_id, threading.Event())
        resolved = event.wait(limit)
        if not resolved and limit is not None:
            try:
                self.reject(approval_id, "operator", "approval timed out")
            except (KeyError, ValueError):
                pass
            self.db.audit("system", "approval.timeout", {"approval_id": approval_id,
                                                         "seconds": limit})
        return self.get(approval_id)

    def _timeout_seconds(self) -> float | None:
        try:
            value = float(self.config.get("security.approval_timeout_seconds", 0) or 0)
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    def _wake(self, approval_id: str) -> None:
        with self._lock:
            event = self._waiters.get(approval_id)
            if event:
                event.set()

    # ---- auto-approve controls ----
    def auto_state(self) -> dict:
        sec = self.config.get("security", {}) or {}
        return {
            "level": str(sec.get("auto_approve_level", "OFF")),
            "tiers": list(sec.get("auto_approve_tiers", [])),
            "classifications": list(sec.get("auto_approve_classifications", [])),
            "project_id": sec.get("auto_project_id", ""),
        }

    def arm_auto(self, level: str, tiers: list[str], classifications: list[str],
                 project_id: str = "", dangerous_confirmed: bool = False,
                 actor: str = "operator") -> None:
        # Agents may never widen their own permissions; only a human arms auto.
        if _is_agent(actor):
            raise PermissionError("an agent cannot change auto-approval settings")
        level = level.upper()
        if level not in AUTO_LEVELS:
            raise ValueError("invalid auto-approve level")
        tiers = [t for t in tiers if t in TIERS]
        # Only allowlisted targets can ever be auto-covered; accepting UNLISTED
        # here would store a setting that silently does nothing.
        classifications = [c for c in classifications if c == "ALLOWLISTED"]
        if not tiers:
            tiers = ["T0", "T1"]
        if not classifications:
            classifications = ["ALLOWLISTED"]
        if any(t in ("T4", "T5") for t in tiers) and not dangerous_confirmed:
            raise PermissionError("T4/T5 auto-approve needs explicit one-time confirmation")
        self.config.update({"security": {
            "auto_approve_level": level,
            "auto_approve_tiers": tiers,
            "auto_approve_classifications": classifications,
            "auto_project_id": project_id,
            "dangerous_auto_confirmed": bool(dangerous_confirmed),
        }})
        self.db.audit(actor, "auto_approve.armed", {
            "level": level, "tiers": tiers, "classifications": classifications,
            "project_id": project_id,
        })

    def kill_switch(self, actor: str = "operator") -> None:
        """Disarm auto-approval and cancel every pending request."""
        self.config.update({"security": {"auto_approve_level": "OFF"}})
        cancelled = 0
        for request in self.pending():
            try:
                self.cancel(request.id, actor)
                cancelled += 1
            except Exception:
                continue
        self.db.audit(actor, "auto_approve.killed",
                      {"level": "OFF", "cancelled": cancelled})

    def armed(self) -> bool:
        return self.auto_state()["level"] != "OFF"


class ScopeDenied(PermissionError):
    """Raised when work is attempted against a target the allowlist does not cover."""


class ExecutionScope:
    """Central execution guard consulted by every path that touches a target.

    Existing behaviour is preserved exactly: a target inside the allowlist needs
    no further decision, and a denylisted target is refused outright. The single
    change is that everything else -- an out-of-allowlist target, or a project
    with no allowlist configured -- must be approved by a human for that target
    before any work is attempted. Auto-approval never covers it.

    Approvals are scoped to the exact target and action, so a grant for one
    target cannot be replayed against another, and a grant is only honoured
    while it is still the most recent decision for that request.
    """

    def __init__(self, db: Database, approvals: ApprovalEngine):
        self.db = db
        self.approvals = approvals
        self._lock = threading.RLock()

    # ---- decisions ----------------------------------------------------
    def authorise(self, project_id: str, target: str, action: str, tier: str,
                  *, requester: str = "operator", ips: list[str] | None = None,
                  reason: str = "", evidence: str = "",
                  category: str = "operation",
                  campaign_id: str = "") -> Evaluation:
        """Decide whether ``action`` may run against ``target`` right now.

        Returns the decision plus the approval request, so a caller that gets
        ``PENDING`` can block on it rather than guessing.
        """
        try:
            evaluation = self.approvals.evaluate(
                project_id, target, tier, category, ips, requester, action)
        except Exception as exc:  # fail closed
            return Evaluation(BLOCK, "UNCONFIGURED",
                              f"scope check failed closed: {exc}", tier)
        if evaluation.decision == BLOCK:
            return evaluation
        if evaluation.decision == PERMIT:
            # Allowlisted T0/T1 keep their fast path, and an allowlisted T2+
            # action only gets here when explicit auto-approval policy covers
            # that tier. The allowlist alone never bypasses the tier matrix.
            return Evaluation(PERMIT, evaluation.classification, evaluation.reason,
                              tier, dict(evaluation.detail))
        # A human must decide for this exact target, action and tier.
        try:
            request = self.approvals.submit(
                project_id=project_id, requester=requester, category=category,
                action=action, target=target, tier=tier, ips=ips,
                reason=(reason or "") + (f" ({evaluation.reason})" if evaluation.reason else ""),
                evidence=evidence,
                rollback="No target state is modified by this request.",
                campaign_id=campaign_id)
        except Exception as exc:
            return Evaluation(BLOCK, evaluation.classification,
                              f"approval request failed closed: {exc}", tier)
        if request.status == "APPROVED":
            return Evaluation(PERMIT, request.classification,
                              f"approved by human for {request.target}", tier,
                              {"approval_id": request.id, "human": True})
        if request.status == "BLOCKED":
            return Evaluation(BLOCK, request.classification, request.comments, tier,
                              {"approval_id": request.id})
        return Evaluation(PROMPT, request.classification,
                          f"awaiting human approval for {request.target}", tier,
                          {"approval_id": request.id, "request": request})

    def gate(self, project_id: str, *, target: str, tier: str, action: str,
             reason: str = "", evidence: str = "", category: str = "operation",
             ips: list[str] | None = None, requester: str = "operator",
             poll: Callable[[], bool] | None = None,
             poll_interval: float = 0.5) -> Evaluation:
        """Adjudicate an action, blocking only when a human decision is needed.

        In-scope targets return PERMIT immediately, so the fast path is
        unchanged. An out-of-allowlist target creates an approval request and
        waits for the decision (honouring cancellation between polls). Returns a
        final ``PERMIT``/``BLOCK``/``REJECTED`` evaluation - never ``PENDING``.
        """
        decision = self.authorise(project_id, target, action, tier,
                                  requester=requester, ips=ips, reason=reason,
                                  evidence=evidence, category=category)
        approval_id = decision.detail.get("approval_id")
        if decision.decision != PROMPT or not approval_id:
            return decision
        while True:
            if poll is not None and poll():
                try:
                    self.approvals.cancel(approval_id, f"{requester}:cancelled")
                except Exception:
                    pass
                return Evaluation("CANCELLED", decision.classification,
                                  "cancelled before a decision was made", tier,
                                  {"approval_id": approval_id})
            current = self.approvals.wait(approval_id, poll_interval)
            if current is None:
                return Evaluation(BLOCK, decision.classification,
                                  "approval request disappeared", tier,
                                  {"approval_id": approval_id})
            if current.status == "PENDING":
                continue
            if current.status == "APPROVED":
                return Evaluation(PERMIT, current.classification,
                                  f"approved by {current.reviewer} for {current.target}",
                                  tier, {"approval_id": approval_id, "human": True})
            return Evaluation(current.status, current.classification,
                              current.comments or f"{current.status.lower()} by "
                              f"{current.reviewer or 'system'}", tier,
                              {"approval_id": approval_id})

    def require(self, project_id: str, target: str, action: str, tier: str,
                *, timeout: float | None = None, **kwargs) -> Evaluation:
        """``authorise`` plus a bounded wait when a human decision is pending.

        Raises :class:`ScopeDenied` unless the work ends up permitted. Callers
        that must not block should use :meth:`authorise` directly.
        """
        decision = self.authorise(project_id, target, action, tier, **kwargs)
        if decision.decision == PROMPT and decision.detail.get("approval_id"):
            request = self.approvals.wait(decision.detail["approval_id"], timeout)
            if request is None:
                raise ScopeDenied(f"{target}: approval request disappeared")
            if request.status != "APPROVED":
                raise ScopeDenied(f"{target}: {request.status.lower()} by "
                                  f"{request.reviewer or 'system'}")
            decision = Evaluation(PERMIT, request.classification,
                                  f"approved by {request.reviewer} for {request.target}",
                                  tier, {"approval_id": request.id, "human": True})
        if decision.decision != PERMIT:
            raise ScopeDenied(f"{target}: {decision.reason}")
        return decision

    # ---- verification of an existing grant ----------------------------
    def verify_grant(self, approval_id: str, project_id: str, target: str) -> tuple[bool, str]:
        """Re-check that a recorded approval still authorises this target.

        Guards against reuse: the approval must exist, be APPROVED, belong to
        the same project, name the same target, and not have been superseded by
        a later decision.
        """
        if not approval_id:
            return False, "no approval reference"
        try:
            row = self.db.query_one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        except Exception as exc:
            return False, f"approval lookup failed: {exc}"
        if not row:
            return False, f"approval {approval_id} not found"
        if str(row.get("status")) != "APPROVED":
            return False, f"approval is {row.get('status')}"
        if str(row.get("project_id") or "") != str(project_id):
            return False, "approval belongs to a different project"
        if normalise_host(row.get("target") or "") != normalise_host(target):
            return False, "approval names a different target"
        # Any reversal ever recorded invalidates the grant. Checking only the
        # newest event would let an execution note written afterwards mask a
        # cancellation, so the whole history is consulted.
        reversed_row = self.db.query_one(
            "SELECT decision FROM approval_events WHERE approval_id=? "
            "AND UPPER(decision) IN ('REJECT','CANCEL') LIMIT 1", (approval_id,))
        if reversed_row:
            return False, "approval was subsequently reversed"
        return True, "grant valid"

    def guard(self, project_id: str, target: str, ips: list[str] | None = None) -> None:
        """Raise unless ``target`` is inside the allowlist (denylist always wins)."""
        if not self.approvals.within_allowlist(project_id, target, ips, self.db):
            raise ScopeDenied(
                f"{normalise_host(target)} is not covered by this project's "
                f"allowlist; out-of-scope work needs an explicit human approval")
