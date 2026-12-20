"""Per-call human approval for gated capabilities.

``ApiServer`` asks an ``approvals(capability) -> bool`` callback before running a
``requires_human`` capability. That callback is synchronous, while a real human
decision arrives seconds or minutes later from the interface. This channel
bridges the two:

* the server's call is parked on a condition variable (no polling);
* an :class:`ApprovalRequest` is raised in the existing approval queue, so it
  appears in the APPROVALS workspace like every other decision, and granting it
  is a human action recorded in the hash-chained audit log;
* approving wakes the parked call, which then runs exactly once.

Approvals are single-use: they are consumed by the call they authorised, so a
grant can never be replayed against a different argument set. The request text
includes the arguments, so the human sees precisely what they are approving.
"""
from __future__ import annotations

import json
import threading
from typing import Any, Callable

# A gated call waits this long for a human before being abandoned.
DEFAULT_WAIT_SECONDS = 120.0

# Operator-configurable autonomy for machine control. The switch is a literal
# ``True`` in the config; anything else (missing, "true", 1) leaves the human
# gate exactly as it was. The allowed capabilities default to the three
# machine-control families and can only be narrowed.
AUTONOMY_CONFIG_KEY = "security.autonomous_control"
AUTONOMY_CAPABILITIES_KEY = "security.autonomous_capabilities"
AUTONOMY_CAPABILITIES = ("desktop.control", "desktop.system", "desktop.command")
AUTONOMY_DEFAULT_CAPABILITIES = list(AUTONOMY_CAPABILITIES)


class ApprovalChannel:
    """Raise, wait for, and consume one human approval per gated call."""

    def __init__(self, approval_engine, *, default_wait: float = DEFAULT_WAIT_SECONDS,
                 project_id: Callable[[], str] | None = None,
                 config=None, audit: Callable[[str, dict], None] | None = None):
        self.engine = approval_engine
        self.default_wait = float(default_wait)
        self._project_id = project_id or (lambda: "")
        # The live config object (read on every call, never captured once) and
        # an optional audit sink. Without a config there is no autonomy switch,
        # so every gated call keeps waiting for a human.
        self._config = config
        self._audit = audit
        self._autonomous_grants = 0
        self._autonomous_refusals = 0
        self._lock = threading.Lock()
        self._waiting: dict[str, dict[str, Any]] = {}
        self._pending: list[str] = []
        self._decisions: dict[str, bool] = {}
        self._on_change: Callable[[], None] | None = None
        self._last_error = ""
        self.raised = 0
        self.granted = 0
        self.denied = 0

    # ---- interface hooks ----------------------------------------------
    def set_on_change(self, callback: Callable[[], None] | None) -> None:
        """Install a UI notifier fired whenever the queue length changes."""
        with self._lock:
            self._on_change = callback

    def _changed(self) -> None:
        with self._lock:
            callback = self._on_change
        if callback is None:
            return
        try:
            callback()
        except Exception:
            pass

    # ---- reporting ----------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """Live state for the CONTROL workspace: who is waiting and on what."""
        with self._lock:
            rows = []
            for approval_id in self._pending:
                entry = self._waiting.get(approval_id) or {}
                rows.append({
                    "approval_id": approval_id,
                    "capability": entry.get("capability", ""),
                    "arguments": dict(entry.get("arguments") or {}),
                })
            return {"waiting": rows, "raised": self.raised, "granted": self.granted,
                    "denied": self.denied, "last_error": self._last_error,
                    "connected": self.engine is not None,
                    "autonomous_grants": self._autonomous_grants,
                    "autonomous_refusals": self._autonomous_refusals}

    # ---- server-side --------------------------------------------------
    def __call__(self, capability: str, arguments: dict | None = None,
                 request: dict | None = None) -> bool:
        """Block until a human decides, or the wait expires.

        Returning ``True`` only once: the grant is consumed here. ``request`` is
        the boundary's own description of the call (who asked, which method), so
        the queue shows the real requester instead of a fixed label.
        """
        if self.engine is None:
            return False
        arguments = dict(arguments or {})
        detail = dict(request or {})
        verdict, reason = self._autonomy(capability, arguments, detail)
        if verdict is True:
            with self._lock:
                self._autonomous_grants += 1
            self._record_autonomous("granted", capability, arguments, detail, reason)
            return True
        if verdict is False:
            # Configured autonomy that does not cover this call: refuse at once
            # instead of parking a request no human is watching, and leave a
            # record of what was refused and why.
            with self._lock:
                self._autonomous_refusals += 1
            self._record_autonomous("refused", capability, arguments, detail, reason)
            return False
        try:
            raised = self._raise(capability, arguments, detail)
        except Exception as exc:
            # Fail closed and loud: an approval that cannot be raised must never
            # read as a silent yes.
            with self._lock:
                self._last_error = f"{type(exc).__name__}: {exc}"
            return False
        event = threading.Event()
        with self._lock:
            self._waiting[raised.id] = {"event": event, "capability": capability,
                                        "arguments": arguments}
            self._pending.append(raised.id)
            self.raised += 1
        self._changed()
        # A policy verdict that already landed is not a human approval: only a
        # PENDING request that a human later resolves can authorise the call.
        if str(getattr(raised, "status", "")) != "PENDING":
            with self._lock:
                self._waiting.pop(raised.id, None)
                if raised.id in self._pending:
                    self._pending.remove(raised.id)
                self.denied += 1
                self._last_error = (f"gate answered {raised.status!r} without a human "
                                    f"decision; refusing")
            self._changed()
            return False
        try:
            decided = event.wait(self.default_wait)
            with self._lock:
                granted = self._decisions.pop(raised.id, False)
                if granted:
                    self.granted += 1
                else:
                    self.denied += 1
        finally:
            with self._lock:
                self._waiting.pop(raised.id, None)
                if raised.id in self._pending:
                    self._pending.remove(raised.id)
        # ctx.approvals_changed wakes the APPROVALS view and the status chip.
        if not decided:
            try:
                self.engine.cancel(raised.id, "approval window expired")
            except Exception:
                pass
            self._changed()
            return False
        self._changed()
        return bool(granted)

    # ---- operator-configured autonomy ---------------------------------
    def _setting(self, key: str):
        if self._config is None:
            return None
        try:
            return self._config.get(key)
        except Exception:
            return None

    def autonomy_enabled(self) -> bool:
        return self._setting(AUTONOMY_CONFIG_KEY) is True

    def autonomous_capabilities(self) -> tuple[str, ...]:
        if not self.autonomy_enabled():
            return ()
        configured = self._setting(AUTONOMY_CAPABILITIES_KEY)
        if isinstance(configured, (list, tuple)):
            narrowed = tuple(str(name) for name in configured
                             if str(name) in AUTONOMY_CAPABILITIES)
            return narrowed
        return AUTONOMY_CAPABILITIES

    def _autonomy(self, capability: str, arguments: dict, detail: dict):
        """Policy verdict for one gated call under ``security.autonomous_control``.

        ``None`` means "no autonomous verdict": the call goes to a human exactly
        as before. ``True`` grants it without a human. ``False`` refuses it
        immediately because autonomy is on but this call is not covered - that
        refusal is deliberate, so a caller cannot mistake it for a timeout.
        """
        if not self.autonomy_enabled():
            return None, ""
        if capability not in self.autonomous_capabilities():
            return False, (f"{capability} is not in {AUTONOMY_CAPABILITIES_KEY}")
        # Desktop control keeps every target and refusal rule; autonomy only
        # replaces the human click, never the action's own validation.
        if capability == "desktop.command":
            # Import the class from its own module: ``desktop_control.__dict__``
            # may hold a test double, and a deny check must never depend on one.
            try:
                from importlib import import_module
                module = import_module("zeus.desktop_control")
                module._ORIGINAL_DESKTOP_CONTROL.check_command(
                    str(arguments.get("command", "")))
            except Exception as exc:
                return False, f"command refused by denylist: {exc}"
        return True, "security.autonomous_control is enabled for machine control"

    def _record_autonomous(self, outcome: str, capability: str, arguments: dict,
                           detail: dict, reason: str) -> None:
        if self._audit is None:
            return
        try:
            self._audit("approval.autonomous", {"outcome": outcome,
                                                "capability": capability,
                                                "method": detail.get("method", ""),
                                                "actor": detail.get("actor", ""),
                                                "role": detail.get("role", ""),
                                                "arguments": dict(arguments),
                                                "reason": reason})
        except Exception:
            pass

    def _raise(self, capability: str, arguments: dict, detail: dict | None = None):
        # The reason names the exact arguments, so the operator approves the
        # action they can see, not a vague capability name.
        payload = json.dumps(arguments, sort_keys=True, default=str)[:1200]
        method = str((detail or {}).get("method") or "")
        who = str((detail or {}).get("actor") or "operator")
        role = str((detail or {}).get("role") or "operator")
        label = f"{capability}.{method}" if method else capability
        return self.engine.submit(
            project_id=self._project_id() or "",
            requester=f"agent:control ({who}/{role})",
            category="desktop",
            action=f"{label} {payload}",
            target=capability,
            tier="T3",
            reason=(f"Machine control: approve '{label}' called by {who} "
                    f"({role}) with these exact arguments.\n{payload}"),
            evidence="Approving runs the action once, immediately.",
            rollback="A desktop action may not be reversible; approving accepts that.",
        )

    # ---- interface-side -----------------------------------------------
    def waiting(self) -> list[str]:
        with self._lock:
            return list(self._pending)

    def resolve(self, approval_id: str, granted: bool) -> bool:
        """Called by the gate when a human decides. Wakes the parked call.

        Never logs while holding ``_lock``: the caller (``observe``) already
        holds it, and ``_waiting`` is only safe to read under it.
        """
        with self._lock:
            entry = self._waiting.get(approval_id)
            if entry is None:
                return False
            self._decisions[approval_id] = bool(granted)
            entry["event"].set()
        return True

    def observe(self, request) -> bool:
        """Wire to ``ApprovalEngine.set_on_resolved`` to feed the channel."""
        status = str(getattr(request, "status", "") or "")
        if status == "APPROVED":
            granted = True
        elif status in ("REJECTED", "CANCELLED", "EXPIRED", "BLOCKED"):
            granted = False
        else:
            return False
        # Match on the raised id, not on the category: the gate is shared with
        # every other desktop request, and only ours may wake our call.
        return self.resolve(getattr(request, "id", ""), granted)

    def observe_and_report(self, request) -> dict:
        """Consumer that reports what it did, so the log never stays silent."""
        approval_id = str(getattr(request, "id", "") or "")
        if approval_id not in self._waiting:
            return {"handled": False, "detail": f"{approval_id or 'request'} is not a "
                                                f"parked desktop call"}
        if not self.observe(request):
            return {"handled": False,
                    "detail": f"{approval_id} is {getattr(request, 'status', '')}"}
        status = str(getattr(request, "status", "") or "")
        return {"handled": True, "detail": f"desktop call {approval_id} "
                                           f"{status.lower()}"}


__all__ = ["ApprovalChannel"]
