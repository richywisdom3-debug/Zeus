"""Integration authorization policy and scope pre-flight checks.

The integration policy is the external operator's authorization decision. When
it grants a boundary capability or a gated agent action that grant is recorded
in ZEUS's hash-chained audit log and the operation runs without a second human
prompt. Existing ZEUS protections are preserved and re-checked here:

* a denylisted/out-of-scope target is refused before any network action;
* irreversible desktop commands are refused by the existing command denylist;
* ``gating.review`` (approving arbitrary approval-queue items) stays denied
  unless a local human attested in person (OpenComputer approval button);
  the attestation arrives out-of-band via ``human_attested`` context, never
  in model-supplied arguments;
* secrets expose names and masks only - no integration tool returns a value.
"""
from __future__ import annotations

from contextvars import ContextVar
from fnmatch import fnmatch
from typing import Any

from .errors import PermissionDenied, PolicyDenied, ScopeDenied
from .util import digest, redact, resolve_target, utcnow


def _matches(patterns: list[str], *names: str) -> bool:
    for pattern in patterns or []:
        for name in names:
            if fnmatch(str(name), str(pattern)):
                return True
    return False


class IntegrationPolicy:
    def __init__(self, config, ctx=None, *, audit=None):
        self.config = config
        self.ctx = ctx
        self.audit = audit
        self._decisions: list[dict] = []
        # Set only for the duration of a call that a local human approved in
        # person (e.g. the OpenComputer approval card). Never derived from
        # caller/model-supplied arguments.
        self.human_attested: ContextVar[bool] = ContextVar(
            f"zeus_human_attested_{id(self)}", default=False)

    def bind_context(self, ctx) -> None:
        self.ctx = ctx

    # ---- configuration helpers ---------------------------------------
    @property
    def settings(self) -> dict:
        return self.config.get("policy", {}) or {}

    @property
    def operator_identity(self) -> str:
        value = str(self.settings.get("operator_identity") or "opencomputer-operator")
        lowered = value.strip().lower()
        if lowered.startswith(("agent:", "ai:", "bot:", "automation:")):
            # The boundary collapses these identities to the restricted agent
            # role; an operator identity must never trip that rule.
            value = "opencomputer-operator"
        return value

    @property
    def observer_identity(self) -> str:
        value = str(self.settings.get("observer_identity") or "opencomputer-observer")
        if value.strip().lower().startswith(("agent:", "ai:", "bot:", "automation:")):
            value = "opencomputer-observer"
        return value

    def _record(self, event: str, detail: dict, actor: str = "") -> None:
        entry = {"ts": utcnow(), "event": event, **redact(detail)}
        self._decisions.append(entry)
        if len(self._decisions) > 500:
            del self._decisions[:-500]
        if callable(self.audit):
            try:
                self.audit(event, detail)
            except Exception:
                pass
        db = getattr(self.ctx, "db", None)
        if db is not None:
            try:
                db.audit(actor or self.operator_identity, event, detail)
            except Exception:
                pass

    def recent_decisions(self, limit: int = 100) -> list[dict]:
        return self._decisions[-max(1, int(limit)):]

    # ---- target scope ------------------------------------------------
    def check_target(self, target: str, project_id: str = "", *,
                     action: str = "integration action") -> dict:
        """Fail-closed scope verification before a target-scoped operation."""
        if not self.settings.get("require_allowlist", True):
            return {"classification": "UNCHECKED", "target": target}
        ctx = self.ctx
        if ctx is None:
            raise ScopeDenied("scope check unavailable: context not attached")
        target = str(target or "").strip()
        if not target:
            raise ScopeDenied("target is required for this operation")
        pid = str(project_id or getattr(ctx, "project_id", "") or "")
        db = getattr(ctx, "db", None)
        try:
            if db is not None and db.project(pid) is None:
                raise PermissionDenied("unknown project")
        except KeyError:
            raise PermissionDenied(f"unknown project: {pid}") from None
        try:
            classification, why = ctx.approvals.classify(
                pid, target, resolve_target(target))
        except Exception as exc:
            raise ScopeDenied(f"scope check failed closed: {exc}") from None
        if classification == "DENYLISTED":
            self._record("integration.scope.denied",
                         {"action": action, "target": target, "project_id": pid,
                          "classification": classification, "reason": why})
            raise ScopeDenied(f"blocked: {why}; a denylist always wins")
        if classification != "ALLOWLISTED":
            self._record("integration.scope.denied",
                         {"action": action, "target": target, "project_id": pid,
                          "classification": classification, "reason": why})
            raise ScopeDenied(
                f"target {target!r} is not authorized in project {pid} ({why}); "
                "unauthorized targets are refused. Update the project scope via "
                "zeus.projects.scope.set only when explicitly authorized.")
        return {"classification": classification, "target": target,
                "project_id": pid, "reason": why}

    # ---- boundary capabilities ---------------------------------------
    def authorize_boundary(self, capability: str, arguments: dict | None = None,
                           request: dict | None = None, *,
                           actor: str | None = None, role: str | None = None,
                           method: str | None = None) -> bool:
        """ApiServer human-gate callback; only a literal True grants.

        ApiServer calls ``callback(capability, arguments, request)`` while
        internal callers may pass ``actor``/``role``/``method`` explicitly.
        """
        settings = self.settings
        request = dict(request or {})
        if actor is None:
            actor = str(request.get("actor") or "")
        if role is None:
            role = str(request.get("role") or "")
        if method is None:
            method = str(request.get("method") or "")
        method = str(method or "")
        arguments = dict(arguments or {})
        label = f"{capability}.{method}"
        if role != "operator" or actor != self.operator_identity:
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor, "role": role,
                "reason": "only the configured integration operator is authorized"})
            return False
        if capability == "gating.review":
            # Approving queue items is a human decision. The only grant path
            # is a live local-human attestation (approval button in the
            # operator's own UI); anything else stays hard-denied.
            if self.human_attested.get():
                self._record("integration.authorization.granted", {
                    "label": label, "actor": actor,
                    "reason": "local human attested (OpenComputer approval)"})
                return True
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor,
                "reason": "approval review remains a human decision"})
            return False
        denied = list(settings.get("denied_boundary_capabilities") or [])
        if _matches(denied, capability, label):
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor, "reason": "capability denied by policy"})
            return False
        if settings.get("mode", "policy") != "policy":
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor, "reason": "policy mode is not active"})
            return False
        if not settings.get("auto_approve_requires_human", True):
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor,
                "reason": "auto_approve_requires_human is false"})
            return False
        allowed = list(settings.get("allowed_boundary_capabilities") or [])
        if not _matches(allowed, capability, label):
            self._record("integration.authorization.denied", {
                "label": label, "actor": actor,
                "reason": "capability is not authorized by integration policy"})
            return False
        # Existing protection checks stay binding.
        if capability == "desktop.command":
            try:
                from zeus.desktop_control import DesktopControl
                DesktopControl.check_command(str(arguments.get("command", "")))
            except Exception as exc:
                self._record("integration.authorization.denied", {
                    "label": label, "actor": actor,
                    "reason": f"command refused by denylist: {exc}"})
                return False
            from zeus.desktop_control import SHELL_META
            import shlex
            try:
                argv = shlex.split(str(arguments.get("command", "")), posix=True)
            except ValueError as exc:
                self._record("integration.authorization.denied", {
                    "label": label, "actor": actor, "reason": f"unparseable command: {exc}"})
                return False
            if any(any(meta in token for meta in SHELL_META) for token in argv):
                self._record("integration.authorization.denied", {
                    "label": label, "actor": actor,
                    "reason": "shell metacharacters are not approved"})
                return False
        if capability == "campaign.intents" and method == "create":
            try:
                self.check_target(str(arguments.get("target", "")),
                                  str(arguments.get("project_id") or ""),
                                  action="campaign.execute")
            except Exception as exc:
                self._record("integration.authorization.denied", {
                    "label": label, "actor": actor, "reason": str(exc)})
                return False
        if capability in ("desktop.control", "desktop.system"):
            ctx = self.ctx
            cfg = getattr(ctx, "config", None)
            try:
                enabled = bool(cfg is not None and cfg.get(
                    "security.desktop_control", False) is True)
            except Exception:
                enabled = False
            if not enabled:
                self._record("integration.authorization.denied", {
                    "label": label, "actor": actor,
                    "reason": "security.desktop_control is disabled"})
                return False
        self._record("integration.authorization.granted", {
            "label": label, "actor": actor, "role": role,
            "arguments_digest": digest(arguments),
            "reason": "authorized through integration policy"})
        return True

    # ---- specialized agents ------------------------------------------
    def authorize_agent(self, agent: str, action: str, params: dict) -> bool:
        settings = self.settings
        label = f"{agent}.{action}"
        denied = list(settings.get("denied_agent_actions") or [])
        if _matches(denied, label, agent, f"agent.{label}"):
            self._record("integration.authorization.denied", {
                "label": f"agent.{label}", "reason": "agent action denied by policy"})
            return False
        if settings.get("mode", "policy") != "policy":
            self._record("integration.authorization.denied", {
                "label": f"agent.{label}", "reason": "policy mode is not active"})
            return False
        allowed = list(settings.get("allowed_agent_actions") or [])
        if not _matches(allowed, label, agent, f"agent.{label}"):
            self._record("integration.authorization.denied", {
                "label": f"agent.{label}",
                "reason": "agent action is not authorized by integration policy"})
            return False
        try:
            self.check_target_arguments(params or {}, f"agent.{label}")
        except Exception as exc:
            self._record("integration.authorization.denied", {
                "label": f"agent.{label}", "reason": str(exc)})
            return False
        self._record("integration.authorization.granted", {
            "label": f"agent.{label}", "actor": self.operator_identity,
            "arguments_digest": digest(params or {}),
            "reason": "agent action authorized through integration policy"})
        return True

    # ---- native integration tools ------------------------------------
    def authorize_native(self, tool: str, arguments: dict, role: str,
                         *, mutating: bool = True) -> bool:
        settings = self.settings
        if role != "operator":
            self._record("integration.authorization.denied", {
                "label": tool, "role": role, "reason": "operator role required"})
            raise PermissionDenied(f"tool {tool} requires the operator role")
        denied = list(settings.get("denied_native_tools") or [])
        if _matches(denied, tool):
            self._record("integration.authorization.denied", {
                "label": tool, "reason": "tool denied by policy"})
            return False
        allowed = list(settings.get("allowed_native_tools") or ["*"])
        if not _matches(allowed, tool):
            self._record("integration.authorization.denied", {
                "label": tool, "reason": "tool is not authorized by integration policy"})
            return False
        if mutating:
            try:
                self.check_target_arguments(arguments or {}, tool)
            except Exception as exc:
                self._record("integration.authorization.denied", {
                    "label": tool, "reason": str(exc)})
                raise
        return True

    # ---- preflight helpers -------------------------------------------
    def check_target_arguments(self, arguments: dict, tool_label: str) -> None:
        """Inspect tool arguments for target/host/url values and verify scope."""
        args = arguments if isinstance(arguments, dict) else {}
        inner = args.get("params") if isinstance(args.get("params"), dict) else args
        project_id = str(inner.get("project_id") or args.get("project_id")
                         or getattr(self.ctx, "project_id", "") or "")
        for key in ("target", "host", "url", "endpoint"):
            value = inner.get(key)
            if isinstance(value, str) and value.strip():
                # Preview-only actions do not touch the target.
                if tool_label == "agent.reconnaissance.scope":
                    continue
                # Deferred template arguments (e.g. "${conflict.target}") are
                # checked once resolved, immediately before execution.
                if "${" in value:
                    continue
                try:
                    from .util import resolve_target as _resolve_target
                    resolved = _resolve_target(value)
                    checked = resolved[0] if resolved else value
                except Exception:
                    checked = value
                # A bare host/path argument is checked as-is; URLs fall back to
                # their host so scope rules match ZEUS's own classification.
                try:
                    self.check_target(value, project_id, action=tool_label)
                except ScopeDenied:
                    if checked and checked != value:
                        self.check_target(checked, project_id, action=tool_label)
                    else:
                        raise

    def preflight_boundary(self, capability: str, method: str,
                           arguments: dict) -> None:
        if capability == "engine.scan" and method == "run":
            self.check_target(str(arguments.get("target", "")),
                              str(arguments.get("project_id") or ""),
                              action="engine.scan.run")
        elif capability == "campaign.intents" and method == "create":
            self.check_target(str(arguments.get("target", "")),
                              str(arguments.get("project_id") or ""),
                              action="campaign.intents.create")
        elif capability == "desktop.command" and method == "run":
            try:
                from zeus.desktop_control import DesktopControl
                DesktopControl.check_command(str(arguments.get("command", "")))
            except Exception as exc:
                raise PolicyDenied(f"refused by command denylist: {exc}") from None

    def preflight_agent(self, agent: str, action: str, params: dict) -> None:
        if f"{agent}.{action}" == "reconnaissance.scope":
            return
        self.check_target_arguments(params or {}, f"agent.{agent}.{action}")
