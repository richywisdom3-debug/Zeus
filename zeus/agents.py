"""Multi-agent orchestration with role separation and independent validation.

The orchestrator is deliberately thin: it does not invent findings, it routes a
task to a role, records exactly what the model returned, and refuses to accept a
result until a *different* role has validated it. When the model backend is
unavailable the run ends ``blocked``. Fabricating a plausible answer would be
worse than reporting that the system could not answer.

Offensive actions stay behind the same human approval boundary as the rest of
ZEUS: an agent can never approve or arm its own action.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

AGENT_IDENTITY_PREFIXES = ("agent:", "ai:", "bot:", "automation:")

# Actions that change a target or the platform and therefore need a human.
OFFENSIVE_ACTIONS = frozenset({
    "exploit", "execute", "delete", "modify", "upload", "payload",
    "credential-test", "lateral", "persist", "scan-intrusive",
})
READ_ONLY_ACTIONS = frozenset({"read", "search", "analyse", "summarise", "report",
                               "inventory", "verify"})


class OrchestrationError(RuntimeError):
    """Raised when a run cannot be completed honestly."""


@dataclass(frozen=True)
class AgentRole:
    name: str
    purpose: str
    system_prompt: str
    capabilities: frozenset[str]
    model: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.purpose:
            raise ValueError("an agent role needs a name and a purpose")
        if self.name.lower().startswith(AGENT_IDENTITY_PREFIXES):
            # Roles are internal labels, not approvers; keep names unambiguous.
            raise ValueError("role names must not look like an agent identity")

    def can_perform(self, action: str) -> bool:
        return action in self.capabilities


ROLES: dict[str, AgentRole] = {
    "planner": AgentRole(
        "planner", "decompose a request into verifiable steps",
        "You are the planning role. Produce a short ordered plan. Every step must "
        "name a concrete artifact or check that would prove it. Never assert a "
        "finding; only propose how it could be established.",
        frozenset({"analyse", "report"})),
    "collector": AgentRole(
        "collector", "gather evidence from supplied, already-authorised sources",
        "You are the collection role. Use only the evidence supplied in the "
        "prompt. Quote it verbatim when it matters. If evidence is missing, say "
        "so; do not fill gaps with plausible detail.",
        frozenset({"read", "search", "inventory", "report"})),
    "analyst": AgentRole(
        "analyst", "correlate evidence into bounded, testable hypotheses",
        "You are the analysis role. Separate observation from inference. State "
        "confidence and what would falsify each hypothesis. Never claim a "
        "vulnerability is proven without reproduction evidence.",
        frozenset({"analyse", "report"})),
    "verifier": AgentRole(
        "verifier", "independently check another role's output",
        "You are the verification role. You did not produce the work under "
        "review. Check every claim against the supplied evidence. Reply with "
        "JSON: {\"verdict\":\"accept\"|\"reject\",\"issues\":[...],"
        "\"unsupported_claims\":[...]}. Reject anything not supported.",
        frozenset({"verify", "analyse", "report"})),
    "reporter": AgentRole(
        "reporter", "render accepted results into a report",
        "You are the reporting role. Report only accepted, evidenced results. "
        "Mark limitations explicitly. Never add findings that are not in the "
        "accepted set.",
        frozenset({"report", "summarise"})),
    "operator": AgentRole(
        "operator", "carry out an explicitly approved action",
        "You are the operator role. Perform only the single action described, "
        "and only because a human approved it. Report exactly what happened, "
        "including failure. Never expand scope, never chain actions, and never "
        "claim success you did not observe.",
        frozenset({"execute", "exploit", "delete", "modify", "upload",
                   "payload", "credential-test", "lateral", "persist",
                   "scan-intrusive", "read", "report"})),
}

ROUTING: dict[str, str] = {
    "plan": "planner",
    "collect": "collector",
    "analyse": "analyst",
    "verify": "verifier",
    "report": "reporter",
    "operate": "operator",
}


def route(task_kind: str) -> AgentRole:
    try:
        return ROLES[ROUTING[task_kind]]
    except KeyError:
        raise OrchestrationError(
            f"no role handles task kind {task_kind!r}; "
            f"known kinds: {', '.join(sorted(ROUTING))}") from None


@dataclass(frozen=True)
class Step:
    kind: str
    instruction: str
    action: str = "analyse"
    target: str = ""
    payload: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.instruction.strip():
            raise ValueError("a step needs an instruction")


@dataclass
class StepResult:
    step: Step
    role: str
    output: str
    ok: bool
    verdict: str = "unverified"
    issues: tuple[str, ...] = ()
    error: str = ""
    elapsed: float = 0.0
    approval: str = "not-required"

    def render(self) -> str:
        state = "ok" if self.ok else "failed"
        return f"[{self.role}] {self.step.kind} ({state}, {self.verdict})"


@dataclass
class RunReport:
    request: str
    results: list[StepResult]
    started: float
    finished: float
    status: str

    def accepted(self) -> list[StepResult]:
        return [r for r in self.results if r.ok and r.verdict == "accept"]

    def rejected(self) -> list[StepResult]:
        return [r for r in self.results if r.verdict == "reject"]

    def render(self) -> str:
        lines = [f"AGENT RUN: {self.status}", f"request: {self.request}",
                 f"steps: {len(self.results)}"]
        for result in self.results:
            lines.append("  " + result.render())
            if result.error:
                lines.append(f"      error: {result.error}")
            for issue in result.issues:
                lines.append(f"      issue: {issue}")
            if result.approval != "not-required":
                lines.append(f"      approval: {result.approval}")
        if self.status == "blocked":
            lines.append("no result was accepted; nothing is reported as verified.")
        return "\n".join(lines)


class Completion(Protocol):
    def __call__(self, messages: list[dict], model: str, temperature: float) -> str:
        ...


class AIClientCompletion:
    """Adapt :class:`zeus.ai_client.AIClient` to the orchestrator protocol."""

    def __init__(self, client: Any, model: str = ""):
        self.client = client
        self.model = model or getattr(client, "model", "")

    def __call__(self, messages: list[dict], model: str, temperature: float) -> str:
        return self.client.chat(messages, model or self.model,
                                temperature=temperature)


def _extract_json(text: str) -> dict[str, Any]:
    """Parse the first JSON object in a model reply, tolerating fences/prose."""
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?|```$", "", cleaned, flags=re.M).strip()
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, re.S)
        if not match:
            raise OrchestrationError("validator reply contained no JSON object") from None
        try:
            value = json.loads(match.group(0))
        except json.JSONDecodeError as exc:
            raise OrchestrationError(f"validator JSON is invalid: {exc}") from None
    if not isinstance(value, dict):
        raise OrchestrationError("validator reply must be a JSON object")
    return value


@dataclass(frozen=True)
class Validation:
    verdict: str
    issues: tuple[str, ...]
    unsupported: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.verdict not in {"accept", "reject"}:
            raise ValueError("verdict must be accept or reject")


def parse_validation(text: str) -> Validation:
    payload = _extract_json(text)
    verdict = str(payload.get("verdict", "")).lower().strip()
    issues = payload.get("issues") or []
    unsupported = payload.get("unsupported_claims") or []
    if not isinstance(issues, list) or not isinstance(unsupported, list):
        raise OrchestrationError("issues and unsupported_claims must be lists")
    if verdict not in {"accept", "reject"}:
        raise OrchestrationError("validator returned no accept/reject verdict")
    return Validation(verdict, tuple(str(i) for i in issues),
                      tuple(str(i) for i in unsupported))


class Orchestrator:
    """Run steps through roles, then have a different role validate each one."""

    def __init__(self, complete: Completion, *,
                 model: str = "",
                 approval: Callable[[Step], bool] | None = None,
                 temperature: float = 0.2,
                 clock: Callable[[], float] = time.monotonic):
        self.complete = complete
        self.model = model
        self.approval = approval
        self.temperature = temperature
        self.clock = clock

    # -- capability and approval --
    def _authorise(self, step: Step) -> tuple[bool, str]:
        role = route(step.kind)
        if not role.can_perform(step.action):
            return False, f"role {role.name} may not perform {step.action!r}"
        if step.action in OFFENSIVE_ACTIONS:
            if self.approval is None:
                return False, "human approval required for an offensive action"
            if not self.approval(step):
                return False, "human approval was refused"
            return True, "human-approved"
        return True, "not-required"

    # -- single step --
    def run_step(self, step: Step, context: str = "") -> StepResult:
        role = route(step.kind)
        allowed, approval_state = self._authorise(step)
        started = self.clock()
        if not allowed:
            return StepResult(step, role.name, "", False, "unverified",
                              error=approval_state, approval=approval_state,
                              elapsed=self.clock() - started)
        messages = [
            {"role": "system", "content": role.system_prompt},
            {"role": "user", "content": self._prompt(step, context)},
        ]
        try:
            output = self.complete(messages, self.model, self.temperature)
        except Exception as exc:  # backend failure must not fabricate a result
            return StepResult(step, role.name, "", False, "unverified",
                              error=f"model backend failed: {exc}",
                              approval=approval_state,
                              elapsed=self.clock() - started)
        elapsed = self.clock() - started
        if not output or not output.strip():
            return StepResult(step, role.name, "", False, "unverified",
                              error="model returned an empty response",
                              approval=approval_state, elapsed=elapsed)
        return StepResult(step, role.name, output.strip(), True, "unverified",
                          approval=approval_state, elapsed=elapsed)

    @staticmethod
    def _prompt(step: Step, context: str) -> str:
        parts = [f"Task kind: {step.kind}", f"Instruction: {step.instruction}"]
        if step.target:
            parts.append(f"Target: {step.target}")
        if context:
            parts.append("Evidence supplied:\n" + context)
        return "\n\n".join(parts)

    # -- validation --
    def validate(self, result: StepResult, context: str = "") -> StepResult:
        if not result.ok:
            return result
        reviewer = ROLES["verifier"]
        if reviewer.name == result.role:
            raise OrchestrationError(
                "the producing role cannot validate its own output")
        messages = [
            {"role": "system", "content": reviewer.system_prompt},
            {"role": "user", "content": (
                f"Work under review (produced by {result.role}):\n{result.output}\n\n"
                f"Evidence supplied:\n{context or '(none)'}\n\n"
                "Reply with JSON only.")},
        ]
        try:
            reply = self.complete(messages, self.model, 0.0)
            validation = parse_validation(reply)
        except Exception as exc:
            result.verdict = "reject"
            result.ok = False
            result.issues = (f"validation failed: {exc}",)
            return result
        result.verdict = validation.verdict
        result.issues = validation.issues + validation.unsupported
        if validation.verdict == "reject":
            result.ok = False
        return result

    # -- whole run --
    def run(self, request: str, steps: Sequence[Step], *,
            context: str = "", require_validation: bool = True) -> RunReport:
        if not request.strip():
            raise ValueError("a run needs a request")
        if not steps:
            raise ValueError("a run needs at least one step")
        started = self.clock()
        results: list[StepResult] = []
        for step in steps:
            result = self.run_step(step, context)
            if result.ok and require_validation:
                result = self.validate(result, context)
            results.append(result)
        finished = self.clock()
        if all(r.ok and r.verdict in {"accept", "unverified"} for r in results):
            status = "accepted" if require_validation else "complete"
        elif any(r.ok for r in results):
            status = "partially-accepted"
        else:
            status = "blocked"
        return RunReport(request, results, started, finished, status)


def default_steps(request: str) -> list[Step]:
    """A conservative plan: collect, analyse, report. No offensive action."""
    return [
        Step("collect", f"List the evidence available for: {request}",
             action="inventory"),
        Step("analyse", f"State what the evidence supports about: {request}",
             action="analyse"),
        Step("report", f"Summarise the accepted conclusions for: {request}",
             action="report"),
    ]
