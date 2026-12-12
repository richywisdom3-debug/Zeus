"""Tests for multi-agent orchestration: routing, validation, and approval."""
from __future__ import annotations

import pytest

from zeus import agents
from zeus.agents import Orchestrator, Step, StepResult, parse_validation


class Scripted:
    """Deterministic completion backend; maps the last user message to a reply."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, messages, model, temperature):
        self.calls.append((messages, model, temperature))
        if not self.replies:
            raise AssertionError("unexpected extra model call")
        return self.replies.pop(0)


ACCEPT = '{"verdict":"accept","issues":[],"unsupported_claims":[]}'
REJECT = '{"verdict":"reject","issues":["no evidence"],"unsupported_claims":["X"]}'


# -------------------------------------------------------------------- routing
@pytest.mark.parametrize("kind,role", [
    ("plan", "planner"), ("collect", "collector"), ("analyse", "analyst"),
    ("verify", "verifier"), ("report", "reporter"),
])
def test_routing_maps_task_kinds(kind, role):
    assert agents.route(kind).name == role


def test_unknown_task_kind_is_rejected():
    with pytest.raises(agents.OrchestrationError):
        agents.route("hack")


def test_agent_identity_names_are_refused_as_roles():
    with pytest.raises(ValueError):
        agents.AgentRole("agent:evil", "x", "x", frozenset())


def test_role_capabilities_are_enforced():
    collector = agents.ROLES["collector"]
    assert collector.can_perform("read")
    assert not collector.can_perform("exploit")


# ------------------------------------------------------------------ validation
def test_parse_validation_accepts_json_with_fences():
    result = parse_validation("```json\n" + ACCEPT + "\n```")
    assert result.verdict == "accept"


def test_parse_validation_tolerates_surrounding_prose():
    result = parse_validation("Here is my answer:\n" + REJECT + "\nThanks.")
    assert result.verdict == "reject"
    assert "no evidence" in result.issues
    assert "X" in result.unsupported


def test_parse_validation_rejects_missing_verdict():
    with pytest.raises(agents.OrchestrationError):
        parse_validation('{"issues": []}')


def test_parse_validation_rejects_non_json():
    with pytest.raises(agents.OrchestrationError):
        parse_validation("looks fine to me")


def test_parse_validation_rejects_wrong_list_types():
    with pytest.raises(agents.OrchestrationError):
        parse_validation('{"verdict":"accept","issues":"none"}')


def test_validation_dataclass_rejects_unknown_verdict():
    with pytest.raises(ValueError):
        agents.Validation("maybe", (), ())


# --------------------------------------------------------------------- steps
def test_step_requires_instruction():
    with pytest.raises(ValueError):
        Step("analyse", "   ")


def test_default_plan_is_read_only():
    steps = agents.default_steps("check TLS")
    assert [s.kind for s in steps] == ["collect", "analyse", "report"]
    assert all(s.action not in agents.OFFENSIVE_ACTIONS for s in steps)


# ----------------------------------------------------------------------- runs
def test_successful_run_is_accepted_and_validated_by_another_role():
    backend = Scripted(["evidence: cert A", ACCEPT,
                        "analysis: cert A is SHA-1", ACCEPT,
                        "report: rotate the certificate", ACCEPT])
    report = Orchestrator(backend, model="m").run(
        "assess TLS", agents.default_steps("assess TLS"), context="cert A sha1")
    assert report.status == "accepted"
    assert len(report.accepted()) == 3
    roles = [r.role for r in report.results]
    assert roles == ["collector", "analyst", "reporter"]
    # every validation call is made with the verifier's system prompt
    verifier_calls = [c for c in backend.calls if "verification role" in
                      c[0][0]["content"]]
    assert len(verifier_calls) == 3


def test_rejected_validation_blocks_the_step():
    backend = Scripted(["claim without evidence", REJECT])
    report = Orchestrator(backend).run(
        "x", [Step("analyse", "assert a vulnerability", action="analyse")])
    assert report.status == "blocked"
    assert report.rejected()[0].verdict == "reject"
    assert not report.accepted()


def test_partial_run_reports_partial_status():
    backend = Scripted(["ok one", ACCEPT, "ok two", REJECT])
    report = Orchestrator(backend).run("x", [
        Step("analyse", "a"), Step("analyse", "b")])
    assert report.status == "partially-accepted"
    assert len(report.accepted()) == 1


def test_empty_model_response_is_a_failure_not_a_result():
    backend = Scripted(["   "])
    report = Orchestrator(backend).run("x", [Step("analyse", "a")])
    assert report.status == "blocked"
    assert "empty response" in report.results[0].error


def test_backend_failure_blocks_without_inventing_content():
    class Boom:
        def __call__(self, *_args):
            raise RuntimeError("connection refused")

    report = Orchestrator(Boom()).run("x", [Step("analyse", "a")])
    assert report.status == "blocked"
    assert report.results[0].output == ""
    assert "model backend failed" in report.results[0].error
    assert "nothing is reported as verified" in report.render()


def test_invalid_validator_reply_rejects():
    backend = Scripted(["a claim", "I think it is fine"])
    report = Orchestrator(backend).run("x", [Step("analyse", "a")])
    assert report.status == "blocked"
    assert "validation failed" in report.results[0].issues[0]


def test_run_without_validation_is_marked_complete_not_accepted():
    backend = Scripted(["raw output"])
    report = Orchestrator(backend).run("x", [Step("analyse", "a")],
                                       require_validation=False)
    assert report.status == "complete"
    assert report.results[0].verdict == "unverified"


def test_empty_request_or_steps_are_refused():
    with pytest.raises(ValueError):
        Orchestrator(Scripted([])).run("  ", [Step("analyse", "a")])
    with pytest.raises(ValueError):
        Orchestrator(Scripted([])).run("x", [])


# ------------------------------------------------------------------ approval
def test_offensive_action_without_approval_hook_is_blocked():
    report = Orchestrator(Scripted([])).run(
        "x", [Step("operate", "exploit it", action="exploit")])
    assert report.status == "blocked"
    assert "human approval required" in report.results[0].error
    assert report.results[0].output == ""


def test_offensive_action_requires_the_hook_to_return_true():
    seen = []

    def refuse(step):
        seen.append(step.action)
        return False

    report = Orchestrator(Scripted([]), approval=refuse).run(
        "x", [Step("operate", "exploit it", action="exploit")])
    assert seen == ["exploit"]
    assert "refused" in report.results[0].error


def test_approved_offensive_action_still_needs_validation():
    backend = Scripted(["ran the payload", ACCEPT])
    report = Orchestrator(backend, approval=lambda _s: True).run(
        "x", [Step("operate", "exploit it", action="exploit")])
    assert report.status == "accepted"
    assert report.results[0].approval == "human-approved"
    assert "approval: human-approved" in report.render()
    assert report.results[0].role == "operator"


def test_read_only_roles_cannot_perform_offensive_actions():
    backend = Scripted([])
    report = Orchestrator(backend, approval=lambda _s: True).run(
        "x", [Step("analyse", "exploit it", action="exploit")])
    assert report.status == "blocked"
    assert "may not perform" in report.results[0].error
    assert backend.calls == []


def test_capability_violation_is_refused_before_the_model_is_called():
    backend = Scripted([])
    report = Orchestrator(backend, approval=lambda _s: True).run(
        "x", [Step("report", "delete everything", action="delete")])
    assert report.status == "blocked"
    assert "may not perform" in report.results[0].error
    assert backend.calls == []


def test_producer_cannot_validate_itself():
    orchestrator = Orchestrator(Scripted([]))
    result = StepResult(Step("verify", "self check"), "verifier", "output", True)
    with pytest.raises(agents.OrchestrationError):
        orchestrator.validate(result)


# --------------------------------------------------------------------- report
def test_report_render_lists_every_step_and_issue():
    backend = Scripted(["claim", REJECT])
    report = Orchestrator(backend).run("x", [Step("analyse", "a")])
    text = report.render()
    assert "AGENT RUN: blocked" in text
    assert "[analyst]" in text
    assert "issue: no evidence" in text


def test_ai_client_adapter_passes_through_chat():
    class Client:
        model = "default-model"

        def __init__(self):
            self.seen = None

        def chat(self, messages, model, temperature=0.3):
            self.seen = (messages, model, temperature)
            return "ok"

    client = Client()
    adapter = agents.AIClientCompletion(client)
    assert adapter([{"role": "user", "content": "hi"}], "", 0.1) == "ok"
    assert client.seen[1] == "default-model"
