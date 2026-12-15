"""Privilege boundaries: queued work and agents cannot widen their own access.

These are the release-blocking invariants from the security foundation:
a task queued while a target was in scope must not run after the allowlist
changes, and no agent identity may approve work or re-arm auto-approval.
"""
from __future__ import annotations

import pytest

from zeus.security import ExecutionScope, ScopeDenied


class FakeTask:
    """Minimal stand-in for a planner task (the engine only reads host/argv)."""

    def __init__(self, host: str, argv: list[str] | None = None, ips=None):
        self.host = host
        self.name = f"probe {host}"
        self.argv = argv or ["true"]
        self.target = type("T", (), {"host": host, "ips": ips or []})()
        self.port = 443
        self.rationale = "test"


@pytest.fixture()
def service(tmp_path, workspace):
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    yield svc
    svc.close()


def test_queued_task_cannot_run_after_leaving_scope(service, workspace):
    """An approval granted while in scope must not survive a scope narrowing."""
    pid = workspace["project_id"]
    task = FakeTask("10.10.4.4", ["true"])
    service.guarded(pid, "10.10.4.4", ["10.10.4.4"])  # allowed at queue time

    workspace["db"].update_scope(pid, ["10.10.8.0/24"], ["10.10.9.9"])
    with pytest.raises(ScopeDenied):
        service.execute(task, project_id=pid)


def test_execute_refuses_a_target_outside_the_allowlist(service, workspace):
    task = FakeTask("192.0.2.99", ["true"])
    with pytest.raises(ScopeDenied):
        service.execute(task, project_id=workspace["project_id"])


def test_execute_fails_closed_without_a_project(service):
    with pytest.raises(ScopeDenied):
        service.execute(FakeTask("10.10.4.4", ["true"]))


def test_execute_fails_closed_without_a_scope(tmp_path, workspace):
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "other", workspace["db"].path)
    try:
        with pytest.raises(ScopeDenied):
            svc.execute(FakeTask("10.10.4.4", ["true"]),
                        project_id=workspace["project_id"])
    finally:
        svc.close()


def test_denylisted_task_never_executes(service, workspace):
    with pytest.raises(ScopeDenied):
        service.execute(FakeTask("10.10.9.9", ["true"]),
                        project_id=workspace["project_id"])


def test_agent_cannot_approve_its_own_request(workspace):
    approvals = workspace["approvals"]
    request = approvals.submit(
        project_id=workspace["project_id"], requester="agent:planner",
        category="assessment", action="scan 192.0.2.60", target="192.0.2.60",
        tier="T1", reason="planner proposed an action")
    with pytest.raises(PermissionError):
        approvals.approve(request.id, "agent:planner", "self-approved")
    assert approvals.get(request.id).status == "PENDING"


def test_no_agent_identity_may_review_any_request(workspace):
    approvals = workspace["approvals"]
    request = approvals.submit(
        project_id=workspace["project_id"], requester="operator",
        category="assessment", action="scan 192.0.2.61", target="192.0.2.61",
        tier="T1", reason="operator request")
    for reviewer in ("agent:validator", "ai:reviewer", "bot:auto", "AUTOMATION:x"):
        with pytest.raises(PermissionError):
            approvals.approve(request.id, reviewer, "not a human")
    assert approvals.get(request.id).status == "PENDING"
    approved = approvals.approve(request.id, "operator", "human decision")
    assert approved.status == "APPROVED"


def test_agent_cannot_arm_or_widen_auto_approval(workspace):
    approvals = workspace["approvals"]
    for actor in ("agent:planner", "ai:orchestrator", "bot:loop"):
        with pytest.raises(PermissionError):
            approvals.arm_auto("SESSION", ["T0", "T1", "T2", "T3"],
                               ["ALLOWLISTED"], workspace["project_id"], actor=actor)
    assert approvals.auto_state()["level"] == "OFF"


def test_unlisted_can_never_be_selected_for_auto_approval(workspace):
    """Arming UNLISTED must not store a permission that cannot be honoured."""
    approvals = workspace["approvals"]
    approvals.arm_auto("SESSION", ["T1"], ["UNLISTED", "ALLOWLISTED"],
                       workspace["project_id"])
    stored = approvals.auto_state()["classifications"]
    assert stored == ["ALLOWLISTED"]


def test_agent_cannot_disable_the_kill_switch(workspace):
    """Emergency stop must stay available to every actor, including agents."""
    approvals = workspace["approvals"]
    approvals.arm_auto("SESSION", ["T1"], ["ALLOWLISTED"], workspace["project_id"])
    approvals.submit(project_id=workspace["project_id"], requester="agent:planner",
                     category="assessment", action="scan 192.0.2.62",
                     target="192.0.2.62", tier="T1", reason="pending work")
    approvals.kill_switch("agent:planner")
    assert approvals.auto_state()["level"] == "OFF"
    assert approvals.pending() == []
