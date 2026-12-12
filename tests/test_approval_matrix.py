"""Approval matrix and scope enforcement tests."""
from __future__ import annotations

import pytest

from zeus.constants import AUTO_LEVELS, TIERS
from zeus.security import BLOCK, PERMIT, PROMPT


def evaluate(fixture, target, tier, ips=None):
    return fixture["approvals"].evaluate(fixture["project_id"], target, tier,
                                         ips=ips or [])


def test_allowlisted_t1_is_permitted(workspace):
    result = evaluate(workspace, "10.10.4.4", "T1", ["10.10.4.4"])
    assert result.decision == PERMIT
    assert result.classification == "ALLOWLISTED"


def test_unlisted_t1_prompts(workspace):
    result = evaluate(workspace, "192.0.2.10", "T1", ["192.0.2.10"])
    assert result.decision == PROMPT
    assert result.classification == "UNLISTED"


def test_denylist_wins_even_when_allowlisted(workspace):
    result = evaluate(workspace, "10.10.9.9", "T1", ["10.10.9.9"])
    assert result.decision == BLOCK
    assert result.classification == "DENYLISTED"


def test_denylist_beats_armed_auto_approval(workspace):
    workspace["approvals"].arm_auto("SESSION", ["T1"], ["UNLISTED", "ALLOWLISTED"],
                                    workspace["project_id"])
    result = evaluate(workspace, "10.10.9.9", "T1", ["10.10.9.9"])
    assert result.decision == BLOCK


def test_unconfigured_scope_prompts_and_is_never_auto_approved(tmp_path):
    from zeus.config import Config
    from zeus.database import Database
    from zeus.security import ApprovalEngine

    config = Config(tmp_path / "cfg")
    db = Database(tmp_path / "cfg" / "z.db")
    engine = ApprovalEngine(db, config)
    project = db.create_project("Empty scope")
    engine.arm_auto("SESSION", ["T1"], ["UNLISTED", "ALLOWLISTED"], project["id"])
    result = engine.evaluate(project["id"], "203.0.113.5", "T1", ips=["203.0.113.5"])
    assert result.decision == PROMPT
    assert result.classification == "UNCONFIGURED"


def test_t2_requires_its_own_approval(workspace):
    result = evaluate(workspace, "10.10.4.4", "T2", ["10.10.4.4"])
    assert result.decision == PROMPT


def test_auto_never_covers_an_unlisted_target(workspace):
    """Operator rule: out-of-allowlist targets always need a human decision.

    Auto-approval may only ever cover targets the allowlist already authorises;
    arming T0/T1 for UNLISTED must not let an unlisted target run unattended.
    """
    workspace["approvals"].arm_auto("SESSION", ["T0", "T1", "T2"],
                                    ["UNLISTED", "ALLOWLISTED"],
                                    workspace["project_id"])
    for tier in ("T0", "T1", "T2"):
        result = evaluate(workspace, "192.0.2.44", tier, ["192.0.2.44"])
        assert result.decision == PROMPT, tier
        assert result.classification == "UNLISTED"
        assert result.detail.get("auto") is not True


def test_auto_still_covers_an_allowlisted_target(workspace):
    """The in-scope fast path is preserved: allowlisted targets need no prompt."""
    workspace["approvals"].arm_auto("SESSION", ["T1"], ["ALLOWLISTED"],
                                    workspace["project_id"])
    result = evaluate(workspace, "10.10.4.4", "T1", ["10.10.4.4"])
    assert result.decision == PERMIT
    assert result.classification == "ALLOWLISTED"


def test_auto_does_not_cover_t3_unless_armed_for_it(workspace):
    workspace["approvals"].arm_auto("SESSION", ["T1"], ["UNLISTED"],
                                    workspace["project_id"])
    result = evaluate(workspace, "10.10.4.4", "T3", ["10.10.4.4"])
    assert result.decision == PROMPT


def test_dangerous_tier_needs_explicit_confirmation(workspace):
    with pytest.raises(PermissionError):
        workspace["approvals"].arm_auto("SESSION", ["T5"], ["ALLOWLISTED"],
                                        workspace["project_id"])
    workspace["approvals"].arm_auto("SESSION", ["T5"], ["ALLOWLISTED"],
                                    workspace["project_id"],
                                    dangerous_confirmed=True)
    permitted = evaluate(workspace, "10.10.4.4", "T5", ["10.10.4.4"])
    assert permitted.decision == PERMIT


def test_invalid_tier_fails_closed(workspace):
    result = evaluate(workspace, "10.10.4.4", "T9", ["10.10.4.4"])
    assert result.decision == PROMPT
    assert result.tier == "T1"


def test_cidr_and_hostname_matching(workspace):
    assert evaluate(workspace, "lab.example.test", "T1",
                    ["10.10.1.2"]).classification == "ALLOWLISTED"
    assert evaluate(workspace, "10.10.200.3", "T1",
                    ["10.10.200.3"]).classification == "ALLOWLISTED"
    assert evaluate(workspace, "10.11.0.1", "T1",
                    ["10.11.0.1"]).classification == "UNLISTED"


def test_submit_records_and_resolves(workspace):
    approvals = workspace["approvals"]
    request = approvals.submit(project_id=workspace["project_id"],
                               requester="pytest", category="task",
                               action="test action", target="192.0.2.77",
                               tier="T2", ips=["192.0.2.77"])
    assert request.status == "PENDING"
    assert [r.id for r in approvals.pending()] == [request.id]
    approved = approvals.approve(request.id, "reviewer", "ok", remember=False)
    assert approved is not None and approved.status == "APPROVED"
    assert approvals.pending() == []
    assert approvals.get(request.id).reviewer == "reviewer"


def test_reject_returns_reason(workspace):
    approvals = workspace["approvals"]
    request = approvals.submit(project_id=workspace["project_id"],
                               requester="pytest", category="task",
                               action="reject me", target="192.0.2.78",
                               tier="T2", ips=["192.0.2.78"])
    rejected = approvals.reject(request.id, "reviewer", "not authorised")
    assert rejected is not None
    assert rejected.status == "REJECTED"
    assert "not authorised" in (rejected.comments or "")


def test_kill_switch_cancels_pending(workspace):
    approvals = workspace["approvals"]
    request = approvals.submit(project_id=workspace["project_id"],
                               requester="pytest", category="task",
                               action="cancel me", target="192.0.2.79",
                               tier="T3", ips=["192.0.2.79"])
    assert request.status == "PENDING"
    approvals.kill_switch("pytest")
    assert approvals.get(request.id).status == "CANCELLED"
    assert approvals.armed() is False


def test_auto_levels_and_tiers_are_valid():
    assert "OFF" in AUTO_LEVELS
    assert len(TIERS) == 6
