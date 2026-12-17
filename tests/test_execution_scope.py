"""Fail-closed execution scope: out-of-allowlist work always needs a human.

Operator rule under test: *every* target outside the allowlist — and every
target at all when no allowlist is configured — requires explicit human
approval before any work runs. In-scope targets keep their existing fast path.
"""
from __future__ import annotations

import threading
import time

import pytest

from zeus.security import (
    BLOCK, PERMIT, PROMPT, ApprovalEngine, ExecutionScope, ScopeDenied,
)


@pytest.fixture()
def scope(workspace) -> ExecutionScope:
    return ExecutionScope(workspace["db"], workspace["approvals"])


# --------------------------------------------------------------- allowlist
def test_in_scope_target_is_permitted_without_a_prompt(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "10.10.4.4", "scan", "T1",
                               ips=["10.10.4.4"])
    assert decision.decision == PERMIT
    assert decision.classification == "ALLOWLISTED"
    assert workspace["approvals"].pending() == []


def test_a_bare_ip_target_matches_a_cidr_rule_without_resolution(scope, workspace):
    # When the target already is an IP literal it is also the resolved evidence:
    # requiring a separate ips=[...] made a /16 allowlist reject its own hosts.
    for target in ("10.10.4.4", "https://10.10.4.4/one"):
        decision = scope.authorise(workspace["project_id"], target, "scan", "T1")
        assert decision.decision == PERMIT, target
        assert decision.classification == "ALLOWLISTED", target
    assert workspace["approvals"].pending() == []


def test_a_denylisted_ip_still_blocks_without_an_explicit_ips_list(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "10.10.9.9", "scan", "T0")
    assert decision.decision == BLOCK
    assert decision.classification == "DENYLISTED"


def test_out_of_scope_target_requires_human_approval(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.10", "scan", "T1",
                               ips=["192.0.2.10"])
    assert decision.decision == PROMPT
    assert decision.classification == "UNLISTED"
    pending = workspace["approvals"].pending()
    assert len(pending) == 1
    assert pending[0].target == "192.0.2.10"


def test_out_of_scope_is_not_auto_approved_even_when_armed(scope, workspace):
    workspace["approvals"].arm_auto("SESSION", ["T0", "T1", "T2", "T3"],
                                    ["UNLISTED", "ALLOWLISTED"],
                                    workspace["project_id"])
    decision = scope.authorise(workspace["project_id"], "198.51.100.7", "scan", "T1",
                               ips=["198.51.100.7"])
    assert decision.decision == PROMPT
    assert decision.detail.get("auto") is not True


def test_empty_allowlist_blocks_automatic_execution(scope, workspace):
    workspace["db"].update_scope(workspace["project_id"], [], [])
    decision = scope.authorise(workspace["project_id"], "10.10.4.4", "scan", "T0",
                               ips=["10.10.4.4"])
    assert decision.decision == PROMPT
    assert decision.classification == "UNCONFIGURED"


def test_denylist_beats_a_granted_approval(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "10.10.9.9", "scan", "T1",
                               ips=["10.10.9.9"])
    assert decision.decision == BLOCK
    assert decision.classification == "DENYLISTED"
    assert workspace["approvals"].pending() == []


def test_human_approval_permits_that_exact_target(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.20", "scan", "T1",
                               ips=["192.0.2.20"])
    approval_id = decision.detail["approval_id"]
    workspace["approvals"].approve(approval_id, "reviewer", "authorised for this host")
    ok, why = scope.verify_grant(approval_id, workspace["project_id"], "192.0.2.20")
    assert ok, why


def test_rejected_approval_never_permits(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.21", "scan", "T1",
                               ips=["192.0.2.21"])
    workspace["approvals"].reject(decision.detail["approval_id"], "reviewer", "no")
    with pytest.raises(ScopeDenied):
        scope.require(workspace["project_id"], "192.0.2.21", "scan", "T1",
                      ips=["192.0.2.21"], timeout=0.01)


# --------------------------------------------------------------- grant reuse
def test_grant_cannot_be_replayed_against_another_target(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.30", "scan", "T1",
                               ips=["192.0.2.30"])
    approval_id = decision.detail["approval_id"]
    workspace["approvals"].approve(approval_id, "reviewer", "ok")
    ok, why = scope.verify_grant(approval_id, workspace["project_id"], "192.0.2.31")
    assert not ok and "different target" in why


def test_grant_cannot_be_replayed_against_another_project(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.32", "scan", "T1",
                               ips=["192.0.2.32"])
    approval_id = decision.detail["approval_id"]
    workspace["approvals"].approve(approval_id, "reviewer", "ok")
    other = workspace["db"].create_project("Other engagement")
    ok, why = scope.verify_grant(approval_id, other["id"], "192.0.2.32")
    assert not ok and "different project" in why


def test_reversed_grant_is_rejected(scope, workspace):
    decision = scope.authorise(workspace["project_id"], "192.0.2.33", "scan", "T1",
                               ips=["192.0.2.33"])
    approval_id = decision.detail["approval_id"]
    workspace["approvals"].approve(approval_id, "reviewer", "ok")
    workspace["db"].add_approval_event(approval_id, "REJECT", "reviewer", "revoked")
    ok, why = scope.verify_grant(approval_id, workspace["project_id"], "192.0.2.33")
    assert not ok and "reversed" in why


def test_unknown_grant_reference_is_refused(scope, workspace):
    ok, why = scope.verify_grant("apr-doesnotexist", workspace["project_id"], "10.10.4.4")
    assert not ok and "not found" in why
    ok, why = scope.verify_grant("", workspace["project_id"], "10.10.4.4")
    assert not ok


# --------------------------------------------------------------- guard()
def test_guard_raises_for_out_of_scope_targets(scope, workspace):
    scope.guard(workspace["project_id"], "10.10.4.4", ["10.10.4.4"])
    with pytest.raises(ScopeDenied):
        scope.guard(workspace["project_id"], "192.0.2.40", ["192.0.2.40"])
    with pytest.raises(ScopeDenied):
        scope.guard(workspace["project_id"], "10.10.9.9", ["10.10.9.9"])


def test_guard_fails_closed_on_database_errors(scope, workspace, monkeypatch):
    """A database failure must never resolve to PERMIT.

    ``guard()`` refuses outright. ``authorise()`` degrades to the approval
    prompt because ``classify`` cannot read the allowlist and reports the target
    as unconfigured - still no work without a human, which is the invariant.
    """

    def boom(*_args, **_kwargs):
        raise RuntimeError("database offline")

    monkeypatch.setattr(workspace["db"], "project", boom)
    with pytest.raises(ScopeDenied):
        scope.guard(workspace["project_id"], "10.10.4.4", ["10.10.4.4"])
    decision = scope.authorise(workspace["project_id"], "10.10.4.4", "scan", "T1")
    assert decision.decision != PERMIT
    assert decision.classification == "UNCONFIGURED"


def test_within_allowlist_requires_a_positive_match(workspace):
    db = workspace["db"]
    pid = workspace["project_id"]
    assert ApprovalEngine.within_allowlist(pid, "10.10.4.4", ["10.10.4.4"], db)
    assert not ApprovalEngine.within_allowlist(pid, "192.0.2.1", ["192.0.2.1"], db)
    assert not ApprovalEngine.within_allowlist(pid, "10.10.9.9", ["10.10.9.9"], db)
    assert not ApprovalEngine.within_allowlist(pid, "10.10.4.4", [], None)


# --------------------------------------------------------------- gate()
def test_gate_permits_in_scope_without_blocking(scope, workspace):
    decision = scope.gate(workspace["project_id"], target="10.10.4.4", tier="T1",
                          action="scan", ips=["10.10.4.4"])
    assert decision.decision == PERMIT


def test_gate_waits_for_the_human_decision(scope, workspace):
    approvals = workspace["approvals"]

    def reviewer():
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pending = approvals.pending()
            if pending:
                approvals.approve(pending[0].id, "reviewer", "ok")
                return
            time.sleep(0.005)

    thread = threading.Thread(target=reviewer, daemon=True)
    thread.start()
    decision = scope.gate(workspace["project_id"], target="192.0.2.50", tier="T1",
                          action="scan", ips=["192.0.2.50"], poll_interval=0.02)
    thread.join(timeout=5)
    assert decision.decision == PERMIT
    assert decision.detail.get("human") is True


def test_gate_cancels_when_the_caller_stops(scope, workspace):
    decision = scope.gate(workspace["project_id"], target="192.0.2.51", tier="T1",
                          action="scan", ips=["192.0.2.51"], poll=lambda: True,
                          poll_interval=0.01)
    assert decision.decision == "CANCELLED"
    assert workspace["approvals"].pending() == []


# --------------------------------------------------------------- engine paths
def test_engine_refuses_targets_without_an_installed_scope(tmp_path):
    from zeus.engine_service import EngineService

    service = EngineService(tmp_path / "data", tmp_path / "data" / "zeus.db")
    try:
        with pytest.raises(ScopeDenied):
            service.guarded("any-project", "10.10.4.4", ["10.10.4.4"])
    finally:
        service.close()


def test_engine_scope_preview_never_reports_out_of_scope_as_in_scope(tmp_path):
    from zeus.engine_service import EngineService

    service = EngineService(tmp_path / "data", tmp_path / "data" / "zeus.db")
    try:
        ok, why = service.scope_preview([], [], "10.10.4.4", ["10.10.4.4"])
        assert ok is False and "no allowlist" in why
        ok, why = service.scope_preview(["10.10.0.0/16"], [], "192.0.2.1", ["192.0.2.1"])
        assert ok is False and "out of scope" in why
        ok, _why = service.scope_preview(["10.10.0.0/16"], [], "10.10.4.4", ["10.10.4.4"])
        assert ok is True
        ok, why = service.scope_preview(["10.10.0.0/16"], ["10.10.4.4"],
                                        "10.10.4.4", ["10.10.4.4"])
        assert ok is False and "denylist" in why
    finally:
        service.close()


def test_open_scope_mode_is_refused(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path))
    from zeus.app import build_context

    ctx, controller = build_context(qapp)
    try:
        with pytest.raises(ValueError):
            ctx.update_scope("open", ["10.0.0.0/8"], [])
        assert ctx.project()["scope_mode"] == "allowlist"
    finally:
        controller.stop()
        ctx.engine.close()


def test_context_installs_the_scope_on_the_engine(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path))
    from zeus.app import build_context

    ctx, controller = build_context(qapp)
    try:
        assert isinstance(ctx.scope, ExecutionScope)
        assert ctx.engine.scope is ctx.scope
        assert controller.scope is ctx.scope
    finally:
        controller.stop()
        ctx.engine.close()
