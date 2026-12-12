"""Database behaviour: scope, findings, audit chain, reports, tasks."""
from __future__ import annotations

import pytest


def test_project_and_scope_roundtrip(workspace):
    db = workspace["db"]
    project = db.project(workspace["project_id"])
    assert project["name"] == "Test Engagement"
    assert "10.10.0.0/16" in project["allow"]
    assert project["deny"] == ["10.10.9.9"]

    db.update_scope(workspace["project_id"], ["192.0.2.0/24"], [], "allowlist")
    updated = db.project(workspace["project_id"])
    assert updated["allow"] == ["192.0.2.0/24"]
    assert updated["deny"] == []


def test_findings_and_evidence(workspace):
    db = workspace["db"]
    db.add_finding(asset="10.10.4.4", title="Open 22/tcp", severity="medium",
                   confidence=0.8, description="SSH exposed",
                   evidence="banner", project_id=workspace["project_id"])
    rows = db.findings()
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"
    db.add_evidence("/tmp/notes.txt", "a" * 64, rows[0]["id"])
    evidence = db.query("SELECT * FROM evidence")
    assert evidence and evidence[0]["sha256"] == "a" * 64


def test_audit_chain_verifies_and_detects_tampering(workspace):
    db = workspace["db"]
    ok, length = db.verify_audit()
    assert ok is True
    assert length >= 1

    db.execute("UPDATE audit SET detail='tampered' WHERE id=(SELECT MAX(id) FROM audit)")
    broken, _ = db.verify_audit()
    assert broken is False


def test_report_author_cannot_self_approve(workspace):
    db = workspace["db"]
    report_id = db.add_report("Q3 assessment", "assessment", "alice",
                              workspace["project_id"])
    with pytest.raises(PermissionError):
        db.set_report_status(report_id, "APPROVED", "alice")
    db.set_report_status(report_id, "APPROVED", "bob", "reviewed")
    stored = {row["id"]: row for row in db.reports()}[report_id]
    assert stored["status"] == "APPROVED"
    assert stored["version"] == 2


def test_tasks_indicators_broadcasts(workspace):
    db = workspace["db"]
    task_id = db.add_task("Confirm scope", workspace["project_id"], "operator")
    db.update_task(task_id, "active")
    assert db.tasks()[0]["status"] == "active"

    db.add_indicator("ip", "203.0.113.9", "analyst", 0.6)
    assert db.indicators()[0]["value"] == "203.0.113.9"

    db.broadcast("Scope change", "allowlist widened", "warning")
    assert db.broadcasts()[0]["title"] == "Scope change"


def test_operation_lifecycle(workspace):
    db = workspace["db"]
    op_id = db.create_operation(workspace["project_id"], "10.10.4.4", "plan")
    db.update_operation(op_id, status="completed", plan="[T1] one action")
    row = {o["id"]: o for o in db.operations()}[op_id]
    assert row["status"] == "completed"
    assert row["plan"].startswith("[T1]")
