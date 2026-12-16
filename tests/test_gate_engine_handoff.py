"""Regression tests for the approval-gate -> engine handoff.

These pin the integration contract: a decision taken in the gate must reach the
engine, execution must be verified, and nothing may run without a decision.
"""
from __future__ import annotations

import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import pytest

from zeus.planner_loop import CampaignManager
from zeus.reporting import export_validation
from zeus.security import ExecutionScope
from zeus.traffic import TrafficStore
from zeus.validation import ValidationService


class _Chained(BaseHTTPRequestHandler):
    """Serves a page linking to a same-host page, so follow-ups are produced."""

    def do_GET(self):  # noqa: N802
        if self.path == "/":
            body = b'<html><a href="/second">next</a></html>'
        else:
            body = b"<html>second page</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "nginx/1.24.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Chained)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}/"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def _wait_for(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    return predicate()


def _service(workspace, allow=("10.10.0.0/16",)):
    workspace["db"].update_scope(workspace["project_id"], list(allow), [])
    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    service = ValidationService(workspace["db"], scope, workspace["project_id"])
    service.install()
    return service


def test_approval_taken_in_the_gate_reaches_the_engine(workspace, server):
    """The bug: approving from the queue marked a row and ran nothing."""
    service = _service(workspace)
    campaign = service.campaign_create({"goal": "observe", "target": server})
    approval = workspace["db"].query_one(
        "SELECT * FROM approvals WHERE campaign_id=?", (campaign["id"],))
    assert approval is not None, "creation must put a request in front of the operator"
    assert campaign["status"] == "waiting_approval"
    assert TrafficStore(workspace["db"]).count() == 0

    # No worker is running: this is the decision arriving with nobody listening.
    decided = workspace["approvals"].approve(approval["id"], "human", "go")
    assert decided.status == "APPROVED"

    final = _wait_for(lambda: service.manager.get(campaign["id"])
                      if service.manager.get(campaign["id"])["status"]
                      in ("completed", "failed", "stopped") else None)
    assert final and final["status"] == "completed"
    row = workspace["db"].query_one(
        "SELECT execution_status, execution_detail FROM approvals WHERE id=?",
        (approval["id"],))
    assert row["execution_status"] == "completed"
    assert "verified" in row["execution_detail"]


def test_verified_results_populate_the_ledger_and_reports(workspace, server):
    service = _service(workspace)
    recorded = []
    service.on_finding_recorded(recorded.append)
    campaign = service.campaign_create({"goal": "observe", "target": server})
    approval = workspace["db"].query_one(
        "SELECT * FROM approvals WHERE campaign_id=?", (campaign["id"],))
    workspace["approvals"].approve(approval["id"], "human", "go")
    _wait_for(lambda: service.manager.get(campaign["id"])["status"] == "completed")

    findings = workspace["db"].query("SELECT * FROM findings WHERE asset='127.0.0.1'")
    assert findings, "a verified exchange must become a ledger finding"
    assert all(f["verification"] == "verified" for f in findings)
    assert recorded, "the ledger must be told without waiting to be looked at"

    exports = export_validation(workspace["db"], workspace["project_id"],
                                campaign["id"],
                                output_dir=workspace["db"].path.parent / "exports")
    import json
    payload = json.loads(open(exports["findings"], encoding="utf-8").read())
    assert payload["verified_only"] is True
    assert payload["count"] == len(findings)


def test_one_approval_per_host_across_a_link_chain(workspace, server):
    """Following links within the approved campaign must not spam the gate."""
    service = _service(workspace)
    campaign = service.campaign_create({"goal": "observe", "target": server,
                                        "max_steps": 3})
    approval = workspace["db"].query_one(
        "SELECT * FROM approvals WHERE campaign_id=?", (campaign["id"],))
    workspace["approvals"].approve(approval["id"], "human", "go")
    final = _wait_for(lambda: service.manager.get(campaign["id"])
                      if service.manager.get(campaign["id"])["status"]
                      in ("completed", "failed", "stopped") else None)
    assert final and final["status"] == "completed"
    rows = workspace["db"].query(
        "SELECT id FROM approvals WHERE campaign_id=?", (campaign["id"],))
    assert len(rows) == 1, f"one decision should cover the session, got {len(rows)}"


def test_a_reversed_grant_stops_the_campaign_and_is_not_re_raised(workspace, server):
    """A withdrawn decision must stop work, never quietly ask again."""
    service = _service(workspace)
    campaign = service.campaign_create({"goal": "observe", "target": server})
    approval = workspace["db"].query_one(
        "SELECT * FROM approvals WHERE campaign_id=?", (campaign["id"],))
    # A kill switch cancels the request; the gate dispatcher stops the campaign.
    workspace["approvals"].cancel(approval["id"], "kill switch")
    final = service.manager.get(campaign["id"])
    assert final["status"] == "stopped"
    assert TrafficStore(workspace["db"]).count() == 0

    # A worker started afterwards must not resurrect it nor raise a new request.
    with pytest.raises(ValueError):
        service.manager.start(campaign["id"], wait=True)
    rows = workspace["db"].query(
        "SELECT id FROM approvals WHERE campaign_id=?", (campaign["id"],))
    assert len(rows) == 1, "a withdrawn request must not be raised again"


def test_a_denylisted_target_is_refused_at_creation(workspace, server):
    workspace["db"].update_scope(workspace["project_id"], ["*"], ["127.0.0.1"])
    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    manager = CampaignManager(workspace["db"], scope, workspace["project_id"])
    with pytest.raises(PermissionError):
        manager.create("observe", server)
    assert manager.list() == []


def test_gate_handoff_failure_is_reported_not_hidden(workspace, server):
    """If dispatch breaks, the approval says so instead of lying."""
    service = _service(workspace)
    campaign = service.campaign_create({"goal": "observe", "target": server})

    class Boom:
        def dispatch(self, request):
            raise RuntimeError("engine offline")

    service.manager = Boom()
    approval = workspace["db"].query_one(
        "SELECT * FROM approvals WHERE campaign_id=?", (campaign["id"],))
    workspace["approvals"].approve(approval["id"], "human", "go")
    row = workspace["db"].query_one(
        "SELECT execution_status, execution_detail FROM approvals WHERE id=?",
        (approval["id"],))
    assert row["execution_status"] == "error"
    assert "engine offline" in row["execution_detail"]
