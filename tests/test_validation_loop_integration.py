"""End-to-end passive campaign: approval -> HTTP evidence -> graph -> export."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from zeus.dual_graph import DualGraph
from zeus.planner_loop import CampaignManager
from zeus.reporting import export_validation
from zeus.security import ExecutionScope
from zeus.traffic import TrafficStore


class _Page(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b'<html><a href="/next">next</a><script>token="response-is-not-a-command"</script></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Authorization", "Bearer deliberately-untrusted-response-data")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def test_complete_campaign_and_evidence_export(workspace):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{httpd.server_port}/"
        workspace["db"].update_scope(workspace["project_id"], ["127.0.0.1"], [])
        scope = ExecutionScope(workspace["db"], workspace["approvals"])
        manager = CampaignManager(workspace["db"], scope, workspace["project_id"])
        campaign = manager.create("Observe one local service and its same-host link", target,
                                  max_steps=2, budget_seconds=10)
        final = manager.run(campaign["id"])
        assert final["status"] == "completed"
        assert len(final["intents"]) == 2
        assert all(item["status"] == "succeeded" for item in final["intents"])
        rows = TrafficStore(workspace["db"]).list(campaign_id=campaign["id"])
        assert len(rows) == 2 and rows[0]["campaign_id"] == campaign["id"]
        assert rows[0]["response_headers"]["Authorization"] == "[REDACTED]"
        graph = DualGraph(workspace["db"], workspace["project_id"], campaign["id"])
        coverage = graph.coverage(campaign_id=campaign["id"])
        assert coverage["tested"] > 0
        activity = graph.asset_activity(coverage["assets"][0]["id"])
        assert activity["anchors"] and activity["evidence"]
        exports = export_validation(workspace["db"], workspace["project_id"], campaign["id"])
        assert json.loads(open(exports["lineage"], encoding="utf-8").read())["campaign"]["id"] == campaign["id"]
        assert json.loads(open(exports["traffic"], encoding="utf-8").read())["log"]["entries"]
        assert workspace["db"].verify_audit()[0]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def test_out_of_scope_campaign_needs_a_human_and_then_runs_end_to_end(workspace):
    """The same chain, but behind the approval gate: nothing runs before a human."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{httpd.server_port}/"
        # Deliberately unlisted: 127.0.0.1 is not on the project allowlist here.
        workspace["db"].update_scope(workspace["project_id"], ["10.10.0.0/16"], [])
        scope = ExecutionScope(workspace["db"], workspace["approvals"])
        manager = CampaignManager(workspace["db"], scope, workspace["project_id"])
        campaign = manager.create("Approval-gated observation", target,
                                  max_steps=1, budget_seconds=30)
        manager.start(campaign["id"])

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if manager.get(campaign["id"])["status"] == "waiting_approval":
                break
            time.sleep(0.02)
        assert manager.get(campaign["id"])["status"] == "waiting_approval"
        assert TrafficStore(workspace["db"], workspace["project_id"]).count() == 0

        requests = [r for r in workspace["approvals"].pending()
                    if r.action in ("campaign.execute", "observe_http")]
        assert requests
        workspace["approvals"].approve(requests[0].id, "human-reviewer",
                                       "authorised: local loopback test server")

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if manager.get(campaign["id"])["status"] == "completed":
                break
            time.sleep(0.02)
        final = manager.get(campaign["id"])
        assert final["status"] == "completed"
        rows = TrafficStore(workspace["db"]).list(campaign_id=campaign["id"])
        assert rows and rows[0]["response_headers"]["Authorization"] == "[REDACTED]"
        coverage = DualGraph(workspace["db"], workspace["project_id"],
                             campaign["id"]).coverage(campaign_id=campaign["id"])
        assert coverage["tested"] >= 1
        assert workspace["db"].verify_audit()[0]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def test_refused_campaign_never_touches_the_target(workspace):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{httpd.server_port}/"
        workspace["db"].update_scope(workspace["project_id"], ["10.10.0.0/16"], [])
        scope = ExecutionScope(workspace["db"], workspace["approvals"])
        manager = CampaignManager(workspace["db"], scope, workspace["project_id"])
        campaign = manager.create("Refused observation", target, max_steps=1,
                                  budget_seconds=30)
        manager.start(campaign["id"])

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if manager.get(campaign["id"])["status"] == "waiting_approval":
                break
            time.sleep(0.02)
        requests = [r for r in workspace["approvals"].pending()
                    if r.action in ("campaign.execute", "observe_http")]
        assert requests
        workspace["approvals"].reject(requests[0].id, "human-reviewer",
                                      "not authorised for this engagement")

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if manager.get(campaign["id"])["status"] == "stopped":
                break
            time.sleep(0.02)
        assert manager.get(campaign["id"])["status"] == "stopped"
        assert TrafficStore(workspace["db"], workspace["project_id"]).count() == 0
        assert workspace["db"].verify_audit()[0]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def test_the_validation_view_reads_through_the_api_boundary():
    """Front end -> back end: the view prefers the same boundary the API uses."""
    from types import SimpleNamespace

    from zeus.workspaces.validation import ValidationWorkspace

    calls = []

    class _Client:
        def call(self, capability, method, **arguments):
            calls.append((capability, method, arguments))
            return ["from-api"]

    class _Service:
        def traffic_list(self, *args, **kwargs):
            return ["from-service"]

    stub = SimpleNamespace(ctx=SimpleNamespace(api=_Client()), validation=_Service())
    got = ValidationWorkspace._boundary(stub, "traffic.evidence", "list",
                                        stub.validation.traffic_list, limit=5)
    assert got == ["from-api"]
    assert calls == [("traffic.evidence", "list", {"limit": 5})]

    # without a boundary the view still works, straight from the service
    offline = SimpleNamespace(ctx=SimpleNamespace(api=None), validation=_Service())
    assert ValidationWorkspace._boundary(offline, "traffic.evidence", "list",
                                         offline.validation.traffic_list) == ["from-service"]


def test_chat_routes_agent_requests_through_the_boundary():
    """The assistant sees the same agent registry as the UI and the API."""
    from types import SimpleNamespace

    from zeus.workspaces.assistant import AssistantWorkspace

    calls = []

    class _Client:
        def call(self, capability, method, **arguments):
            calls.append((capability, method, arguments))
            return {"agent": "reconnaissance"}

    stub = SimpleNamespace(ctx=SimpleNamespace(api=_Client()))
    assert AssistantWorkspace._agent_route(stub, "ask recon to map the login page") == {
        "agent": "reconnaissance"}
    assert calls == [("agent.specialized", "route",
                      {"task": "ask recon to map the login page"})]

    # a message with no agent word is not routed
    assert AssistantWorkspace._agent_route(stub, "hello there") is None
    # and no boundary means no routing, never a crash
    offline = SimpleNamespace(ctx=SimpleNamespace(api=None))
    assert AssistantWorkspace._agent_route(offline, "recon please") is None
