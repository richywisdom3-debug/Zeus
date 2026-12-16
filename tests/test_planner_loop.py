"""Durable planner/worker transitions: budgets, leases, pause/resume/cancel,
scope and approval gating, restart recovery and bounded planning."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zeus.database import utcnow
from zeus.dual_graph import DualGraph
from zeus.planner_loop import CampaignManager, Planner
from zeus.security import ExecutionScope


def manager(workspace, sender, **kwargs):
    return CampaignManager(workspace["db"], ExecutionScope(workspace["db"], workspace["approvals"]),
                           workspace["project_id"], sender=sender, **kwargs)


def list_scope(workspace, allow=("lab.example.test",), deny=()):
    workspace["db"].update_scope(workspace["project_id"], list(allow), list(deny))


def stub(status=200, body=b"", headers=None):
    def send(url, timeout, limit):
        return {"url": url, "status": status, "headers": dict(headers or {}), "body_bytes": body}
    return send


def wait_for(predicate, timeout=10.0, message="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {message}")


def test_claim_is_atomic_and_dependencies_do_not_cross_campaigns(workspace):
    list_scope(workspace)
    calls = []

    def send(url, timeout, limit):
        calls.append(url)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b""}

    service = manager(workspace, send)
    first = service.create("first", "http://lab.example.test/a")
    service.add_goal(first["id"], "dependent", "http://lab.example.test/b",
                     depends_on=[first["intents"][0]["id"]])
    other = service.create("other", "http://lab.example.test/c")
    assert other["intents"][0]["depends_on"] == []
    # A follower cannot run before its parent, and the initial goal is claimed once.
    assert service.run(first["id"])["status"] == "completed"
    assert len(calls) == 2 and len(set(calls)) == 2
    # A lease left behind by a crashed worker is recovered and finished once.
    service.db.execute("UPDATE campaign_intents SET status='running',claimed_by='crashed' "
                       "WHERE campaign_id=?", (other["id"],))
    assert service.run(other["id"])["status"] == "completed"


def test_budget_and_failure_are_terminal_not_retried_forever(workspace):
    list_scope(workspace)

    def send(url, timeout, limit):
        raise OSError("offline")

    service = manager(workspace, send)
    campaign = service.create("offline", "http://lab.example.test/", max_attempts=2)
    started = time.monotonic()
    final = service.run(campaign["id"])
    assert final["status"] == "failed"
    assert final["intents"][0]["attempts"] >= 2
    assert time.monotonic() - started < 10


def test_concurrent_claims_never_return_the_same_intent(workspace):
    list_scope(workspace)
    service = manager(workspace, stub())
    campaign = service.create("concurrent", "http://lab.example.test/one")
    for name in ("two", "three", "four"):
        service.add_goal(campaign["id"], name, f"http://lab.example.test/{name}")
    assert len(service.get(campaign["id"])["intents"]) == 4

    barrier = threading.Barrier(4)
    lock = threading.Lock()
    claimed, errors = [], []

    def worker():
        try:
            barrier.wait(5)
            for _ in range(2):
                intent = service._claim(campaign["id"], "peer")
                if intent:
                    with lock:
                        claimed.append(intent["id"])
        except Exception as exc:  # surfaced as a test failure below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert not errors, errors
    # A live lease may never be stolen, so every intent is handed out exactly once.
    assert len(claimed) == 4
    assert len(set(claimed)) == 4


def test_stale_lease_is_recovered_and_live_lease_is_respected(workspace):
    list_scope(workspace)
    service = manager(workspace, stub(), lease_seconds=5)
    campaign = service.create("leases", "http://lab.example.test/one")
    intent_id = campaign["intents"][0]["id"]

    service.db.execute("UPDATE campaign_intents SET status='running',claimed_by='live',"
                       "claimed_at=?,attempts=0 WHERE id=?", (utcnow(), intent_id))
    assert service._claim(campaign["id"], "peer") is None

    stale = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(timespec="seconds")
    service.db.execute("UPDATE campaign_intents SET claimed_at=? WHERE id=?", (stale, intent_id))
    recovered = service._claim(campaign["id"], "peer")
    assert recovered is not None
    assert recovered["id"] == intent_id


def test_restart_recovers_an_abandoned_campaign(workspace):
    list_scope(workspace)
    service = manager(workspace, stub())
    campaign = service.create("restart", "http://lab.example.test/one")
    # Simulate a process that died mid-flight: a lease with no timestamp.
    service.db.execute("UPDATE campaign_intents SET status='running',claimed_by='dead',"
                       "claimed_at='' WHERE id=?", (campaign["intents"][0]["id"],))
    restarted = manager(workspace, stub())
    assert restarted.run(campaign["id"])["status"] == "completed"


def test_pause_freezes_work_and_resume_finishes_it(workspace):
    list_scope(workspace)
    gate = threading.Event()
    calls, lock = [], threading.Lock()

    def send(url, timeout, limit):
        with lock:
            calls.append(url)
        gate.wait(10)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b""}

    service = manager(workspace, send)
    campaign = service.create("pausable", "http://lab.example.test/one",
                              max_steps=2, budget_seconds=20)
    service.add_goal(campaign["id"], "second", "http://lab.example.test/two")
    service.start(campaign["id"])
    wait_for(lambda: len(calls) == 1, message="first request in flight")

    service.pause(campaign["id"])
    assert service.get(campaign["id"])["status"] == "paused"
    gate.set()
    wait_for(lambda: service.get(campaign["id"])["intents"][0]["status"] == "succeeded",
             message="in-flight intent to settle")
    # Paused means no further claim happens, even though work is available.
    assert len(calls) == 1
    assert service.get(campaign["id"])["status"] == "paused"

    service.resume(campaign["id"])
    final = service.get(campaign["id"])
    wait_for(lambda: service.get(campaign["id"])["status"] == "completed",
             message="resumed campaign to finish")
    final = service.get(campaign["id"])
    assert calls == ["http://lab.example.test/one", "http://lab.example.test/two"]
    assert all(item["status"] == "succeeded" for item in final["intents"])


def test_stop_cancels_pending_intents_and_is_idempotent(workspace):
    list_scope(workspace)
    gate = threading.Event()
    calls, lock = [], threading.Lock()

    def send(url, timeout, limit):
        with lock:
            calls.append(url)
        gate.wait(10)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b""}

    service = manager(workspace, send)
    campaign = service.create("stoppable", "http://lab.example.test/one", budget_seconds=20)
    service.add_goal(campaign["id"], "second", "http://lab.example.test/two")
    service.start(campaign["id"])
    wait_for(lambda: len(calls) == 1, message="first request in flight")

    service.stop(campaign["id"])
    gate.set()
    wait_for(lambda: service.get(campaign["id"])["status"] == "stopped",
             message="campaign to stop")
    final = service.get(campaign["id"])
    assert sorted(item["status"] for item in final["intents"]) == ["cancelled", "succeeded"]
    assert len(calls) == 1
    # Stopping twice is a no-op, not an error.
    assert service.stop(campaign["id"])["status"] == "stopped"
    assert service.stop(campaign["id"])["status"] == "stopped"


def test_step_budget_bounds_planned_follow_ups(workspace):
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = ("<html>" + "".join(f'<a href="/n{i}">n{i}</a>'
                                       for i in range(5)) + "</html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{httpd.server_port}/"
        list_scope(workspace, allow=["127.0.0.1"])
        requests = []
        inner = CampaignManager._send

        def counting(url, timeout, limit):
            requests.append(url)
            return inner(url, timeout, limit)

        service = manager(workspace, counting)
        campaign = service.create("bounded", base, max_steps=3, budget_seconds=20)
        started = time.monotonic()
        final = service.run(campaign["id"])
        assert time.monotonic() - started < 20
        assert final["status"] == "stopped"
        assert len(requests) == 3
        assert "step budget exhausted" in (final["error"] or "")
        # The planner stops enqueueing once the step budget is spent.
        assert len(final["intents"]) <= 4
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def test_off_scope_goal_never_reaches_the_network(workspace):
    # lab.example.test is allowlisted by the fixture; outside.example.test is not.
    list_scope(workspace)
    calls = []

    def send(url, timeout, limit):
        calls.append(url)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b""}

    service = manager(workspace, send)
    campaign = service.create("scoped", "http://lab.example.test/ok")
    service.add_goal(campaign["id"], "outside", "http://outside.example.test/nope")

    # The engine now blocks on the human decision for the out-of-scope host; a
    # refusal must fail that goal rather than execute it or hang until the budget.
    import threading
    def refuse():
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            pending = [r for r in workspace["approvals"].pending()
                       if "outside.example.test" in r.target]
            if pending:
                workspace["approvals"].reject(pending[0].id, "human-reviewer",
                                              "out of scope for this engagement")
                return
            time.sleep(0.02)

    refuser = threading.Thread(target=refuse, daemon=True)
    refuser.start()
    final = service.run(campaign["id"])
    refuser.join(timeout=5)

    assert "http://outside.example.test/nope" not in calls
    off_scope = [i for i in final["intents"] if "outside.example.test" in i["target"]][0]
    assert off_scope["status"] == "failed"
    assert "scope denied" in (off_scope["error"] or "")
    assert final["status"] == "failed"
    # Fail closed into the human queue: the engine asked before running, and the
    # refusal (not a silent execution) is what stopped it.
    refusals = [r for r in workspace["approvals"].history(limit=20)
                if "outside.example.test" in r.target]
    assert refusals and refusals[0].status == "REJECTED"


def test_denylisted_target_cannot_create_a_campaign(workspace):
    list_scope(workspace, deny=["lab.example.test"])
    service = manager(workspace, stub())
    with pytest.raises(PermissionError):
        service.create("denied", "http://lab.example.test/")
    assert service.list() == []


def test_unlisted_target_waits_for_a_human_and_runs_once_approved(workspace):
    # Lab host is deliberately outside the allowlist so a human must decide.
    list_scope(workspace, allow=["10.10.0.0/16"])
    calls = []

    def send(url, timeout, limit):
        calls.append(url)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b"ok"}

    service = manager(workspace, send)
    campaign = service.create("needs approval", "http://lab.example.test/gate",
                              budget_seconds=20)
    service.start(campaign["id"])
    wait_for(lambda: service.get(campaign["id"])["status"] == "waiting_approval",
             message="campaign to await approval")
    # Nothing runs before the human decision.
    assert calls == []
    requests = [r for r in workspace["approvals"].pending() if r.action == "campaign.execute"]
    assert len(requests) == 1

    workspace["approvals"].approve(requests[0].id, "human-reviewer", "authorised for this test")
    wait_for(lambda: service.get(campaign["id"])["status"] == "completed",
             message="approved campaign to finish")
    final = service.get(campaign["id"])
    assert calls == ["http://lab.example.test/gate"]
    assert final["intents"][0]["status"] == "succeeded"


def test_unlisted_target_refused_by_a_human_never_runs(workspace):
    list_scope(workspace, allow=["10.10.0.0/16"])
    calls = []

    def send(url, timeout, limit):
        calls.append(url)
        return {"url": url, "status": 200, "headers": {}, "body_bytes": b"ok"}

    service = manager(workspace, send)
    campaign = service.create("refused", "http://lab.example.test/gate", budget_seconds=20)
    service.start(campaign["id"])
    wait_for(lambda: service.get(campaign["id"])["status"] == "waiting_approval",
             message="campaign to await approval")
    requests = [r for r in workspace["approvals"].pending() if r.action == "campaign.execute"]
    assert requests
    workspace["approvals"].reject(requests[0].id, "human-reviewer", "out of scope for this test")
    wait_for(lambda: service.get(campaign["id"])["status"] == "stopped",
             message="refused campaign to stop")
    final = service.get(campaign["id"])
    assert calls == []
    assert final["status"] == "stopped"
    assert final["intents"][0]["status"] == "cancelled"


def test_planner_stays_on_host_and_dedupes_without_obeying_response_text():
    planner = Planner()
    body = ('<a href="/b">b</a><a href="/b#fragment">b again</a>'
            '<a href="http://other.example.test/c">off host</a>'
            '<a href="mailto:someone@example.test">mail</a>'
            '<a href="javascript:alert(1)">js</a>'
            '<a href="http://user:secret@lab.example.test/d">creds</a>'
            '<a href="/e">e</a>'
            '<script>fetch("http://lab.example.test/from-script")</script>')
    seen = {"http://lab.example.test/a"}
    steps = planner.follow_up("http://lab.example.test/a", "text/html; charset=utf-8",
                              body, seen, 10)
    targets = [target for _action, target, _deps in steps]
    assert targets == ["http://lab.example.test/b",
                       "http://lab.example.test/d",
                       "http://lab.example.test/e"]
    assert all("secret" not in target for target in targets)
    assert "http://lab.example.test/from-script" not in targets
    # Every step is a plain observation action with no inherited dependencies.
    assert all(action == "observe_http" and deps == [] for action, _t, deps in steps)
    # The remaining budget caps how much the planner may enqueue.
    assert len(planner.follow_up("http://lab.example.test/a", "text/html", body, set(), 1)) == 1
    assert planner.follow_up("http://lab.example.test/a", "text/html", body, set(), 0) == []
    assert planner.follow_up("http://lab.example.test/a", "application/json", body, set(), 5) == []


def test_campaign_records_graph_lineage_and_timeline(workspace):
    list_scope(workspace)
    service = manager(workspace, stub())
    campaign = service.create("observable", "http://lab.example.test/one")
    service.run(campaign["id"])

    timeline = service.timeline(campaign["id"])
    events = [event["event"] for event in timeline]
    assert events[0] == "created"
    assert {"claimed", "succeeded", "completed"} <= set(events)

    graph = DualGraph(workspace["db"], workspace["project_id"], campaign["id"])
    nodes = graph.exploration.nodes(campaign_id=campaign["id"])
    kinds = {node["kind"] for node in nodes}
    assert {"goal", "intent"} <= kinds
    lineage = graph.lineage(campaign["id"])
    assert lineage["nodes"]
