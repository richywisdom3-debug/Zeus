"""Regression tests for offensive-capability fixes.

Covers expanded wordlists, stdlib fallbacks, scope/tier approvals reaching the
engine, runtime isolation routing, active HTTP campaigns (forms, session
variables, response analysis) and the model-assisted active planner.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from zeus.planner_loop import CampaignManager, Planner
from zeus.security import ExecutionScope, PERMIT, PROMPT, ScopeDenied


def wait_for(predicate, timeout=10.0, message="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {message}")


# --------------------------------------------------------------- engine fixes
def test_wordlists_are_expanded_and_stdlib_fallbacks_work(tmp_path, workspace,
                                                         monkeypatch):
    from zeus.engine_service import EngineService

    service = EngineService(tmp_path / "svcdata", workspace["db"].path)
    try:
        users = service.engine.DEFAULT_USERS.read_text(encoding="utf-8").splitlines()
        passes = service.engine.DEFAULT_PASSES.read_text(encoding="utf-8").splitlines()
        assert len(users) >= 80
        assert len(passes) >= 250

        dig = service.engine.Task("DNS lookup", "command",
                                  ["dig", "+short", "ANY", "localhost"],
                                  10, 80, "dns", "T1590", "enumerate", "test", 0.5)
        dns_out = service.executor._py_fallback(dig)
        assert dns_out and "127.0.0.1" in dns_out

        def fake_whois(server, query, timeout=8.0):
            if server == "whois.iana.org":
                return "refer: whois.example.test\n"
            return f"server={server} query={query}"

        monkeypatch.setattr(service.engine, "_whois_query", fake_whois)
        whois_out = service.engine.whois_lookup("example.test")
        assert "server=whois.example.test" in whois_out
        assert "query=example.test" in whois_out

        status = service.tool_status()
        assert set(status["present"]) | set(status["missing"]) == set(status["declared"])
        assert not (set(status["present"]) & set(status["missing"]))
        assert set(status["native_fallbacks"]) <= set(status["missing"])
        assert set(status["unsupported"]) <= set(status["missing"])
        assert "dig" in status["native_fallbacks"] or "dig" in status["present"]
        assert "hydra" in status["native_fallbacks"] or "hydra" in status["present"]
        assert service.isolation_status()[
            "task_execution_routed_through_isolator"] is True
    finally:
        service.close()


def test_web_surface_probe_detects_headers_reflection_and_redirect():
    from zeus.constants import engine_path
    from zeus.engine_service import _load_engine

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            query = parse_qs(urlsplit(self.path).query)
            value = (query.get("q") or [""])[0]
            if value.startswith("https://example.invalid"):
                self.send_response(302)
                self.send_header("Location", "https://example.invalid/zeus-redirect")
                self.end_headers()
                return
            body = f"<html><title>Probe</title>{value}</html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "TestServer/1.0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):  # noqa: N802
            self.send_response(204)
            self.send_header("Allow", "GET, POST, OPTIONS")
            self.end_headers()

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/?q=1"
        engine = _load_engine(engine_path())
        out = engine.web_surface_probe(url)
        assert "[200 OK]" in out
        assert "Server: TestServer/1.0" in out
        assert "Missing security headers:" in out
        assert "is vulnerable: unescaped HTML marker reflected" in out
        assert "off-host redirect" in out
        assert "OPTIONS status: 204" in out and "Allow: GET, POST, OPTIONS" in out
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_sqli_probe_checks_get_and_post(monkeypatch):
    from zeus.constants import engine_path
    from zeus.engine_service import _load_engine

    engine = _load_engine(engine_path())
    calls = []

    def fake_fetch(url, timeout=6.0, method="GET", data=None, headers=None):
        calls.append((url, method, data))
        if (data and b"%27" in data) or (isinstance(url, str) and "%27" in url):
            return 200, "OK", "You have an error in your SQL syntax near ..."
        return 200, "OK", "normal page"

    monkeypatch.setattr(engine, "_fetch", fake_fetch)
    out = engine.sqli_probe("http://target.test/item?id=1")
    assert "Parameter: id" in out and "is vulnerable" in out
    out_post = engine.sqli_probe("http://target.test/item", data="id=1")
    assert "Parameter: id (POST) is vulnerable" in out_post
    assert any(method == "POST" for _url, method, _data in calls)


def test_allowlisted_t2_requires_its_own_approval(workspace):
    db, approvals = workspace["db"], workspace["approvals"]
    pid = workspace["project_id"]
    scope = ExecutionScope(db, approvals)
    decision = scope.authorise(pid, "10.10.4.4", "active-request", "T2",
                               ips=["10.10.4.4"])
    assert decision.decision == PROMPT
    assert decision.classification == "ALLOWLISTED"
    pending = approvals.pending()
    assert len(pending) == 1 and pending[0].tier == "T2"
    approvals.reject(pending[0].id, "operator", "not needed")

    approvals.arm_auto("SESSION", ["T2"], ["ALLOWLISTED"], pid)
    permitted = scope.authorise(pid, "10.10.4.4", "active-request", "T2",
                                ips=["10.10.4.4"])
    assert permitted.decision == PERMIT
    assert permitted.detail.get("auto") is True


def test_approval_reaches_engine_execute_and_runs_isolated(workspace, tmp_path):
    from zeus.engine_service import EngineService

    db, approvals = workspace["db"], workspace["approvals"]
    pid = workspace["project_id"]
    service = EngineService(tmp_path / "svcdata", workspace["db"].path)
    service.set_scope(ExecutionScope(db, approvals))
    try:
        target = "192.0.2.55"
        decision = service.scope.authorise(pid, target, "probe", "T1",
                                           ips=[target])
        assert decision.decision == PROMPT
        approval_id = decision.detail["approval_id"]
        approvals.approve(approval_id, "operator", "authorised for test")

        task = service.engine.Task(
            "isolated echo", "command",
            [sys.executable, "-c",
             "import os; print('MARK', os.environ.get('ZEUS_ISOLATED'))"],
            15, 80, "test", "T1595", "enumerate", "test", 0.5)
        task.host = target

        with pytest.raises(ScopeDenied):
            service.execute(task, project_id=pid)
        result = service.execute(task, project_id=pid, approval_id=approval_id)
        assert result.status == "done", result.output
        assert "MARK 1" in result.output

        db.add_approval_event(approval_id, "REJECT", "operator", "revoked")
        with pytest.raises(ScopeDenied):
            service.execute(task, project_id=pid, approval_id=approval_id)
    finally:
        service.close()


# ------------------------------------------------------------ planner pieces
def test_planner_discovers_forms_and_keeps_same_origin():
    body = (
        '<form action="/login" method="post">'
        '<input name="user"><input type="password" name="pass">'
        '<input type="hidden" name="csrf" value="abc"></form>'
        '<form action="http://evil.example.test/x" method="post">'
        '<input name="x"></form>'
        '<form action="/search" method="get"><input name="q"></form>')
    steps = Planner().forms("http://lab.example.test/", "text/html", body,
                            set(), 10)
    assert len(steps) == 2
    action, url, _deps, params = steps[0]
    assert action == "http_form" and url == "http://lab.example.test/login"
    assert params["method"] == "POST"
    assert params["fields"] == {"user": "zeusprobe",
                                "pass": "ZeusProbe!2026", "csrf": "abc"}
    assert steps[1][1] == "http://lab.example.test/search"
    assert steps[1][3]["method"] == "GET"


def test_ai_planner_proposes_valid_active_requests_only():
    from zeus.ai_planner import AIPlanner

    class _AI:
        def __init__(self):
            self.calls = 0

        def available(self):
            return True

        def default_model(self):
            return "fake"

        def chat(self, messages, model, **kwargs):
            self.calls += 1
            return json.dumps({"steps": [
                {"action": "http_request", "method": "POST",
                 "url": "https://target.test/login", "body": "user=a&pass=b",
                 "headers": {"Host": "evil.test", "X-Probe": "1"},
                 "extract": {"tok": {"header": "X-Token"}}},
                {"action": "http_request", "method": "CONNECT",
                 "url": "https://target.test/nope"},
                {"action": "http_request", "url": "https://elsewhere.test/x"},
                {"action": "observe_http", "url": "https://target.test/a"},
            ]})

    tool = AIPlanner(_AI(), call_budget=5)
    active = tool.plan_http(goal="check authentication",
                            target="https://target.test/", remaining=5)
    assert len(active) == 2
    action, url, _deps, params = active[0]
    assert action == "http_request" and url == "https://target.test/login"
    assert params["method"] == "POST" and params["body"] == "user=a&pass=b"
    assert params["headers"] == {"X-Probe": "1"}
    assert params["extract"]["tok"]["header"] == "X-Token"
    assert active[1][0] == "observe_http"

    passive = tool.plan(goal="check authentication",
                        target="https://target.test/", remaining=5)
    assert [step[0] for step in passive] == ["observe_http"]


def test_campaign_form_submission_requires_t2_and_runs(workspace):
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def _record(self, body=b""):
            requests.append({
                "method": self.command, "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            })

        def do_GET(self):  # noqa: N802
            self._record()
            if self.path == "/":
                body = (
                    '<html><body><form action="/login" method="post">'
                    '<input name="user"><input type="password" name="pass">'
                    '</form></body></html>').encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            self._record(body)
            if self.path == "/login":
                payload = b'{"ok":false}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        db, approvals = workspace["db"], workspace["approvals"]
        pid = workspace["project_id"]
        db.update_scope(pid, ["127.0.0.1"], [])
        scope = ExecutionScope(db, approvals)
        manager = CampaignManager(db, scope, pid)
        campaign = manager.create("probe login form", origin + "/",
                                  max_steps=2, budget_seconds=20)
        manager.start(campaign["id"])
        wait_for(lambda: manager.get(campaign["id"])["status"] == "waiting_approval",
                 message="T2 form approval prompt")
        assert not [r for r in requests if r["method"] == "POST"]
        pending = [r for r in approvals.pending()
                   if r.action == "http_form" and r.tier == "T2"]
        assert len(pending) == 1
        approvals.approve(pending[0].id, "operator", "approved active form probe")
        wait_for(lambda: manager.get(campaign["id"])["status"] == "completed",
                 message="approved form campaign to complete")
        posts = [r for r in requests if r["method"] == "POST"]
        assert len(posts) == 1 and posts[0]["path"] == "/login"
        fields = parse_qs(posts[0]["body"].decode())
        assert fields["user"] == ["zeusprobe"]
        assert fields["pass"] == ["ZeusProbe!2026"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_campaign_extracts_session_header_for_dependent_request(workspace):
    seen: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append({"path": self.path,
                         "auth": self.headers.get("Authorization", "")})
            if self.path == "/auth":
                body = b"token issued"
                self.send_response(200)
                self.send_header("X-Token", "tok-123")
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api":
                payload = json.dumps({"seen": self.headers.get("Authorization", "")}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        db, approvals = workspace["db"], workspace["approvals"]
        pid = workspace["project_id"]
        db.update_scope(pid, ["127.0.0.1"], [])
        manager = CampaignManager(db, ExecutionScope(db, approvals), pid)
        campaign = manager.create("session flow", origin + "/health",
                                  max_steps=5, budget_seconds=20)
        manager.add_goal(campaign["id"], "capture token", origin + "/auth",
                         action="http_request",
                         params={"method": "GET",
                                 "extract": {"token": {"header": "X-Token"}}})
        auth_id = [i for i in manager.get(campaign["id"])["intents"]
                   if i["target"].endswith("/auth")][0]["id"]
        manager.add_goal(campaign["id"], "use token", origin + "/api",
                         depends_on=[auth_id], action="http_request",
                         params={"method": "GET",
                                 "headers": {
                                     "Authorization": "Bearer {{token}}"}})
        final = manager.run(campaign["id"])
        assert final["status"] == "completed", final.get("error")
        api = [row for row in seen if row["path"] == "/api"]
        assert api and api[0]["auth"] == "Bearer tok-123", seen
        auth = [i for i in final["intents"] if i["target"].endswith("/auth")][0]
        assert auth["result"]["extracted"]["token"] == "tok-123"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_recon_agent_reports_real_tool_status(tmp_path, workspace):
    from zeus import specialized_agents as sa
    from zeus.engine_service import EngineService

    service = EngineService(tmp_path / "svcdata", workspace["db"].path)
    try:
        ctx = SimpleNamespace(
            db=workspace["db"], config=workspace["config"],
            approvals=workspace["approvals"],
            project_id=workspace["project_id"], engine=service,
            telemetry=SimpleNamespace(), operator=lambda: "operator")
        manager = sa.build_manager(ctx)
        envelope = manager.dispatch("reconnaissance", "status", {})
        assert envelope["ok"], envelope.get("error")
        result = envelope["result"]
        tools = result["tools"]
        assert set(tools["present"]) | set(tools["missing"]) == set(tools["declared"])
    finally:
        service.close()


def test_payloads_workspace_native_listener_controls(qapp, tmp_path, monkeypatch):
    import socket
    from zeus.app import build_context
    from zeus.workspaces.payloads import PayloadsWorkspace

    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ZEUS_NO_INTRO", "1")
    ctx, controller = build_context(qapp)
    original_start = ctx.engine.start_listener
    monkeypatch.setattr(
        ctx.engine, "start_listener",
        lambda port=0, bind_host="", mode="direct": original_start(
            port=port, bind_host="127.0.0.1", mode=mode))

    def pump_until(predicate, timeout=6.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            qapp.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    ws = PayloadsWorkspace(ctx)
    client = None
    try:
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        ws.lport.setValue(port)
        ws._start_listener()
        assert pump_until(lambda: ctx.engine.listener_status()["running"]), \
            ws.log.toPlainText()
        assert pump_until(lambda: ws.stop_button.isEnabled())

        client = socket.create_connection(("127.0.0.1", port), timeout=3)
        client.sendall(b"hello-from-callback\n")
        assert pump_until(lambda: ws.session_combo.count() == 1), \
            ws.log.toPlainText()
        assert pump_until(lambda: "hello-from-callback" in ws.log.toPlainText())
        ws.session_combo.setCurrentIndex(0)
        ws.send_input.setText("id")
        ws._send_listener()
        client.settimeout(3)
        received = client.recv(1024)
        assert b"id" in received
        assert ">> id" in ws.log.toPlainText()

        ws._stop_listener()
        assert pump_until(lambda: not ctx.engine.listener_status()["running"])
        assert pump_until(lambda: not ws.stop_button.isEnabled())
    finally:
        if client is not None:
            client.close()
        ws._listener_timer.stop()
        try:
            ctx.engine.stop_listener()
        except Exception:
            pass
        ws.deleteLater()
        controller.stop()
        ctx.engine.close()
        qapp.processEvents()


def test_campaign_response_analysis_records_honest_findings(workspace):
    body = (b"<html><title>App</title>\n"
            b"DB_PASSWORD=secret\nzeusprobe\n</html>")

    def sender(url, timeout, limit):
        return {"url": url, "status": 200,
                "headers": {"Content-Type": "text/html",
                            "Server": "nginx/1.25.0"},
                "body_bytes": body}

    db, approvals = workspace["db"], workspace["approvals"]
    pid = workspace["project_id"]
    manager = CampaignManager(db, ExecutionScope(db, approvals), pid,
                              sender=sender)
    campaign = manager.create("inspect env", "http://lab.example.test/.env?q=zeusprobe",
                              max_steps=1, budget_seconds=10)
    final = manager.run(campaign["id"])
    assert final["status"] == "completed", final.get("error")
    rows = db.query("SELECT title, severity FROM findings WHERE project_id=?", (pid,))
    by_title = {row["title"]: row["severity"] for row in rows}
    assert by_title.get("Exposed environment file") == "high"
    assert by_title.get("Missing HTTP security headers") == "low"
    assert "Input value reflected in HTML response" in by_title
    assert any(title.startswith("HTTP 200 response observed")
               for title in by_title)
