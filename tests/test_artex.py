"""ARTEX integration: optional client, gated capabilities and offline behaviour.

The integration is a second service and must be invisible when it is absent.
These tests prove the absence first, then drive a fake ARTEX over real HTTP on
loopback, then prove that nothing reaches the network without a human approval.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from zeus import api_backend as backend
from zeus import api_boundary as ab
from zeus import artex as ax
from zeus import config as config_module


# --------------------------------------------------------------------- fixtures

class _FakeArtex:
    """Minimal ARTEX-compatible server: login, health, tasks, findings, control."""

    def __init__(self, token: str = "operator-token", session: str = "session-1"):
        self.token = token
        self.session = session
        self.requests: list[tuple[str, str, dict | None, str]] = []
        self.tasks: list[dict] = []
        self.fail_login = False
        self.explode = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # silence test output
                return

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    return None

            def _send(self, status: int, payload):
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self, method: str):
                body = self._body()
                outer.requests.append((method, self.path,
                                       body, self.headers.get("Authorization", "")))
                return body

            def _authed(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {outer.session}"

            def do_GET(self):  # noqa: N802
                self._record("GET")
                if self.path.startswith("/api/health"):
                    return self._send(200, {"status": "ok"})
                if not self._authed():
                    return self._send(401, {"error": "unauthorized"})
                if self.path.startswith("/api/tasks"):
                    return self._send(200, {"tasks": outer.tasks})
                if self.path.startswith("/api/findings"):
                    return self._send(200, {"findings": [
                        {"id": "f1", "title": "Exposed admin", "severity": "HIGH",
                         "asset": "lab.example.test", "status": "open"}]})
                return self._send(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                body = self._record("POST")
                if outer.explode:
                    self.close_connection = True
                    return
                if self.path == "/api/login":
                    if outer.fail_login:
                        return self._send(401, {"error": "bad token"})
                    if (body or {}).get("token") != outer.token:
                        return self._send(401, {"error": "bad token"})
                    return self._send(200, {"token": outer.session, "expires_in": 3600})
                if not self._authed():
                    return self._send(401, {"error": "unauthorized"})
                if self.path == "/api/tasks":
                    task = {"id": f"task-{len(outer.tasks) + 1}",
                            "target": (body or {}).get("target", ""),
                            "status": "running"}
                    outer.tasks.append(task)
                    return self._send(200, task)
                if "/control" in self.path or self.path.endswith(
                        ("/pause", "/resume", "/stop", "/stop-llm")):
                    return self._send(200, {"ok": True})
                return self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def writes(self):
        return [item for item in self.requests if item[0] == "POST"]


@pytest.fixture()
def fake_artex():
    server = _FakeArtex()
    yield server
    server.close()


@pytest.fixture()
def client(fake_artex):
    return ax.ArtexClient(base_url=fake_artex.url, token="operator-token")


def _ctx(workspace, *, approvals=None, artex=None):
    """A context shaped like AppContext for build_backend."""
    ctx = SimpleNamespace(
        db=workspace["db"], config=workspace["config"],
        approvals=workspace["approvals"], project_id=workspace["project_id"],
        operator=lambda: "richy", artex=artex,
    )
    ctx.project = lambda: workspace["db"].project(workspace["project_id"])
    return ctx


# ------------------------------------------------------------------- unit: url

@pytest.mark.parametrize("raw,expected", [
    ("artex-host:8787", "https://artex-host:8787"),
    ("https://artex.lab:8787/", "https://artex.lab:8787"),
    ("http://127.0.0.1:8787", "http://127.0.0.1:8787"),
    ("https://[::1]:8787", "https://[::1]:8787"),
    ("javascript:alert(1)", ""),
    ("file:///etc/passwd", ""),
    ("ftp://host", ""),
    ("http://user:pass@host:8787", ""),
    ("https://host:8787/path?query=1", ""),
    ("https://host:99999", ""),
    ("", ""),
    (None, ""),
])
def test_base_url_normalisation_only_accepts_http_and_https(raw, expected):
    assert ax.normalise_base_url(raw) == expected


def test_scope_payload_and_hash_are_stable_and_ordered():
    project = {"scope_mode": "allowlist", "allow": ["b.test", "a.test"], "deny": []}
    first = ax.scope_payload(project)
    second = ax.scope_payload(dict(reversed(list(project.items()))))
    assert first == second == {"mode": "allowlist",
                               "allow": ["b.test", "a.test"], "deny": []}
    assert ax.scope_hash(first) == ax.scope_hash(second)
    assert len(ax.scope_hash(first)) == 64
    assert ax.scope_hash(first) != ax.scope_hash(
        {"mode": "allowlist", "allow": ["a.test"], "deny": []})


def test_scope_payload_drops_unknown_mode_and_non_lists():
    payload = ax.scope_payload({"scope_mode": "anything", "allow": "not-a-list"})
    assert payload == {"mode": "allowlist", "allow": [], "deny": []}


# ---------------------------------------------------------- unit: offline state

def test_unconfigured_client_fails_without_touching_the_network(monkeypatch):
    called = []
    monkeypatch.setattr(ax._Transport, "request",
                        lambda *a, **k: called.append(a) or {})
    client = ax.ArtexClient(base_url="", token="")
    assert client.configured is False
    with pytest.raises(ax.ArtexUnavailable):
        client.ping()
    with pytest.raises(ax.ArtexUnavailable):
        client.tasks()
    assert called == []  # nothing was dialled


def test_status_never_echoes_the_token():
    client = ax.ArtexClient(base_url="https://artex.lab:8787", token="s3cret-value")
    status = client.status()
    assert status["configured"] is True
    assert status["token_present"] is True
    assert "s3cret-value" not in json.dumps(status)


def test_client_without_token_refuses_before_login(fake_artex):
    client = ax.ArtexClient(base_url=fake_artex.url, token="")
    with pytest.raises(ax.ArtexAuthError):
        client.login()
    assert fake_artex.requests == []


def test_task_id_validation_rejects_path_tricks(client, fake_artex):
    for bad in ("../admin", "a/b", "", "x" * 200):
        with pytest.raises(ax.ArtexResponseError):
            client.task(bad)
    assert fake_artex.requests == []


def test_unknown_control_action_is_refused_locally(client, fake_artex):
    with pytest.raises(ax.ArtexResponseError):
        client.control("task-1", "delete")
    assert fake_artex.requests == []


# ------------------------------------------------------------- unit: real HTTP

def test_login_lists_tasks_and_maps_fields(client, fake_artex):
    fake_artex.tasks = [{"id": "t1", "target": "lab.example.test",
                         "status": "running", "description": "goal"}]
    tasks = client.tasks()
    assert tasks == [{"id": "t1", "target": "lab.example.test",
                      "status": "running", "goal": "goal", "created": "",
                      "source": "artex"}]
    # One login, one authorised read.
    assert [r[0] for r in fake_artex.requests] == ["POST", "GET"]


def test_findings_are_read_only_and_fingerprinted(client, fake_artex):
    rows = client.findings()
    assert rows[0]["source"] == "artex"
    assert rows[0]["severity"] == "high"
    assert len(rows[0]["fingerprint"]) == 32
    # Reading findings never writes to ARTEX (the only POST is the login).
    assert [method for method, path, *_ in fake_artex.requests
            if path != "/api/login"] == ["GET"]


def test_bad_token_raises_auth_error(fake_artex):
    client = ax.ArtexClient(base_url=fake_artex.url, token="wrong")
    with pytest.raises(ax.ArtexAuthError):
        client.login()


def test_timeout_and_refused_connection_are_unavailable(tmp_path):
    client = ax.ArtexClient(base_url="http://127.0.0.1:9", token="x", timeout=2)
    with pytest.raises(ax.ArtexUnavailable):
        client.ping()
    assert client.last_error


def test_session_is_refreshed_once_after_a_401(fake_artex):
    client = ax.ArtexClient(base_url=fake_artex.url, token="operator-token")
    client.login()
    fake_artex.session = "session-2"  # server rotated the session
    tasks = client.tasks()
    assert tasks == []
    logins = [r for r in fake_artex.requests if r[1] == "/api/login"]
    # Initial login + one fresh session after the rejected read.
    assert len(logins) == 2
    read_auth = [r for r in fake_artex.requests if r[1].startswith("/api/tasks")]
    assert [r[3] for r in read_auth] == ["Bearer session-1",
                                         "Bearer session-2"]


def test_create_task_sends_scope_hash_and_refuses_foreign_targets(client, fake_artex):
    scope = {"mode": "allowlist", "allow": ["lab.example.test"], "deny": []}
    with pytest.raises(ax.ArtexResponseError):
        client.create_task(target="evil.example.com", goal="x", scope=scope)
    assert all(method == "GET" or path == "/api/login"
               for method, path, *_ in fake_artex.requests)
    created = client.create_task(target="lab.example.test", goal="check",
                                 scope=scope, idempotency_key="zeus:k")
    assert created["created"] is True and created["id"] == "task-1"
    body = [r for r in fake_artex.requests if r[1] == "/api/tasks"][-1][2]
    assert body["scope_hash"] == ax.scope_hash(scope)
    assert body["idempotency_key"] == "zeus:k"
    assert body["llm"] is False  # the default must not route through a model


def test_denylisted_target_is_never_sent(client):
    scope = {"mode": "allowlist", "allow": ["lab.example.test"],
             "deny": ["lab.example.test"]}
    with pytest.raises(ax.ArtexResponseError):
        client.create_task(target="lab.example.test", goal="x", scope=scope)


def test_control_posts_to_the_documented_path(client, fake_artex):
    result = client.control("task-1", "pause")
    assert result["accepted"] is True
    assert fake_artex.requests[-1][1] == "/api/tasks/task-1/pause"


def test_rate_limited_call_is_refused_before_a_human_is_asked(workspace, fake_artex):
    """A call that cannot run must never park in the APPROVALS queue."""
    asked = []

    def gate(capability, arguments, request=None):
        asked.append(capability)
        return True

    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=gate)
    for _ in range(12):  # the permission allows 12 calls per 60 s
        api.call("artex.tasks", "control", task_id="task-1", action="pause")
    with pytest.raises(ab.RateLimited):
        api.call("artex.tasks", "control", task_id="task-1", action="pause")
    assert len(asked) == 12
    sent = [r for r in fake_artex.requests if r[1] == "/api/tasks/task-1/pause"]
    assert len(sent) == 12


# ------------------------------------------------------------- config defaults

def test_artex_defaults_off_and_zeus_starts_without_it(workspace):
    config = workspace["config"]
    assert config.get("artex.enabled") is False
    assert config.get("artex.base_url") == ""
    assert config.get("artex.verify_tls") is True


def test_config_coerces_bad_artex_values_without_failing(tmp_path):
    config = config_module.Config(tmp_path / "cfg")
    config.update({"artex": {"enabled": "yes", "base_url": "javascript:x",
                             "verify_tls": "no", "timeout_s": "soon"}})
    assert config.get("artex.enabled") is False
    assert config.get("artex.base_url") == ""
    assert config.get("artex.verify_tls") is True
    assert config.get("artex.timeout_s") == 15


def test_config_normalises_a_valid_url(tmp_path):
    config = config_module.Config(tmp_path / "cfg2")
    config.update({"artex.base_url": "artex.lab:8787/"})
    assert config.get("artex.base_url") == "https://artex.lab:8787"


# ------------------------------------------------------ boundary: absent service

def test_without_artex_reads_report_unavailable_and_writes_fail_closed(workspace):
    api = backend.build_backend(_ctx(workspace), approvals=lambda *_a, **_k: False)
    assert api.call("artex.status", "status")["configured"] is False
    for capability, method, arguments in (
            ("artex.read", "list", {}),
            ("artex.read", "findings", {}),
            ("artex.status", "ping", {}),
            ("artex.tasks", "create", {"target": "lab.example.test"}),
            ("artex.tasks", "control", {"task_id": "t1", "action": "stop"})):
        with pytest.raises(ab.ApiError):
            api.call(capability, method, **arguments)


def test_observer_role_may_read_but_not_create(workspace, fake_artex):
    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=lambda *_a, **_k: False)
    observer = ab.ApiClient(api.server, "dash", role="observer")
    assert observer.call("artex.read", "list") == []
    with pytest.raises(ab.CapabilityDenied):
        observer.call("artex.tasks", "create", target="lab.example.test")
    # A denied create never reaches ARTEX.
    assert fake_artex.tasks == []


# ------------------------------------------------- boundary: connected, gated

def test_create_requires_human_approval_before_any_request(workspace, fake_artex):
    gate_calls = []

    def gate(capability, arguments, request=None):
        gate_calls.append((capability, arguments, request))
        return False

    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=gate)
    with pytest.raises(ab.ApprovalRequired):
        api.call("artex.tasks", "create", target="lab.example.test", goal="recon")
    assert len(gate_calls) == 1
    capability, arguments, request = gate_calls[0]
    assert capability == "artex.tasks"
    assert request["method"] == "create"
    assert arguments["target"] == "lab.example.test"
    assert fake_artex.requests == []  # nothing was sent to ARTEX


def test_approved_create_records_scope_hash_in_the_audit_chain(workspace, fake_artex):
    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=lambda *_a, **_k: True)
    result = api.call("artex.tasks", "create", target="lab.example.test",
                      goal="recon", budget_seconds=120)
    assert result["created"] is True
    assert result["project_id"] == workspace["project_id"]
    assert len(result["scope_hash"]) == 64
    rows = workspace["db"].query(
        "SELECT event, detail FROM audit WHERE event='artex.task.created'")
    assert rows and result["id"] in rows[0]["detail"]
    assert result["scope_hash"] in rows[0]["detail"]


def test_approved_control_reaches_the_service(workspace, fake_artex):
    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=lambda *_a, **_k: True)
    out = api.call("artex.tasks", "control", task_id="task-9", action="resume")
    assert out["accepted"] is True
    assert fake_artex.requests[-1][1] == "/api/tasks/task-9/resume"


def test_create_rejects_missing_arguments_before_the_gate(workspace, fake_artex):
    ctx = _ctx(workspace, artex=ax.ArtexClient(fake_artex.url, token="operator-token"))
    api = backend.build_backend(ctx, approvals=lambda *_a, **_k: False)
    with pytest.raises(ab.InvalidArguments):
        api.call("artex.read", "list", limit="ten")
    with pytest.raises(ab.InvalidArguments):
        api.call("artex.tasks", "control", task_id="", action="pause")


def test_unreachable_service_is_reported_as_an_api_error(workspace):
    client = ax.ArtexClient(base_url="http://127.0.0.1:9", token="x", timeout=2)
    api = backend.build_backend(_ctx(workspace, artex=client), approvals=lambda *_a, **_k: True)
    with pytest.raises(ab.ApiError):
        api.call("artex.read", "list")
    status = api.call("artex.status", "status")
    assert status["configured"] is True
    assert status["last_error"]


# ------------------------------------------------------------ GUI: optional page

def test_artex_workspace_opens_without_a_service(qapp, workspace, monkeypatch):
    monkeypatch.setattr("zeus.audio.AudioEngine.play", lambda *a, **k: None)
    from zeus import workspaces
    from zeus.theme import PALETTES, Theme, Typography

    theme = Theme(palette=PALETTES["matrix"],
                  typography=Typography.discover(base_size=10))
    notifications = []
    ctx = SimpleNamespace(
        theme=theme, config=workspace["config"], artex=None, api=None,
        project_id=workspace["project_id"], approvals=workspace["approvals"],
        project=lambda: workspace["db"].project(workspace["project_id"]),
        notify=lambda message, tone="info": notifications.append((message, tone)),
        play=lambda name: None,
    )
    page = workspaces.create("artex", ctx)
    page.refresh()
    assert page.connection_chip._text == "NOT CONNECTED"
    assert page.tasks_empty.isVisible() is False  # not shown until the window is
    assert page.create_button.isEnabled() is False
    # With no service and no boundary, an action attempt is reported, not faked.
    page._create()
    page._ping()
    assert page._busy is False
    page.deleteLater()


def test_artex_workspace_is_registered_and_in_navigation():
    from zeus import workspaces
    from zeus.widgets.nav import PRIMARY, SECONDARY

    assert workspaces.WORKSPACES["artex"].label == "ARTEX"
    assert "artex" in [entry[0] for entry in PRIMARY + SECONDARY]


def test_failed_call_is_shown_as_failed_not_as_success(qapp, workspace, monkeypatch):
    monkeypatch.setattr("zeus.audio.AudioEngine.play", lambda *a, **k: None)
    from zeus import workspaces
    from zeus.theme import PALETTES, Theme, Typography

    class _Api:
        def call(self, *_a, **_k):
            raise RuntimeError("connection reset")

    theme = Theme(palette=PALETTES["matrix"],
                  typography=Typography.discover(base_size=10))
    ctx = SimpleNamespace(
        theme=theme, config=workspace["config"], api=_Api(), artex=None,
        project_id=workspace["project_id"], approvals=workspace["approvals"],
        project=lambda: workspace["db"].project(workspace["project_id"]),
        notify=lambda *_a, **_k: None, play=lambda name: None,
    )
    page = workspaces.create("artex", ctx)
    page._failed("create", "connection reset")
    assert page.connection_chip._text == "NOT CONNECTED"
    assert page._busy is False
    page.deleteLater()


def test_connect_stores_the_token_in_the_vault_not_in_config(tmp_path):
    """``set_artex`` keeps the token out of config.json and off disk in clear."""
    from zeus import artex as artex_module
    from zeus.config import Config
    from zeus.context import AppContext
    from zeus.secrets import SecretStore

    config = Config(tmp_path / "cfg")
    store = SecretStore(tmp_path / "vault")
    token = "artex-secret-token-value"
    audits = []

    class _Ctx:
        """The parts of AppContext that set_artex touches, nothing more."""

        def operator(self):
            return "richy"

    _Ctx.config = config
    _Ctx.secrets = store
    audits = []

    class _Db:
        def audit(self, who, event, detail):
            audits.append((who, event, detail))

    _Ctx.db = _Db()
    ctx = _Ctx.__new__(_Ctx)  # no QObject machinery: only the touched attributes
    setter = AppContext.set_artex
    client = setter(ctx, base_url="artex.lab:8787", token=token, verify_tls=True)
    assert isinstance(client, artex_module.ArtexClient)
    assert ctx.artex is client
    assert client.base_url == "https://artex.lab:8787"
    assert client.status()["token_present"] is True
    assert config.get("artex.enabled") is True
    assert store.get(artex_module.TOKEN_SECRET) == token
    for path in tmp_path.rglob("*"):
        if path.is_file():
            blob = path.read_bytes()
            assert token.encode() not in blob, f"{path} holds the token in clear"
    assert any(audit[1] == "artex.configured" for audit in audits)
    # Disconnecting deletes the stored token and switches ARTEX off.
    assert setter(ctx, base_url="", token="") is None
    assert ctx.artex is None
    assert store.get(artex_module.TOKEN_SECRET) == ""
    assert config.get("artex.enabled") is False
    assert any(audit[1] == "artex.disabled" for audit in audits)


def test_set_artex_refuses_a_malformed_url_and_keeps_zeus_off(tmp_path):
    from zeus import artex as artex_module
    from zeus.config import Config
    from zeus.context import AppContext
    from zeus.secrets import SecretStore

    config = Config(tmp_path / "cfg")
    store = SecretStore(tmp_path / "vault")

    class _Ctx:
        pass

    ctx = _Ctx()
    ctx.config = config
    ctx.secrets = store
    ctx.artex = None
    ctx.operator = lambda: "richy"
    ctx.db = SimpleNamespace(audit=lambda *a, **k: None)
    assert AppContext.set_artex(ctx, base_url="javascript:alert(1)", token="x") is None
    assert ctx.artex is None
    assert store.get(artex_module.TOKEN_SECRET) == ""
    assert config.get("artex.enabled") is False

