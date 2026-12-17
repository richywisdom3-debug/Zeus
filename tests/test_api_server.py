"""Network API server: auth, roles, limits, validation, audit and shutdown."""
from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request

import pytest

from zeus import api_boundary as ab
from zeus.api_server import NetworkApiServer, TokenStore


def boundary():
    roles = {
        "operator": ab.Role("operator", {"data.read", "data.write", "system.status"}),
        "analyst": ab.Role("analyst", {"data.read"}),
        "agent": ab.Role("agent", {"data.read"}),
    }
    server = ab.ApiServer(roles=roles)
    server.register(ab.Permission("data.read", "read", ("get",)))
    server.register(ab.Permission("data.write", "write", ("put",), rate_limit=(2, 60.0)))
    server.register(ab.Permission("system.status", "status", ("sample",)))

    @server.expose("data.read", "get")
    def _get(key: str) -> str:
        return f"value-of-{key}"

    @server.expose("data.write", "put")
    def _put(key: str, value: str) -> dict:
        return {"key": key, "value": value}

    @server.expose("system.status", "sample")
    def _sample() -> dict:
        return {"ok": True, "mode": "loopback"}

    return server


def running_server(workspace, **kwargs):
    tokens = TokenStore(workspace["db"])
    server = NetworkApiServer(boundary(), tokens, db=workspace["db"], **kwargs)
    server.start()
    return server, tokens


def call(server, path, payload=None, token=None, method="POST", raw=None):
    url = f"{server.url}{path}"
    data = None
    headers = {}
    if raw is not None:
        data = raw
    elif payload is not None:
        data = json.dumps(payload).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode())


def read(key="a"):
    return {"capability": "data.read", "method": "get", "params": {"key": key}}


def write(key="a", value="b"):
    return {"capability": "data.write", "method": "put", "params": {"key": key, "value": value}}


def test_server_binds_loopback_on_an_ephemeral_port(workspace):
    server, _tokens = running_server(workspace)
    try:
        assert server.running is True
        assert server.host == "127.0.0.1"
        assert server.url.startswith("http://127.0.0.1:")
        assert server.port > 0
        assert server.status()["running"] is True
    finally:
        server.stop()
    assert server.running is False
    assert server.url == ""
    assert server.status()["running"] is False


def test_start_and_stop_are_idempotent(workspace):
    server, _tokens = running_server(workspace)
    first = server.url
    server.start()  # no-op while running
    assert server.url == first
    server.stop()
    server.stop()  # no-op after stop
    assert server.running is False


def test_remote_bind_is_refused_without_an_explicit_flag(workspace):
    with pytest.raises(ValueError):
        NetworkApiServer(boundary(), TokenStore(workspace["db"]), host="0.0.0.0",
                         db=workspace["db"])


def test_health_is_unauthenticated_and_json(workspace):
    server, _tokens = running_server(workspace)
    try:
        status, body = call(server, "/health", method="GET")
        assert status == 200
        assert body["ok"] is True
        assert body["service"] == "zeus-api"
    finally:
        server.stop()


def test_status_route_requires_a_token(workspace):
    server, tokens = running_server(workspace)
    try:
        status, body = call(server, "/api/v1/status", method="GET")
        assert status == 401
        assert body["error"]["code"] == "UNAUTHENTICATED"
        status, body = call(server, "/api/v1/status", method="GET", token=tokens.issue("operator"))
        assert status == 200
        assert body["result"]["mode"] == "loopback"
    finally:
        server.stop()


def test_authentication_is_required_and_rejects_bad_tokens(workspace):
    server, tokens = running_server(workspace)
    try:
        status, body = call(server, "/api/v1/call", read())
        assert status == 401
        assert body["error"]["code"] == "UNAUTHENTICATED"

        status, _body = call(server, "/api/v1/call", read(), token="not-a-real-token")
        assert status == 401

        status, body = call(server, "/api/v1/call", read(), token=tokens.issue("operator"))
        assert status == 200
        assert body["result"] == "value-of-a"
    finally:
        server.stop()


def test_tokens_are_stored_only_as_digests(workspace):
    server, tokens = running_server(workspace)
    try:
        token = tokens.issue("operator", workspace["project_id"])
        rows = workspace["db"].query("SELECT * FROM api_tokens")
        assert len(rows) == 1
        row = rows[0]
        assert row["token_sha256"] != token
        assert row["token_sha256"] == hashlib.sha256(token.encode("ascii")).hexdigest()
        assert row["role"] == "operator"
        assert tokens.authenticate(token)["role"] == "operator"
        assert tokens.authenticate("wrong") is None
        assert tokens.authenticate("") is None
        assert tokens.authenticate(None) is None
        assert tokens.has_tokens() is True
        assert tokens.bootstrap() is None  # already bootstrapped
        with pytest.raises(ValueError):
            tokens.issue("root")
    finally:
        server.stop()


def test_roles_are_enforced_over_http(workspace):
    server, tokens = running_server(workspace)
    try:
        analyst = tokens.issue("analyst")
        status, body = call(server, "/api/v1/call", write(), token=analyst)
        assert status == 403
        assert body["ok"] is False
        assert body["error"]["code"] == "PERMISSION_DENIED"

        operator = tokens.issue("operator")
        status, body = call(server, "/api/v1/call", write(), token=operator)
        assert status == 200
        assert body["result"] == {"key": "a", "value": "b"}
    finally:
        server.stop()


def test_invalid_requests_return_structured_json_errors(workspace):
    server, tokens = running_server(workspace)
    try:
        token = tokens.issue("operator")
        status, body = call(server, "/api/v1/call", token=token, raw=b"{not json")
        assert status == 400
        assert body["error"]["code"] == "INVALID"

        status, body = call(server, "/api/v1/call", token=token, raw=b"[1,2,3]")
        assert status == 400
        assert body["error"]["code"] == "INVALID"

        status, body = call(server, "/api/v1/call",
                            {"capability": "data.read", "params": {"key": "a"}}, token=token)
        assert status == 400
        assert "method" in body["error"]["message"]

        status, body = call(server, "/api/v1/call",
                            {"capability": "data.read", "method": "get", "params": [1]},
                            token=token)
        assert status == 400

        status, body = call(server, "/api/v1/call",
                            {"capability": "data.read", "method": "get",
                             "params": {"key": "a", "extra": 1}}, token=token)
        assert status == 400
        assert body["ok"] is False

        status, body = call(server, "/api/v1/call",
                            {"capability": "no.such.capability", "method": "get", "params": {}},
                            token=token)
        assert status == 404
        assert body["error"]["code"] == "UNKNOWN_CAPABILITY"

        status, body = call(server, "/nope", token=token)
        assert status == 404
        assert body["error"]["code"] == "NOT_FOUND"
    finally:
        server.stop()


def test_oversized_bodies_are_refused(workspace):
    server, tokens = running_server(workspace, body_limit=1024)
    try:
        token = tokens.issue("operator")
        payload = {"capability": "data.read", "method": "get", "params": {"key": "x" * 4000}}
        status, body = call(server, "/api/v1/call", payload, token=token)
        assert status == 413
        assert body["error"]["code"] == "TOO_LARGE"
    finally:
        server.stop()


def test_rate_limits_are_enforced_and_reported(workspace):
    server, tokens = running_server(workspace)
    try:
        token = tokens.issue("operator")
        statuses = [call(server, "/api/v1/call", write(), token=token)[0] for _ in range(2)]
        assert statuses == [200, 200]
        status, body = call(server, "/api/v1/call", write(), token=token)
        assert status == 429
        assert body["ok"] is False
        assert body["error"]["code"] == "RATE_LIMITED"
    finally:
        server.stop()


def test_network_activity_reaches_the_audit_chain_without_secrets(workspace):
    server, tokens = running_server(workspace)
    try:
        token = tokens.issue("operator")
        call(server, "/api/v1/call", read("a"), token=token)
        call(server, "/api/v1/call", read("b"))
        rows = workspace["db"].query("SELECT * FROM audit WHERE event='network.http'")
        assert len(rows) >= 2
        payload = json.dumps(rows)
        assert token not in payload
        assert "value-of" not in payload
        assert '"outcome":"ok"' in payload or "ok" in payload
        ok, count = workspace["db"].verify_audit()
        assert ok is True and count > 0
    finally:
        server.stop()


def test_http_results_match_the_in_process_boundary(workspace):
    server, tokens = running_server(workspace)
    try:
        token = tokens.issue("operator")
        in_process = ab.ApiClient(server.boundary, "operator").call("data.read", "get", key="zz")
        status, body = call(server, "/api/v1/call", read("zz"), token=token)
        assert status == 200
        assert body["result"] == in_process
    finally:
        server.stop()


def test_production_get_status_supports_issued_analyst_tokens(workspace):
    from types import SimpleNamespace
    from zeus.api_backend import build_backend

    ctx = SimpleNamespace(
        db=workspace["db"], config=workspace["config"],
        telemetry=SimpleNamespace(
            sample=lambda: SimpleNamespace(as_dict=lambda: {"hostname": "test-host"})))
    production = build_backend(ctx, actor="operator",
                               approvals=lambda *args: False).server
    tokens = TokenStore(workspace["db"])
    server = NetworkApiServer(production, tokens, db=workspace["db"])
    server.start()
    try:
        token = tokens.issue("analyst")
        status, body = call(server, "/api/v1/status", token=token, method="GET")
        assert status == 200
        assert body["capability"] == "system.status"
        assert body["result"]["hostname"] == "test-host"
    finally:
        server.stop()


# ---------------------------------------------------------------- one launch

def _launch_ctx(workspace, **overrides):
    """Stand-in for AppContext: only the fields the launcher helper touches."""
    from types import SimpleNamespace
    from zeus.api_backend import build_backend  # noqa: F401  (contract reference)
    notes = []

    class _Client:
        server = boundary()

    ctx = SimpleNamespace(db=workspace["db"], config=workspace["config"],
                          api=_Client(), notify=lambda *a, **k: notes.append(a))
    for key, value in overrides.items():
        setattr(ctx, key, value)
    ctx.notes = notes
    return ctx


def test_one_launch_starts_the_api_with_the_window(workspace):
    from zeus.app import _start_embedded_api, _api_token, shutdown

    ctx = _launch_ctx(workspace)
    args = type("Args", (), {"no_api": False, "host": "127.0.0.1", "port": 0,
                             "remote": False})()
    try:
        _start_embedded_api(ctx, args)
        server = getattr(ctx, "api_server", None)
        assert server is not None and server.running is True
        token_file = workspace["root"] / "data" / "api-token.txt"
        assert token_file.exists()
        token = token_file.read_text(encoding="utf-8").strip()
        status, payload = call(server, "/health", method="GET")
        assert status == 200 and payload["ok"] is True
        status, payload = call(server, "/api/v1/call", read("x"), token=token)
        assert status == 200 and payload["result"] == "value-of-x"
        # the same plaintext token keeps working across launches
        assert _api_token(TokenStore(workspace["db"])) == token
    finally:
        shutdown(ctx)
    assert ctx.api_server.running is False


def test_launch_can_opt_out_of_the_api(workspace):
    from zeus.app import _start_embedded_api

    ctx = _launch_ctx(workspace)
    args = type("Args", (), {"no_api": True, "host": "127.0.0.1", "port": 0,
                             "remote": False})()
    _start_embedded_api(ctx, args)
    assert getattr(ctx, "api_server", None) is None
    assert not (workspace["root"] / "data" / "api-token.txt").exists()


def test_config_switch_can_keep_the_api_down(workspace):
    from zeus.app import _start_embedded_api

    workspace["config"].set("api.auto_start", False)
    ctx = _launch_ctx(workspace)
    args = type("Args", (), {"no_api": False, "host": "127.0.0.1", "port": 0,
                             "remote": False})()
    _start_embedded_api(ctx, args)
    assert getattr(ctx, "api_server", None) is None
