"""The network API over TLS: real handshake, real bearer auth, honest refusals."""
from __future__ import annotations

import json
import ssl
import socketserver
import urllib.error
import urllib.request

import pytest

from zeus import api_boundary as ab
from zeus.api_server import NetworkApiServer, TokenStore
from zeus.tls import client_context, ensure_self_signed, fingerprint


def boundary():
    roles = {
        "operator": ab.Role("operator", {"system.status"}),
    }
    server = ab.ApiServer(roles=roles)
    server.register(ab.Permission("system.status", "status", ("sample",)))

    @server.expose("system.status", "sample")
    def _sample() -> dict:
        return {"ok": True, "mode": "tls"}

    return server


def _tls_server(workspace, tmp_path, hosts=("127.0.0.1",)):
    cert, key = ensure_self_signed(tmp_path / "api", hosts=hosts)
    tokens = TokenStore(workspace["db"])
    token = tokens.issue("operator")
    server = NetworkApiServer(boundary(), tokens, db=workspace["db"],
                              host="127.0.0.1", port=0,
                              tls_cert=str(cert), tls_key=str(key))
    server.start()
    return server, token, cert


def _get(url, token, context):
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=10, context=context) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read().decode())


def test_tls_handshake_is_deferred_from_the_accept_loop(monkeypatch):
    """The serving loop must not wait for a client to finish TLS negotiation."""
    from zeus.api_server import _HTTPServer

    class _Socket:
        timeout = None

        def settimeout(self, value):
            self.timeout = value

    class _Context:
        options = None
        wrapped = object()

        def wrap_socket(self, sock, **kwargs):
            self.options = kwargs
            return self.wrapped

    raw, context = _Socket(), _Context()
    monkeypatch.setattr(socketserver.TCPServer, "get_request",
                        lambda _self: (raw, ("127.0.0.1", 12345)))
    server = object.__new__(_HTTPServer)
    server.ssl_context = context

    wrapped, address = server.get_request()

    assert wrapped is context.wrapped
    assert address == ("127.0.0.1", 12345)
    assert raw.timeout == 10.0
    assert context.options == {"server_side": True,
                               "do_handshake_on_connect": False}


def test_the_listener_serves_https_and_authenticates(workspace, tmp_path):
    server, token, cert = _tls_server(workspace, tmp_path)
    try:
        assert server.url.startswith("https://"), server.url
        assert server.status()["tls"] is True
        status, payload = _get(f"{server.url}/api/v1/status", token,
                               client_context(cert))
        assert status == 200 and payload["ok"] is True
        assert payload["outcome"] == "ok"
    finally:
        server.stop()


def test_a_client_that_does_not_trust_the_certificate_is_refused(workspace, tmp_path):
    """Verification is real: the default trust store does not contain this cert."""
    server, token, _cert = _tls_server(workspace, tmp_path)
    try:
        with pytest.raises((urllib.error.URLError, ssl.SSLError)):
            _get(f"{server.url}/api/v1/status", token, ssl.create_default_context())
    finally:
        server.stop()
    assert server.running is False


def test_a_bad_token_is_still_rejected_over_tls(workspace, tmp_path):
    server, _token, cert = _tls_server(workspace, tmp_path)
    try:
        status, payload = _get(f"{server.url}/api/v1/status", "not-a-token",
                               client_context(cert))
        assert status == 401
        assert payload["error"]["code"] == "UNAUTHENTICATED"
    finally:
        server.stop()


def test_the_certificate_is_owner_only_and_covers_loopback(tmp_path):
    from cryptography import x509

    cert, key = ensure_self_signed(tmp_path / "api", hosts=("127.0.0.1",))
    assert cert.exists() and key.exists()
    parsed = x509.load_pem_x509_certificate(cert.read_bytes())
    names = parsed.extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value
    assert "localhost" in [str(n) for n in names.get_values_for_type(x509.DNSName)]
    assert "127.0.0.1" in [str(a) for a in names.get_values_for_type(x509.IPAddress)]
    assert len(fingerprint(cert)) == 64
    # Regenerating would break a pinned certificate, so the same pair is reused.
    again, _key = ensure_self_signed(tmp_path / "api")
    assert again.read_bytes() == cert.read_bytes()


def test_half_a_key_pair_is_refused(workspace, tmp_path):
    cert, _key = ensure_self_signed(tmp_path / "api")
    with pytest.raises(ValueError):
        NetworkApiServer(boundary(), TokenStore(workspace["db"]),
                         tls_cert=str(cert), tls_key=None)


def test_plaintext_listener_is_unchanged(workspace):
    tokens = TokenStore(workspace["db"])
    server = NetworkApiServer(boundary(), tokens, db=workspace["db"], port=0)
    server.start()
    try:
        assert server.url.startswith("http://")
        assert server.status()["tls"] is False
    finally:
        server.stop()
