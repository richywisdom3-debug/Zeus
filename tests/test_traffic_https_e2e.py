"""End-to-end HTTPS interception: a real TLS client, a real TLS origin, one capture.

Before this test, HTTPS interception was only exercised at the unit level (a
certificate is generated, a context is built). Nothing proved that a client
which trusts the recorder's CA could complete a CONNECT, negotiate a leaf
certificate, reach the real origin, and have the exchange land in the evidence
store. That is the whole point of the feature, so it is proven end to end here.
"""
from __future__ import annotations

import http.server
import socket
import ssl
import threading

import pytest


class _Origin(http.server.BaseHTTPRequestHandler):
    """A minimal real HTTPS origin: one JSON document, no redirects."""

    body = b'{"service":"origin","ok":true}'

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, fmt, *args):  # noqa: A003 - quiet
        return


@pytest.fixture(scope="module")
def origin(tmp_path_factory):
    """A real TLS server on loopback, with its own self-signed certificate."""
    from zeus.tls import ensure_self_signed

    root = tmp_path_factory.mktemp("origin")
    cert, key = ensure_self_signed(root, hosts=("127.0.0.1",))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.05},
                              name="test-https-origin", daemon=True)
    thread.start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _get_through_proxy(proxy_host, proxy_port, origin_port, ca_path, *, timeout=15.0):
    """CONNECT, verify the recorder's leaf certificate, then perform one GET.

    ``check_hostname`` stays on and the context trusts only the recorder's CA
    file, so this demonstrates exactly what a client with the CA installed does.
    """
    raw = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    tls = None
    try:
        raw.sendall(f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = raw.recv(4096)
            if not chunk:
                raise AssertionError(f"proxy closed during CONNECT: {head!r}")
            head += chunk
        status_line = head.split(b"\r\n", 1)[0].decode()
        assert "200" in status_line, status_line

        context = ssl.create_default_context(cafile=str(ca_path))
        tls = context.wrap_socket(raw, server_hostname="127.0.0.1")
        raw = None  # ownership moved to ``tls``
        assert tls.getpeercert(), "the client must have verified a certificate"
        tls.sendall(f"GET /secure HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n"
                    f"Connection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
        return data
    finally:
        for sock in (tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _scope(workspace):
    """Allow the loopback origin, keep everything else out of scope."""
    from zeus.security import ExecutionScope

    workspace["db"].update_scope(
        workspace["project_id"],
        ["10.10.0.0/16", "lab.example.test", "127.0.0.1"], ["10.10.9.9"])
    return ExecutionScope(workspace["db"], workspace["approvals"])


def test_a_real_https_exchange_is_intercepted_and_stored(workspace, tmp_path, origin):
    from zeus.traffic import TrafficRecorder

    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=tmp_path / "traffic", scope=_scope(workspace),
                               intercept_https=True, auto_graph=False)
    recorder.start()
    try:
        response = _get_through_proxy(recorder.host, recorder.port, origin,
                                      recorder.ca.ca_path)
    finally:
        recorder.stop()

    assert b"200 OK" in response.split(b"\r\n", 1)[0], response[:120]
    assert b'"service":"origin"' in response, response[:200]

    rows = [row for row in recorder.store.list(project_id=workspace["project_id"])
            if str(row.get("method", "")).upper() == "GET"]
    assert rows, "the intercepted GET must be recorded as evidence"
    exchange = rows[0]
    assert exchange["url"].startswith("https://127.0.0.1:")
    assert exchange["url"].endswith("/secure")
    assert int(exchange["status"]) == 200
    assert not exchange.get("error"), exchange.get("error")
    assert exchange["response_body"] and "origin" in exchange["response_body"]
    assert recorder.status()["captured"] >= 1


def test_interception_serves_a_leaf_certificate_signed_by_the_recorder_ca(
        workspace, tmp_path, origin):
    """The leaf must chain to the recorder CA and carry the dialled IP as a SAN."""
    from cryptography import x509

    from zeus.traffic import TrafficRecorder

    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=tmp_path / "traffic2", scope=_scope(workspace),
                               intercept_https=True, auto_graph=False)
    recorder.start()
    try:
        _get_through_proxy(recorder.host, recorder.port, origin, recorder.ca.ca_path)
        cert_path, key_path = recorder.ca.cert_for("127.0.0.1")
        assert cert_path.exists() and key_path.exists()
        leaf = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        addresses = san.value.get_values_for_type(x509.IPAddress)
        assert any(str(address) == "127.0.0.1" for address in addresses)
        assert leaf.issuer == x509.load_pem_x509_certificate(
            recorder.ca.ca_path.read_bytes()).subject
    finally:
        recorder.stop()


def test_https_outside_scope_is_refused_before_any_tunnel(workspace, tmp_path):
    """A CONNECT for a host outside the allowlist never reaches an origin."""
    from zeus.traffic import TrafficRecorder

    scope = _scope(workspace)
    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=tmp_path / "traffic3", scope=scope,
                               intercept_https=True, auto_graph=False)
    recorder.start()
    try:
        raw = socket.create_connection((recorder.host, recorder.port), timeout=10)
        raw.sendall(b"CONNECT 203.0.113.9:443 HTTP/1.1\r\nHost: 203.0.113.9:443\r\n\r\n")
        head = raw.recv(4096)
        raw.close()
        assert b"403" in head.split(b"\r\n", 1)[0], head[:120]
    finally:
        recorder.stop()
    rows = recorder.store.list(project_id=workspace["project_id"])
    assert any(int(row.get("status") or 0) == 403 for row in rows)
    assert recorder.status()["captured"] == 0, "no traffic may be tunnelled for a denied host"
