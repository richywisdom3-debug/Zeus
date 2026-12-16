"""Recording HTTP evidence: redaction, truncation, persistence, links and scope."""
from __future__ import annotations

import json
import ssl
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zeus.database import Database
from zeus.security import ExecutionScope
from zeus.traffic import (CertificateAuthority, TrafficRecorder, TrafficScopeError,
                          TrafficStore, redact_headers)

SECRET = "s3cret-bearer-value"


class _Origin(BaseHTTPRequestHandler):
    """Minimal loopback origin server used as the proxy's upstream."""

    def do_GET(self):  # noqa: N802
        body = b"origin-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def origin_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread


def store_for(workspace, **kwargs):
    return TrafficStore(workspace["db"], workspace["project_id"], **kwargs)


def test_record_captures_a_full_exchange(workspace):
    store = store_for(workspace)
    exchange = store.record("GET", "https://lab.example.test/login?next=/home", status=200,
                            request_headers={"X-Test": "1"},
                            response_headers={"Content-Type": "text/html"},
                            response_body=b"<html>ok</html>")
    assert exchange["id"]
    assert exchange["method"] == "GET"
    assert exchange["host"] == "lab.example.test"
    assert exchange["scheme"] == "https"
    assert exchange["port"] == 443
    assert exchange["path"].startswith("/login")
    assert exchange["status"] == 200
    assert exchange["duration_ms"] >= 0
    assert exchange["started"] and exchange["finished"]
    assert exchange["response_body"] == "<html>ok</html>"
    assert exchange["response_bytes"] == len(b"<html>ok</html>")
    assert store.get(exchange["id"])["url"] == exchange["url"]
    assert store.count(workspace["project_id"]) == 1
    assert store.search("login")


def test_structured_bodies_are_recorded_as_json(workspace):
    store = store_for(workspace)
    exchange = store.record("POST", "https://lab.example.test/api/login", status=201,
                            request_body={"username": "operator", "remember": False})
    assert json.loads(exchange["request_body"]) == {"username": "operator", "remember": False}


def test_sensitive_headers_are_redacted_and_never_leak(workspace):
    store = store_for(workspace)
    exchange = store.record(
        "GET", "https://lab.example.test/private", status=200,
        request_headers={"Authorization": f"Bearer {SECRET}", "Cookie": f"sid={SECRET}",
                         "X-Trace": "keep-me"},
        response_headers={"Set-Cookie": f"sid={SECRET}", "Content-Type": "text/html"},
        response_body=b"body")
    assert exchange["request_headers"]["Authorization"] == "[REDACTED]"
    assert exchange["request_headers"]["Cookie"] == "[REDACTED]"
    assert exchange["request_headers"]["X-Trace"] == "keep-me"
    assert exchange["response_headers"]["Set-Cookie"] == "[REDACTED]"
    assert exchange["redacted"] is True

    # No stored row, listing, search hit or export may contain the secret.
    surfaces = [json.dumps(store.get(exchange["id"])), json.dumps(store.list()),
                json.dumps(store.search("private")), json.dumps(store.export())]
    surfaces.append(json.dumps(store.to_har()))
    assert all(SECRET not in surface for surface in surfaces)

    # Redaction patterns are configurable.
    patterns, changed = redact_headers({"X-Custom-Secret": SECRET, "Accept": "*/*"},
                                       patterns=["x-custom"])
    assert patterns["X-Custom-Secret"] != SECRET
    assert patterns["Accept"] == "*/*"
    assert changed is True
    # Without a matching rule the value is preserved, so redaction is explicit.
    plain, untouched = redact_headers({"X-Custom-Secret": SECRET})
    assert plain["X-Custom-Secret"] == SECRET
    assert untouched is False


def test_large_bodies_are_truncated_and_flagged(workspace):
    store = store_for(workspace, body_limit=2048)
    exchange = store.record("GET", "https://lab.example.test/huge", status=200,
                            response_body=b"x" * 5000)
    assert exchange["response_truncated"] is True
    assert len(exchange["response_body"]) == 2048
    assert exchange["response_bytes"] == 5000
    assert exchange["body_limit"] == 2048
    assert store.get(exchange["id"])["response_truncated"] is True


def test_exchanges_and_links_persist_across_reopen(workspace):
    store = store_for(workspace)
    finding_id = workspace["db"].add_finding("lab.example.test", "Missing HSTS", severity="medium")
    exchange = store.record("GET", "https://lab.example.test/login", status=200,
                            response_body=b"hello")
    store.link_evidence(finding_id, exchange["id"], excerpt="no HSTS header")

    reopened = Database(workspace["root"] / "data" / "zeus.db")
    try:
        restored = TrafficStore(reopened, workspace["project_id"])
        assert restored.get(exchange["id"])["response_body"] == "hello"
        assert [row["id"] for row in restored.evidence_for_finding(finding_id)] == [exchange["id"]]
        assert unreached(restored, exchange["id"]) == [finding_id]
    finally:
        reopened.close()


def unreached(store, exchange_id):
    return [row["finding_id"] for row in store.findings_for_exchange(exchange_id)]


def test_evidence_link_round_trip(workspace):
    store = store_for(workspace)
    finding = workspace["db"].add_finding("lab.example.test", "Exposed admin", severity="high")
    first = store.record("GET", "https://lab.example.test/admin", status=200)
    second = store.record("GET", "https://lab.example.test/admin/users", status=403)

    store.link_evidence(finding, first["id"], excerpt="admin reachable")
    store.link_evidence(finding, second["id"])
    linked = {row["id"] for row in store.evidence_for_finding(finding)}
    assert linked == {first["id"], second["id"]}
    assert {row["finding_id"] for row in store.findings_for_exchange(first["id"])} == {finding}

    # Re-attaching updates the excerpt instead of duplicating the link.
    store.reattach(finding, first["id"], excerpt="admin reachable, 200 OK")
    rows = store.evidence_for_finding(finding)
    assert len(rows) == 2
    assert any(row.get("excerpt") == "admin reachable, 200 OK" for row in rows)

    assert store.unlink_evidence(finding, first["id"]) is True
    assert store.unlink_evidence(finding, first["id"]) is False
    assert {row["id"] for row in store.evidence_for_finding(finding)} == {second["id"]}

    with pytest.raises(KeyError):
        store.link_evidence("fnd-does-not-exist", second["id"])


def test_out_of_scope_targets_are_refused_and_not_stored(workspace):
    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=workspace["root"] / "data",
                               scope=ExecutionScope(workspace["db"], workspace["approvals"]))
    with pytest.raises(TrafficScopeError):
        recorder.check_scope("http://not-in-scope.example.test/")
    with pytest.raises(TrafficScopeError):
        recorder.capture_exchange("GET", "http://not-in-scope.example.test/")
    assert TrafficStore(workspace["db"], workspace["project_id"]).count() == 0
    # The authorised host is accepted.
    recorder.check_scope("http://lab.example.test/")


def test_recorder_proxies_and_captures_a_real_loopback_request(workspace):
    # Loopback is the target here, so the project must authorise it.
    workspace["db"].update_scope(workspace["project_id"], ["127.0.0.1"], [])
    httpd, thread = origin_server()
    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=workspace["root"] / "data",
                               scope=ExecutionScope(workspace["db"], workspace["approvals"]))
    try:
        recorder.start()
        assert recorder.running is True
        assert recorder.url.startswith("http://127.0.0.1:")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": recorder.url}))
        body = opener.open(f"http://127.0.0.1:{httpd.server_port}/page", timeout=10).read()
        assert body == b"origin-ok"
        rows = TrafficStore(workspace["db"], workspace["project_id"]).list()
        captured = [row for row in rows if "/page" in row["url"]]
        assert captured and captured[0]["status"] == 200
        assert captured[0]["source"] in {"proxy", "campaign"}
    finally:
        recorder.stop()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
    assert recorder.running is False
    assert recorder.status()["running"] is False


def test_certificate_authority_is_local_and_exportable(workspace, tmp_path):
    ca = CertificateAuthority(workspace["root"] / "data")
    assert ca.ca_path.exists()
    fingerprint = ca.fingerprint()
    assert fingerprint
    certificate, key = ca.cert_for("lab.example.test")
    assert certificate.exists() and key.exists()
    exported = ca.export_ca(tmp_path / "zeus-ca.pem")
    assert "BEGIN CERTIFICATE" in open(exported, encoding="utf-8").read()
    context = ca.server_ssl_context("lab.example.test")
    assert isinstance(context, ssl.SSLContext)

    recorder = TrafficRecorder(workspace["db"], workspace["project_id"],
                               data_dir=workspace["root"] / "data")
    assert recorder.status()["intercept_https"] is False
    assert recorder.enable_https() is True
    assert recorder.status()["intercept_https"] is True
    assert recorder.disable_https() is True
    assert recorder.status()["intercept_https"] is False


def test_export_and_har_are_well_formed(workspace, tmp_path):
    store = store_for(workspace)
    exchange = store.record("GET", "https://lab.example.test/login", status=401,
                            request_headers={"Authorization": f"Bearer {SECRET}"},
                            response_body=b"denied")
    exported = store.export()
    assert exported["count"] == 1
    assert exported["exchanges"][0]["id"] == exchange["id"]
    har = store.to_har()
    entry = har["log"]["entries"][0]
    assert entry["request"]["method"] == "GET"
    assert entry["response"]["status"] == 401
    assert entry["request"]["url"] == exchange["url"]
    destination = tmp_path / "traffic.har"
    store.export_har(destination)
    assert json.loads(destination.read_text(encoding="utf-8"))["log"]["entries"]
