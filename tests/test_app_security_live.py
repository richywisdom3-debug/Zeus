"""Live HTTP assessor: authorization, allowlisting, non-destructiveness, evidence.

All traffic is confined to a loopback server started by the fixture.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zeus import app_security as sec


class _Handler(BaseHTTPRequestHandler):
    hits: list[tuple[str, str]] = []
    mode = "hardened"

    def log_message(self, *args):  # silence test output
        pass

    def _headers(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.mode == "hardened":
            self.send_header("Strict-Transport-Security", "max-age=63072000")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Set-Cookie", "session=x; Secure; HttpOnly")
        elif self.mode == "misconfigured":
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "session=x; Path=/")
            self.send_header("Server", "nginx/1.18.0")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        _Handler.hits.append(("GET", self.path))
        if self.path == "/api/users":
            body = json.dumps([{"id": 1, "user_id": 7, "email": "a@example.test",
                                 "owner": "u7", "tenant": "t1", "account": "a-7",
                                 "role": "admin"}]).encode()
            self._headers(body, "application/json")
        elif self.path == "/leak":
            self._headers(b'{"key": "AKIAABCDEFGHIJKLMNOP"}', "application/json")
        else:
            self._headers(b"<html>ok</html>", "text/html")

    def do_HEAD(self):
        _Handler.hits.append(("HEAD", self.path))
        self._headers(b"", "text/html")

    def do_POST(self):  # pragma: no cover - must never be reached
        _Handler.hits.append(("POST", self.path))
        self._headers(b"{}", "application/json")


@pytest.fixture()
def server():
    _Handler.hits = []
    _Handler.mode = "hardened"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def _authorization():
    return sec.live_authorization("richy", "ENG-2024-013 test")


def test_agents_can_never_authorize_live_traffic():
    for actor in ("agent:scout", "ai:planner", "bot:x", "automation:y", "", "   "):
        with pytest.raises(PermissionError):
            sec.live_authorization(actor, "ref")


def test_authorization_requires_scope_reference():
    with pytest.raises(PermissionError):
        sec.live_authorization("richy", "  ")


def test_target_requires_http_scheme_and_valid_port():
    with pytest.raises(sec.LiveAssessmentBlocked):
        sec.AuthorisedTarget("ftp", "example.test", 21)
    with pytest.raises(sec.LiveAssessmentBlocked):
        sec.AuthorisedTarget("https", "example.test", 70000)
    with pytest.raises(sec.LiveAssessmentBlocked):
        sec.AuthorisedTarget("https", "example.test", 443, ("/../../etc/passwd",))


def test_allows_only_exact_origin_and_path():
    target = sec.AuthorisedTarget("http", "app.test", 8080, ("/", "/api"))
    assert target.allows("http://app.test:8080/")[0] is True
    assert target.allows("http://app.test:8080/api")[0] is True
    assert target.allows("http://app.test:8080/admin")[0] is False
    assert target.allows("https://app.test:8080/")[0] is False
    assert target.allows("http://other.test:8080/")[0] is False
    assert target.allows("http://app.test:9090/")[0] is False


def test_hardened_server_produces_no_proven_header_findings(server):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    assessor = sec.LiveHttpAssessor(_authorization(), timeout=3)
    report = assessor.assess([target])
    codes = {finding.code for finding in report.findings}
    assert "hsts-missing" not in codes          # HSTS is meaningful only on https
    assert "csp-missing" not in codes
    assert "clickjacking-unmitigated" not in codes
    assert "cookie-without-httponly" not in codes
    assert "cookie-without-secure" not in codes  # not asserted on cleartext http
    assert "cors-wildcard-with-credentials" not in codes
    assert report.verified()["intact"] is True


def test_misconfigured_server_findings_match_real_headers(server):
    _Handler.mode = "misconfigured"
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/", "/api/users"))
    report = sec.LiveHttpAssessor(_authorization(), timeout=3).assess([target])
    proven = {(f.code, f.location) for f in report.findings if f.proven}
    origin = f"http://127.0.0.1:{server}"
    api = f"{origin}/api/users"
    assert ("csp-missing", f"{origin}/") in proven
    assert ("clickjacking-unmitigated", f"{origin}/") in proven
    assert ("cors-wildcard-with-credentials", api) in proven
    assert ("cookie-without-httponly", f"{api} (session)") in proven
    assert ("http-cleartext", f"{origin}/") in proven
    exposure = [f for f in report.findings if f.code == "object-exposure"]
    assert exposure and exposure[0].proven is False          # inference only
    assert 0.0 < exposure[0].confidence < 1.0
    for finding in report.findings:
        if finding.proven:
            assert finding.confidence >= 0.5


def test_secret_in_body_is_reported(server):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/leak",))
    report = sec.LiveHttpAssessor(_authorization(), timeout=3).assess([target])
    assert any(f.code.startswith("secret-in-body") for f in report.findings)


def test_evidence_records_are_sealed_and_independently_verifiable(server):
    _Handler.mode = "misconfigured"
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    report = sec.LiveHttpAssessor(_authorization(), timeout=3).assess([target])
    assert report.evidence
    for record in report.evidence:
        assert record.verify_integrity() is True
    verdict = sec.EvidenceEngine().verify(report.findings[0], list(report.evidence))
    assert verdict.reproduced is True and verdict.integrity is True
    tampered = sec.EvidenceRecord(
        report.evidence[0].finding_key, report.evidence[0].request,
        {"status": 500}, report.evidence[0].expected_status,
        report.evidence[0].expectation, report.evidence[0].captured_at,
        report.evidence[0].digest)
    assert sec.EvidenceEngine().verify(report.findings[0], [tampered]).integrity is False


def test_report_digest_detects_modification(server):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    report = sec.LiveHttpAssessor(_authorization(), timeout=3).assess([target])
    assert report.verified()["intact"] is True
    forged = sec.LiveAssessmentReport(report.authorization, report.targets,
                                      report.exchanges + (
                                          sec.HttpExchange({"url": "x"}, {"status": 200}),),
                                      report.findings, report.evidence,
                                      report.created_at, report.digest)
    assert forged.verified()["intact"] is False


def test_off_path_and_off_host_requests_are_refused(server):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    assessor = sec.LiveHttpAssessor(_authorization(), timeout=3)
    with pytest.raises(sec.LiveAssessmentBlocked):
        assessor._send(target, f"http://127.0.0.1:{server}/admin", "GET")
    with pytest.raises(sec.LiveAssessmentBlocked):
        assessor._send(target, f"http://localhost:{server}/", "GET")
    assert _Handler.hits == []


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE"])
def test_state_changing_methods_are_refused_not_downgraded(server, method):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    assessor = sec.LiveHttpAssessor(_authorization(), timeout=3)
    with pytest.raises(sec.LiveAssessmentBlocked):
        assessor._send(target, f"http://127.0.0.1:{server}/", method)
    assert ("POST", "/") not in _Handler.hits


def test_request_budget_and_deadline_enforced(server):
    target = sec.AuthorisedTarget("http", "127.0.0.1", server, ("/",))
    with pytest.raises(sec.LiveAssessmentBlocked):
        sec.LiveHttpAssessor(_authorization(), timeout=3,
                             max_requests=1).assess([target], paths=["/", "/"])
    with pytest.raises(sec.LiveAssessmentBlocked):
        sec.LiveHttpAssessor(_authorization(), timeout=3,
                             deadline_seconds=0.0).assess([target])


def test_redirects_are_not_followed(server):
    class Redirector(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.2:1/")
            self.end_headers()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        port = httpd.server_address[1]
        target = sec.AuthorisedTarget("http", "127.0.0.1", port, ("/",))
        report = sec.LiveHttpAssessor(_authorization(), timeout=3).assess([target])
        assert len(report.exchanges) == 1
        assert report.exchanges[0].response["status"] == 302
        assert any(f.code == "redirect-observed" for f in report.findings)
    finally:
        httpd.shutdown()
