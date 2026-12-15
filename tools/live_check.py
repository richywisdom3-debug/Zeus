"""Local end-to-end verification of the live HTTP assessor.

Serves a deliberately misconfigured application on 127.0.0.1 only, then checks
that every finding ZEUS reports corresponds to a header the server really sent.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")
from zeus import app_security as sec  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/users":
            payload = json.dumps([
                {"id": 1, "user_id": 7, "email": "a@example.test", "owner": "u7",
                 "tenant": "t1", "account": "acct-7", "role": "admin"},
            ]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "session=abc; Path=/; HttpOnly")
            self.send_header("Server", "nginx/1.18.0")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        payload = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        self.send_response(200)
        self.end_headers()


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()

try:
    auth = sec.live_authorization("richy", "ENG-2024-013 local verification")
    print("authorization:", auth.as_payload())
    for actor in ("agent:scout", "ai:planner", "bot:x", "automation:y", ""):
        try:
            sec.live_authorization(actor, "ref")
            print("ERROR: agent authorised", actor)
        except PermissionError as exc:
            print(f"refused {actor!r}: {exc}")

    target = sec.AuthorisedTarget("http", "127.0.0.1", port, ("/", "/api/users"))
    assessor = sec.LiveHttpAssessor(auth, timeout=3, max_requests=10,
                                     log=lambda e, d: None)
    report = assessor.assess([target])
    print("requests:", len(report.exchanges))
    print("digest intact:", report.verified()["intact"])
    for finding in report.findings:
        print(f"  [{finding.severity}] {finding.code} @ {finding.location} "
              f"proven={finding.proven} conf={finding.confidence}")
    print("evidence records:", len(report.evidence))
    for record in report.evidence:
        print("   ", record.expectation, "integrity:", record.verify_integrity())
    verdict = sec.EvidenceEngine().verify(report.findings[0],
                                          list(report.evidence))
    print("first verdict:", verdict)
    print("replay:", assessor.replay(report, target))

    # Path outside the allowlist must be refused.
    try:
        assessor._send(target, f"http://127.0.0.1:{port}/admin", "GET")
        print("ERROR: off-path request allowed")
    except sec.LiveAssessmentBlocked as exc:
        print("off-path refused:", exc)
    # Host outside the allowlist must be refused.
    try:
        assessor._send(target, "http://127.0.0.2:1/", "GET")
        print("ERROR: off-host request allowed")
    except sec.LiveAssessmentBlocked as exc:
        print("off-host refused:", exc)
    # State-changing methods must be refused, never downgraded.
    for method in ("POST", "DELETE", "PATCH"):
        try:
            assessor._send(target, f"http://127.0.0.1:{port}/", method)
            print("ERROR: method allowed", method)
        except sec.LiveAssessmentBlocked as exc:
            print(f"{method} refused:", exc)
    # Budget must be enforced.
    budget = sec.LiveHttpAssessor(auth, timeout=3, max_requests=2)
    try:
        budget.assess([target], paths=["/", "/", "/"])
        print("ERROR: budget not enforced")
    except sec.LiveAssessmentBlocked as exc:
        print("budget enforced:", exc)
finally:
    server.shutdown()
print("done")
