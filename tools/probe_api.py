import sys

sys.path.insert(0, ".")
import os
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("ZEUS_NO_INTRO", "1")
os.environ.setdefault("ZEUS_DATA_DIR", tempfile.mkdtemp(prefix="zeus_api_"))

from PySide6.QtWidgets import QApplication  # noqa: E402

app = QApplication([])
from zeus.app import build_context  # noqa: E402
from zeus import api_boundary as ab  # noqa: E402

ctx, controller = build_context(app)
print("api_error:", getattr(ctx, "api_error", None))
client = ctx.api
print("client:", type(client).__name__, client.actor)
print("catalogue:", [(item["capability"], item["granted"]) for item in client.catalogue()])
print("sample:", {k: v for k, v in list(client.call("system.status", "sample").items())[:4]})
print("pqc:", client.call("crypto.pqc", "backend"))
print("roles:", client.call("agent.status", "roles"))
print("secrets:", client.call("secrets.catalogue", "list")[:3])
print("pending:", len(client.call("gating.pending", "list")))
print("report:", client.call("report.build", "build"))
print("protection config findings:", len(client.call("self_protection.audit", "configuration")))
print("protection source findings:", len(client.call("self_protection.audit", "source")))

try:
    client.call("engine.scan", "run", target=123)
except ab.InvalidArguments as exc:
    print("invalid argument refused:", exc)

agent = ab.ApiClient(client._server, "agent:scout")
print("agent can scan:", agent.can("engine.scan"))
try:
    agent.call("engine.scan", "run", target="127.0.0.1")
except ab.CapabilityDenied as exc:
    print("agent denied:", exc)
try:
    agent.call("gating.review", "decide", approval_id="x", decision="approve")
except ab.CapabilityDenied as exc:
    print("agent denied review:", exc)
sneaky = ab.ApiClient(client._server, "agent:scout", role="operator")
try:
    sneaky.call("engine.scan", "run", target="127.0.0.1")
except ab.CapabilityDenied as exc:
    print("agent cannot self-promote:", exc)
try:
    client.call("secrets.reveal", "get", key="x")
except ab.UnknownCapability as exc:
    print("no secret value capability:", exc)

ok, why = client._server.audit.verify()
print("audit chain:", ok, why, "records:", len(client._server.audit))
for record in client._server.audit.records(4):
    print("   ", record.sequence, record.actor, record.capability, record.method,
          record.outcome)
try:
    client.call("gating.review", "decide", approval_id="nope", decision="approve")
except ab.ApprovalRequired as exc:
    print("review gated:", exc)
