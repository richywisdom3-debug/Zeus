"""The real backend behind the API boundary: permissions, gating, least privilege.

``test_api_boundary.py`` covers the transport (roles, limits, audit). This file
covers the shipped backend in ``zeus.api_backend``: every capability it exposes
must be declared, agents must not reach human-gated actions, and secrets must
only ever be catalogued â€” never read.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from zeus import api_backend as backend
from zeus import api_boundary as ab


class _Sample:
    def __init__(self):
        self.hostname = "lab"
        self.cpu_percent = 5.0

    def as_dict(self):
        return {"hostname": self.hostname, "cpu_percent": self.cpu_percent}


class _Engine:
    def __init__(self):
        self.previewed: list[tuple] = []

    def scope_preview(self, allow, deny, host, ips=None):
        """Delegate to the real fail-closed matcher in the engine service."""
        from zeus.engine_service import EngineService

        self.previewed.append((list(allow), list(deny), host))
        return EngineService.scope_preview(
            None, list(allow), list(deny), host, list(ips or []))


class _Secrets:
    mode = "keyring"

    def __init__(self):
        self.read_calls = 0

    def available(self):
        return True

    def keys(self):
        return ["api.openai"]

    def masked(self, name):
        return "sk-…abcd"

    def get(self, name):
        self.read_calls += 1
        return "sk-live-secret-value"


class _Crypto:
    def analyse(self, text, title=""):
        return {"title": title, "length": len(text)}

    def pqc_self_test(self):
        return [("ML-KEM-768 round trip", "ok")]

    def pqc_backend(self):
        return [("backend", "pqcrypto 1.0.0")]


class _Telemetry:
    def sample(self):
        return _Sample()

    def processes(self, limit=50):
        return [{"pid": 1, "name": "python", "cpu": 0.1, "mem": 0.2}]


@pytest.fixture()
def ctx(workspace):
    return SimpleNamespace(
        db=workspace["db"], config=workspace["config"],
        approvals=workspace["approvals"], engine=_Engine(),
        telemetry=_Telemetry(), secrets=_Secrets(), crypto=_Crypto(),
        operator=lambda: "richy",
        findings=lambda limit=200: [{"severity": "high"}, {"severity": "low"}][:limit],
        project=lambda: {"name": "Test Engagement"})


# ------------------------------------------------------------- declarations
def test_every_permission_is_registered_and_catalogued(ctx):
    client = backend.build_backend(ctx)
    catalogue = {item["capability"] for item in client.catalogue()}
    assert {permission.name for permission in backend.PERMISSIONS} == catalogue


def test_no_capability_is_exposed_without_a_declaration(ctx):
    client = backend.build_backend(ctx)
    server = client._server
    for capability, methods in server._handlers.items():  # noqa: SLF001
        declared = server._permissions.get(capability)  # noqa: SLF001
        assert declared is not None, f"{capability} has handlers but no permission"
        assert set(methods) <= set(declared.methods), capability


# --------------------------------------------------------------- behaviour
def test_operator_reaches_read_only_capabilities(ctx):
    client = backend.build_backend(ctx)
    assert client.call("system.status", "sample")["hostname"] == "lab"
    assert client.call("system.status", "processes")[0]["name"] == "python"
    assert client.call("report.build", "build")["findings"] == 2
    assert client.call("crypto.pqc", "backend")[0][0] == "backend"
    assert client.call("crypto.analyse", "run", text="hello", title="t")["length"] == 5


def test_agent_is_denied_human_gated_review(ctx):
    client = backend.build_backend(ctx)
    agent = ab.ApiClient(client._server, "agent:scout")
    assert agent.can("gating.review") is False
    with pytest.raises(ab.CapabilityDenied):
        agent.call("gating.review", "decide", approval_id="A-1", decision="approve")


def test_normalised_agent_aliases_are_denied_too(ctx):
    client = backend.build_backend(ctx)
    for alias in ("ai:planner", "bot:x", "automation:y"):
        agent = ab.ApiClient(client._server, alias)
        assert agent.can("gating.review") is False, alias


def test_secrets_are_catalogued_by_name_and_mask_only(ctx):
    client = backend.build_backend(ctx)
    result = client.call("secrets.catalogue", "list")
    assert result == [{"name": "api.openai", "masked": "sk-…abcd"}]
    # The backend must never touch the plaintext accessor.
    assert ctx.secrets.read_calls == 0
    assert "sk-live-secret-value" not in str(result)


def test_scope_preview_reports_a_real_refusal(ctx):
    client = backend.build_backend(ctx)
    out = client.call("engine.scope", "preview", target="203.0.113.7", allow=[],
                      deny=[])
    assert out["permitted"] is False
    assert "out of scope" in out["reason"]
    out = client.call("engine.scope", "preview", target="10.10.4.4",
                      allow=["10.10.0.0/16"], ips=["10.10.4.4"])
    assert out["permitted"] is True
    # Without resolved IPs a CIDR allowlist cannot be matched, so it refuses.
    ctx.engine.scope_preview = lambda allow, deny, host, ips: (
        False, "no addresses") if not ips else (True, "allowlisted")
    out = client.call("engine.scope", "preview", target="unresolvable.invalid",
                      allow=["10.10.0.0/16"])
    assert out["permitted"] is False
    assert out["addresses"] == []


def test_a_malformed_scope_verdict_is_treated_as_a_refusal(ctx):
    """A truthy non-boolean must never be read as 'permitted'."""
    client = backend.build_backend(ctx)
    for bad in ({"permitted": True}, "yes", 1, None, (None, "?")):
        ctx.engine.scope_preview = lambda *a, _bad=bad: _bad
        out = client.call("engine.scope", "preview", target="203.0.113.7",
                          allow=["10.10.0.0/16"], ips=["203.0.113.7"])
        assert out["permitted"] is False, bad
        assert "no explicit verdict" in out["reason"] or "refus" in out["reason"]


def test_loopback_targets_are_resolved_without_the_network(ctx):
    client = backend.build_backend(ctx)
    seen = {}
    ctx.engine.scope_preview = lambda allow, deny, host, ips: (
        seen.update(host=host, ips=list(ips)) or (True, "ok"))
    out = client.call("engine.scope", "preview", target="localhost",
                      allow=["127.0.0.0/8"])
    assert out["permitted"] is True
    assert seen["ips"] and seen["ips"][0] in {"127.0.0.1", "::1"}


def test_bad_arguments_are_rejected_and_audited(ctx):
    client = backend.build_backend(ctx)
    # Argument validation runs after the gate, so an unapproved review is gated
    # first — fail closed — and recorded as such.
    with pytest.raises(ab.ApprovalRequired):
        client.call("gating.review", "decide", approval_id="A-1", decision="maybe")
    with pytest.raises(ab.ApiError):
        client.call("crypto.analyse", "run", text="x" * 40_001)
    outcomes = [record.outcome for record in client._server.audit.records()]
    assert "gated" in outcomes and "invalid" in outcomes


def test_review_arguments_are_validated_once_approved(ctx):
    client = backend.build_backend(ctx, approvals=lambda capability: True)
    with pytest.raises(ab.ApiError, match="approve"):
        client.call("gating.review", "decide", approval_id="A-1", decision="maybe")


def test_an_agent_actor_cannot_expand_the_operator_grant(ctx):
    """The client is bound to operator, but an agent identity must still collapse."""
    agent = backend.build_backend(ctx, actor="agent:scout", approvals=lambda cap: True)
    assert agent.actor == "agent:scout"
    assert agent.can("gating.review") is False
    with pytest.raises(ab.CapabilityDenied):
        agent.call("gating.review", "decide", approval_id="A-1", decision="approve")
    # Non-gated read access the agent role holds still works.
    assert agent.call("system.status", "sample")["hostname"] == "lab"


def test_every_call_is_attributed_in_the_audit_trail(ctx):
    client = backend.build_backend(ctx, actor="richy")
    client.call("system.status", "sample")
    record = client._server.audit.records()[-1]
    assert record.capability == "system.status"
    assert record.actor == "richy"
    assert record.outcome == "ok"
    # Without an explicit actor, a callable ``ctx.operator`` is not trusted as a
    # name, so the boundary falls back to the generic operator identity.
    default = backend.build_backend(ctx)
    assert default.actor == "operator"


# ------------------------------------------------------------------ helpers
def test_operator_identity_never_leaks_a_bound_method(ctx):
    assert backend.operator_identity(ctx) == "operator"
    assert backend.operator_identity(SimpleNamespace(operator_name="richy")) == "richy"
    # An agent alias can never become the operator identity.
    assert backend.operator_identity(
        SimpleNamespace(operator_name="agent:scout")) == "operator"


def test_require_human_review_blocks_agents_and_non_pending_requests():
    with pytest.raises(ab.CapabilityDenied):
        backend.require_human_review({"status": "PENDING"}, "agent:scout")
    backend.require_human_review({"status": "PENDING"}, "richy")
    with pytest.raises(ab.InvalidArguments):
        backend.require_human_review({"status": "APPROVED"}, "richy")


