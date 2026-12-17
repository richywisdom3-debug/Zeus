"""API boundary: capability enforcement, identity, rate limits, sealed audit."""
from __future__ import annotations

import pytest

from zeus import api_boundary as ab


def _server(**kwargs):
    roles = {
        "operator": ab.Role("operator", {"data.read", "data.write", "data.fail"}),
        "observer": ab.Role("observer", {"data.read"}),
        "agent": ab.Role("agent", {"data.read"}),
    }
    server = ab.ApiServer(roles=roles, **kwargs)
    server.register(ab.Permission("data.read", "read", ("get",)))
    server.register(ab.Permission("data.write", "write", ("put",),
                                  requires_human=True, rate_limit=(2, 60.0)))
    server.register(ab.Permission("data.zen", "read", ("zen",)))

    @server.expose("data.read", "get")
    def _get(key: str) -> str:
        return f"value-of-{key}"

    @server.expose("data.write", "put")
    def _put(key: str, value: str) -> dict:
        return {"key": key, "value": value}

    @server.expose("data.zen", "zen")
    def _zen() -> str:
        return "ok"

    return server


def test_agent_identities_are_never_human():
    assert ab.is_agent("agent:scout") and ab.is_agent("AI:planner")
    assert ab.is_agent("bot:x") and ab.is_agent("automation:y")
    assert not ab.is_agent("richy") and not ab.is_agent("operator")


def test_registered_capabilities_are_isolated_per_role():
    server = _server()
    operator = ab.ApiClient(server, "operator")
    assert operator.call("data.read", "get", key="a") == "value-of-a"
    # The agent role holds data.read in this fixture, so prove isolation with the
    # capability no agent role holds.
    agent = ab.ApiClient(server, "agent")
    assert agent.can("data.read") is True
    assert agent.can("data.write") is False
    with pytest.raises(ab.CapabilityDenied):
        agent.call("data.write", "put", key="a", value="b")


def test_agent_cannot_self_promote_by_naming_a_role():
    server = _server()
    sneaky = ab.ApiClient(server, "agent:scout", role="operator")
    assert sneaky.can("data.write") is False
    with pytest.raises(ab.CapabilityDenied):
        sneaky.call("data.write", "put", key="a", value="b")
    record = server.audit.records()[-1]
    assert record.actor == "agent:scout" and record.role == "agent"
    assert record.outcome == "denied"


def test_unknown_capability_and_method_are_rejected_and_audited():
    server = _server()
    client = ab.ApiClient(server, "operator")
    with pytest.raises(ab.UnknownCapability):
        client.call("vault.reveal", "get", key="x")
    with pytest.raises(ab.ApiError):
        client.call("data.read", "nope")
    outcomes = [record.outcome for record in server.audit.records()]
    assert outcomes.count("denied") >= 2


def test_human_gating_blocks_until_an_approval_exists():
    answers = {"data.write": False}
    server = _server(approvals=lambda capability: answers.get(capability, False))
    client = ab.ApiClient(server, "operator")
    with pytest.raises(ab.ApprovalRequired):
        client.call("data.write", "put", key="k", value="v")
    assert server.audit.records()[-1].outcome == "gated"
    answers["data.write"] = True
    assert client.call("data.write", "put", key="k", value="v") == {"key": "k", "value": "v"}
    # An agent gets the agent role, which never holds a human-gated capability.
    agent = ab.ApiClient(server, "agent:scout")
    with pytest.raises(ab.CapabilityDenied):
        agent.call("data.write", "put", key="k", value="v")


def test_rate_limit_is_enforced_and_audited():
    server = _server(approvals=lambda capability: True)
    client = ab.ApiClient(server, "operator")
    client.call("data.write", "put", key="1", value="a")
    client.call("data.write", "put", key="2", value="b")
    with pytest.raises(ab.RateLimited):
        client.call("data.write", "put", key="3", value="c")
    assert "limited" in [record.outcome for record in server.audit.records()]


def test_rate_limit_is_atomic_under_concurrency():
    """Three callers past the gate at once must not all spend the last slot."""
    import threading

    # The clock is read before the rate lock is taken, so a barrier in the clock
    # holds every caller at the decision point: all three then race for the one
    # remaining slot. A cached "last decision" fast path lets all three through.
    barrier = threading.Barrier(3)
    reached = []

    def clock():
        reached.append(1)
        # Skip the first (sequential) call; hold the next three at the gate.
        if 2 <= len(reached) <= 4:
            barrier.wait(timeout=5)
        return 1000.0

    server = _server(approvals=lambda *args: True, clock=clock)
    client = ab.ApiClient(server, "operator")
    client.call("data.write", "put", key="1", value="a")
    outcomes = []

    def call_once():
        try:
            client.call("data.write", "put", key="2", value="v")
            return True
        except ab.RateLimited:
            return False

    workers = [threading.Thread(target=lambda: outcomes.append(call_once()))
               for _ in range(3)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
        assert not worker.is_alive()
    assert outcomes.count(True) == 1, outcomes


def test_rate_limit_window_expires():
    now = {"t": 0.0}
    server = _server(approvals=lambda capability: True,
                     clock=lambda: now["t"])
    client = ab.ApiClient(server, "operator")
    client.call("data.write", "put", key="1", value="a")
    client.call("data.write", "put", key="2", value="b")
    now["t"] = 61.0
    assert client.call("data.write", "put", key="3", value="c")


def test_backend_exception_becomes_api_error_and_is_audited():
    server = _server()
    server.register(ab.Permission("data.fail", "fails", ("boom",)))

    @server.expose("data.fail", "boom")
    def _boom() -> None:
        raise ZeroDivisionError("deliberate")

    client = ab.ApiClient(server, "operator")
    with pytest.raises(ab.ApiError) as info:
        client.call("data.fail", "boom")
    assert "ZeroDivisionError" in str(info.value)
    assert server.audit.records()[-1].outcome == "failed"


def test_audit_chain_detects_modification_and_reordering():
    server = _server()
    client = ab.ApiClient(server, "operator")
    for index in range(5):
        client.call("data.read", "get", key=str(index))
    ok, why = server.audit.verify()
    assert ok is True and "5 records" in why

    records = server.audit.records()
    # A naive edit (content changed, digest left stale) is caught outright.
    server.audit._records[2] = ab.AuditRecord(
        records[2].sequence, records[2].at, records[2].actor, records[2].role,
        records[2].capability, records[2].method, records[2].arguments_digest,
        records[2].outcome, "rewritten detail", records[2].previous, records[2].digest)
    ok, why = server.audit.verify()
    assert ok is False and "modified" in why

    # A competent forger who re-seals and re-chains every record is NOT
    # detectable by a hash chain alone: that requires an external anchor.
    # ZEUS says so rather than implying the chain is tamper-proof.
    server.audit._records[:] = records
    server.audit.rewrite(2, detail="rewritten and re-sealed")
    ok, why = server.audit.verify()
    assert ok is True, "re-sealed history is only detectable against an anchor"

    server.audit._records[:] = records
    ok, why = server.audit.verify()
    assert ok is True
    server.audit._records[3], server.audit._records[4] = (
        server.audit._records[4], server.audit._records[3])
    ok, why = server.audit.verify()
    assert ok is False and "chain" in why

    server.audit._records[3], server.audit._records[4] = (
        server.audit._records[4], server.audit._records[3])
    del server.audit._records[1]
    ok, why = server.audit.verify()
    assert ok is False and "removed" in why


def test_audit_records_do_not_store_raw_arguments():
    server = _server(approvals=lambda capability: True)
    client = ab.ApiClient(server, "operator")
    client.call("data.write", "put", key="api_key", value="super-secret-value")
    record = server.audit.records()[-1]
    dumped = str(record.as_dict())
    assert "super-secret-value" not in dumped
    assert len(record.arguments_digest) == 32


def test_catalogue_shows_grants_without_leaking_handlers():
    server = _server()
    catalogue = {item["capability"]: item for item in
                 ab.ApiClient(server, "observer").catalogue()}
    assert catalogue["data.read"]["granted"] is True
    assert catalogue["data.write"]["granted"] is False
    assert catalogue["data.write"]["requires_human"] is True
    operator = {item["capability"]: item for item in
                ab.ApiClient(server, "operator").catalogue()}
    assert operator["data.read"]["granted"] is True
    assert "value-of" not in str(operator)
