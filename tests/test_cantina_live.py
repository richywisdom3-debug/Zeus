"""Live ladder tests (L3-L7) against the deterministic fake chain adapter."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from zeus.exploit.adapter import FakeChainAdapter, LiveRpcAdapter
from zeus.exploit.evidence import EvidenceStore
from zeus.exploit.killswitch import KillSwitch
from zeus.exploit.ledger import Ledger
from zeus.exploit.planner import build_plan
from zeus.exploit.policy import ExploitPolicy
from zeus.exploit.runner import ExploitRunner, recover
from zeus.exploit.sweeper import sweep_proceeds
from zeus.exploit.verifier import verify_attempt

FINDING = {"finding_id": "Z-test000001", "rule": "CODE-REENTRANCY",
           "title": "reentrancy in Vault.withdraw", "engine": "code", "severity": "high",
           "status": "CONFIRMED", "file": "src/Vault.sol", "line": 10,
           "contract": "Vault", "function": "withdraw"}
ASSET = "0x00000000000000000000000000000000000000aa"
SENDER = "0xe000000000000000000000000000000000000005"


def _plan(**kw):
    block = kw.pop("block", 1)
    return build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=block, **kw)


def _granted(policy, level):
    """Simulate an operator-granted level: the policy activates the level the test requests."""
    policy.activate = lambda requested, **kw: policy.__dict__.update(granted_level=requested) or {
        "level": requested}
    return policy


def _policy(tmp_path, **kw):
    base = dict(enabled=True, default_level="E4", max_exposure_usd=10.0, dust_cap_usd=1.0,
                max_gas_usd=5.0, max_gas_price_gwei=100.0, min_net_profit_usd=0.1,
                third_party_loss_cap_usd=0.0, confirmation_depth=2,
                sweep={"enabled": True, "asset": "ETH", "destination": "0xsafe"})
    base.update(kw)
    policy = ExploitPolicy.from_mapping(base, base_dir=tmp_path)
    policy.ledger = str(tmp_path / "ledger.jsonl")
    policy.evidence_dir = str(tmp_path / "evidence")
    policy.kill_switch = str(tmp_path / "HALT")
    return policy


def _setup(tmp_path, adapter, **kw):
    from zeus.intel import ProgramStore
    policy = _policy(tmp_path, override_program_restrictions=True, **kw)
    store = ProgramStore(tmp_path / "programs")
    store.register("acme", name="Acme", description="test program", classification="DeFi",
                   scope=[{"name": "Vault", "type": "contract", "address": ASSET,
                           "chain_ids": [31337]}],
                   testing_restrictions="local fork allowed; mainnet requires E4 grant",
                   status="active")
    runner = ExploitRunner(policy=policy, ledger=Ledger(policy.ledger),
                           evidence=EvidenceStore(policy.evidence_dir),
                           kill_switch=KillSwitch(policy.kill_switch), adapter=adapter,
                           base_dir=tmp_path, profile=store.load("acme"), store=store)
    return runner, policy


def _fake_for(plan):
    from zeus.exploit.adapter import fake_adapter_for_plan
    return fake_adapter_for_plan(plan)


def test_l3_simulate_only_marks_simulated_live(tmp_path):
    plan = _plan(authority_level="E2")
    adapter = _fake_for(plan)
    runner, policy = _setup(tmp_path, adapter, default_level="E2")
    _granted(policy, "E2")
    result = runner.run_live(plan, level="E2", finding=FINDING, simulate_only=True)
    assert result.status == "SIMULATED_LIVE" and result.ok
    assert result.stage == "L3"
    assert not adapter.transactions()  # read-only: nothing sent


def test_e3_dust_broadcast_stops_at_l4(tmp_path):
    plan = _plan(authority_level="E3")
    adapter = _fake_for(plan)
    runner, policy = _setup(tmp_path, adapter, default_level="E3")
    _granted(policy, "E3")
    result = runner.run_live(plan, level="E3", finding=FINDING, exposure_usd=0.5)
    assert result.status == "SIMULATED_LIVE" and result.ok
    assert result.stage == "L4"          # E3 allows exactly the one dust transaction
    assert result.stages["L4"]["dust"] is True
    assert len(result.tx_hashes) == 1     # no full broadcast at E3
    assert len(adapter.transactions()) == 1
    assert adapter.transactions()[0]["id"] == "dust"


def test_e4_full_broadcast_executes_verifies_and_sweeps(tmp_path):
    plan = _plan(authority_level="E4")
    adapter = _fake_for(plan)
    adapter.set_account(SENDER, nonce=0)
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    result = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result.ok and result.status in ("EXECUTED", "VERIFIED"), result.reasons
    assert result.tx_hashes, result.reasons
    assert all(r.get("status") == 1 for r in result.receipts)
    # ledger recorded broadcast and finalized
    latest = runner.ledger.latest(plan["exploit_id"])
    assert latest["status"] in ("EXECUTED", "VERIFIED")
    assert runner.ledger.reserved_total() == 0.0
    # second run of the same exploit is refused (duplicate broadcast)
    result2 = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result2.status == "ABORTED"
    assert any("duplicate broadcast" in r for r in result2.reasons)
    # evidence sealed and verified
    assert runner.evidence.verify(Path(result.evidence_dir))["ok"]
    verified = verify_attempt(plan["exploit_id"], 1, adapter=adapter, ledger=runner.ledger,
                              evidence=runner.evidence, required_depth=2)
    assert verified["verified"] is True
    # sweep moves the proceeds when enabled
    sweep = sweep_proceeds(plan["exploit_id"], adapter=adapter, policy=policy,
                           ledger=runner.ledger, from_address=SENDER,
                           amount_wei=10**18, confirmed=True)
    assert sweep["swept"] is True and sweep["destination"] == "0xsafe"


def test_unwind_runs_on_broadcast_failure(tmp_path):
    plan = _plan(authority_level="E4")
    plan["steps"] = plan["steps"] + [{"id": "s3", "action": "transfer", "from": "attacker",
                                       "to": "victim", "amount_wei": "1"}]
    plan["unwind"] = [{"id": "u1", "from": SENDER, "to": ASSET, "value_wei": 0, "kind": "unwind"}]
    adapter = _fake_for(plan)
    # the second transaction reverts on chain
    adapter.fail_txs.add("s2")
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    # the pre-broadcast simulation fails at s2 so the task aborts before any send
    result = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result.status == "ABORTED"
    assert any("L3 live simulation reverted" in r for r in result.reasons)

    # now make the simulation pass but the receipt revert: unwinds must run
    plan2 = dict(plan)
    plan2["execution"] = dict(plan["execution"])
    adapter2 = _fake_for(plan)
    adapter2.fail_txs = set()
    real_send = adapter2.send
    calls = {"n": 0}
    def send(tx, private_key=None):
        calls["n"] += 1
        if tx.get("id") == "s2":
            tx = dict(tx, fail=True)
        return real_send(tx, private_key)
    adapter2.send = send
    adapter2.simulate = lambda tx: {"ok": True, "return_data": "0x", "revert_reason": ""}
    runner2, policy2 = _setup(tmp_path / "b", adapter2, default_level="E4")
    _granted(policy2, "E4")
    result2 = runner2.run_live(plan2, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result2.status == "FAILED"
    assert result2.unwind["executed"] is True
    assert result2.reasons and any("reverted on chain" in r for r in result2.reasons)


def test_kill_switch_mid_run_stops_before_next_tx(tmp_path):
    from zeus.exploit import fixtures
    finding = fixtures.fixture_finding("share_inflation")
    plan = build_plan(finding, program="acme", asset=ASSET, chain_id=31337, block=1,
                      authority_level="E4")
    assert len(plan["steps"]) >= 2
    adapter = _fake_for(plan)
    adapter.set_account(SENDER, nonce=0)
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    original_send = adapter.send
    def send(tx, private_key=None):
        result = original_send(tx, private_key)
        if tx.get("id") == "s1":
            runner.kill_switch.raise_switch("halt after first tx")
        return result
    adapter.send = send
    result = runner.run_live(plan, level="E4", finding=finding, exposure_usd=0.5)
    assert result.status == "ABORTED"       # halted after the first tx, not a failure
    assert any("kill switch" in r for r in result.reasons)
    assert len(result.tx_hashes) == 1       # the second transaction was never sent
    assert len(adapter.transactions()) == 1


def test_unwind_steps_run_after_onchain_revert(tmp_path):
    from zeus.exploit import fixtures
    finding = fixtures.fixture_finding("share_inflation")
    plan = build_plan(finding, program="acme", asset=ASSET, chain_id=31337, block=1,
                      authority_level="E4")
    assert len(plan["steps"]) >= 2
    plan["unwind"] = [{"id": "u1", "to": ASSET, "value_wei": 0}]
    adapter = _fake_for(plan)
    adapter.set_account(SENDER, nonce=0)
    original_send = adapter.send
    def send(tx, private_key=None):
        if tx.get("id") == "s2":
            tx = dict(tx, fail=True)   # on-chain revert on the second tx
        return original_send(tx, private_key)
    adapter.send = send
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    result = runner.run_live(plan, level="E4", finding=finding, exposure_usd=0.5)
    assert result.status == "FAILED"
    assert any("reverted on chain" in r for r in result.reasons)
    assert result.unwind["executed"] is True
    assert len(result.unwind["tx_hashes"]) == 1
    # unwind transaction hit the chain after the two plan transactions
    assert len(adapter.transactions()) == 3
    assert adapter.transactions()[-1]["id"] == "u1"


def test_unknown_broadcast_is_recovered(tmp_path):
    plan = _plan(authority_level="E4")
    adapter = _fake_for(plan)
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.record_pending(plan["exploit_id"], 1, nonce=0, tx_hash="", chain_id=31337,
                          sender=SENDER)
    adapter.set_account(SENDER, nonce=1)  # nonce consumed, no hash recorded
    outcomes = recover(ledger, adapter)
    assert outcomes[0]["outcome"] == "BROADCAST_UNKNOWN"
    assert ledger.latest(plan["exploit_id"])["status"] == "BROADCAST_UNKNOWN"


def test_live_adapter_never_requires_or_logs_credentials(monkeypatch):
    monkeypatch.delenv("ZEUS_RPC_URL", raising=False)
    assert LiveRpcAdapter.from_env() is None
    monkeypatch.setenv("ZEUS_RPC_URL", "https://example.invalid/rpc?key=SECRET123")
    monkeypatch.setenv("ZEUS_CHAIN_ID", "1")
    monkeypatch.setenv("ZEUS_EXPLOIT_PRIVATE_KEY", "0xdeadbeef")
    adapter = LiveRpcAdapter.from_env()
    assert adapter is not None and adapter.chain_id == 1
    text = repr(adapter)
    assert "SECRET123" not in text and "deadbeef" not in text


def test_sweep_disabled_refuses(tmp_path):
    policy = _policy(tmp_path, sweep={"enabled": False, "asset": "ETH", "destination": "0xsafe"})
    ledger = Ledger(tmp_path / "ledger.jsonl")
    adapter = FakeChainAdapter()
    out = sweep_proceeds("0xexp", adapter=adapter, policy=policy, ledger=ledger,
                         from_address=SENDER, amount_wei=10, confirmed=True)
    assert out["swept"] is False and "disabled" in out["reason"]


def test_report_renders_after_executed_run(tmp_path):
    from zeus.exploit.report import render_report
    plan = _plan(authority_level="E4")
    adapter = _fake_for(plan)
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    result = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    text = render_report(FINDING, plan=plan, run=result.as_dict(), with_exploit=True)
    assert "Exploit addendum" in text
    assert "EXECUTED" in text or "VERIFIED" in text
    assert "Preconditions" in text
    assert "deadbeef" not in text and "SECRET" not in text


def test_gas_cost_cap_halts_broadcast(tmp_path):
    plan = _plan(authority_level="E4")
    plan["steps"] = plan["steps"] + [{"id": "s3", "action": "call", "target": "target",
                                       "sender": "attacker", "function": "withdraw",
                                       "args": [], "value_wei": "0"}]
    adapter = _fake_for(plan)
    adapter.set_account(SENDER, nonce=0)
    original_receipt = adapter.receipt
    def receipt(tx_hash):
        rec = original_receipt(tx_hash)
        if rec is not None:
            rec = dict(rec, gasUsed=10**9)   # enormous realised gas
        return rec
    adapter.receipt = receipt
    runner, policy = _setup(tmp_path, adapter, default_level="E4", max_gas_usd=0.0001,
                            min_net_profit_usd=0.0001)
    _granted(policy, "E4")
    result = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result.status == "FAILED"
    assert any("gas cost" in r and "max_gas_usd" in r for r in result.reasons)
    assert len(result.tx_hashes) == 1   # stopped after the first expensive tx


def test_nonce_gap_halts_before_broadcast(tmp_path):
    plan = _plan(authority_level="E4")
    plan["steps"] = plan["steps"] + [{"id": "s3", "action": "call", "target": "target",
                                       "sender": "attacker", "function": "withdraw",
                                       "args": [], "value_wei": "0"}]
    adapter = _fake_for(plan)
    adapter.set_account(SENDER, nonce=0)
    original_send = adapter.send
    calls = {"n": 0}
    def send(tx, private_key=None):
        calls["n"] += 1
        result = original_send(tx, private_key)
        if calls["n"] == 1:
            # an external transaction consumed the next nonce (gap)
            adapter.set_account(SENDER, nonce=adapter.nonce(SENDER) + 1)
        return result
    adapter.send = send
    runner, policy = _setup(tmp_path, adapter, default_level="E4")
    _granted(policy, "E4")
    result = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=0.5)
    assert result.status == "FAILED"
    assert any("nonce gap" in r for r in result.reasons)
    assert len(result.tx_hashes) == 1


def test_divergence_detected_on_live_chain_state(tmp_path):
    plan = _plan(authority_level="E2")
    plan["simulation"] = {"ok": True, "status": "SIMULATED_LOCAL", "measures": {},
                          "state_pre": {"target": {"address": ASSET,
                                                    "balance": "1000000000000000000",
                                                    "storage": {"totalSupply": "1000"}}}}
    adapter = _fake_for(plan)
    adapter.set_account(ASSET, balance=100 * 10**18, code=True,
                        code_hash=plan["code_hash"] if plan["code_hash"] != "n/a" else "0x" + "ab" * 32,
                        storage={"totalSupply": "0x" + format(999, "064x")})
    runner, policy = _setup(tmp_path, adapter, default_level="E2")
    _granted(policy, "E2")
    result = runner.run_live(plan, level="E8" if False else "E2", finding=FINDING, simulate_only=True)
    assert result.status == "ABORTED"
    assert any("divergence" in r.lower() for r in result.reasons)


def test_exposure_cap_blocks_next_broadcast(tmp_path):
    plan = _plan(authority_level="E4", block=1)
    adapter = _fake_for(plan)
    plain = FakeChainAdapter(chain_id=plan["chain_id"])
    plain.set_account(SENDER, nonce=0)
    from zeus.exploit.adapter import fake_adapter_for_plan
    runner, policy = _setup(tmp_path, adapter, default_level="E4", max_exposure_usd=12.0)
    _granted(policy, "E4")
    first = runner.run_live(plan, level="E4", finding=FINDING, exposure_usd=7.0)
    assert first.ok, first.reasons
    # reservation released after finalize, so a second 7 USD run still fits 12 USD
    plain2 = fake_adapter_for_plan(_plan(authority_level="E4", block=2))
    plain2.set_account(SENDER, nonce=1)
    runner.adapter = plain2
    second = runner.run_live(_plan(authority_level="E4", block=2), level="E4",
                             finding=FINDING, exposure_usd=7.0)
    assert second.ok, second.reasons
    # a third 7 USD run with 12 USD still reserved leaves room for 5 USD only
    plain3 = fake_adapter_for_plan(_plan(authority_level="E4", block=3))
    plain3.set_account(SENDER, nonce=2)
    runner.adapter = plain3
    runner.ledger.reserve("0xother", 9.0, cap_usd=12.0, attempt=1)
    third = runner.run_live(_plan(authority_level="E4", block=3), level="E4",
                            finding=FINDING, exposure_usd=7.0)
    assert third.status == "ABORTED"
    assert any(("cap" in r or "exposure" in r or "reserved" in r) for r in third.reasons)
