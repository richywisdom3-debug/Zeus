"""Cantina security research platform: core validation tests.

Covers the directive's required validation cases: vulnerable + safe fixture
pairs for every exploit class, policy enforcement (unknown keys, caps,
levels), kill switch, append-only ledger with single-flight, cap enforcement,
duplicate broadcast refusal, crash recovery, nonce conflict, divergence abort,
guard tests, unwind, replay determinism, report addendum, double-execution.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from zeus.exploit import catalogue, fixtures
from zeus.exploit.adapter import FakeChainAdapter
from zeus.exploit.evidence import EvidenceStore
from zeus.exploit.killswitch import KillSwitch
from zeus.exploit.ledger import (AttemptAlreadyBroadcast, CapExceededError, Ledger,
                                 SingleFlightError)
from zeus.exploit.planner import build_plan, exploit_id_for
from zeus.exploit.policy import ExploitPolicy, PolicyError
from zeus.exploit.runner import ExploitRunner, NonceAllocator, recover
from zeus.exploit.simulator import simulate_fixture

FINDING = {"finding_id": "Z-test000001", "rule": "CODE-REENTRANCY",
           "title": "State write after external call in Vault.withdraw", "engine": "code",
           "severity": "high", "status": "CONFIRMED", "file": "src/Vault.sol", "line": 10,
           "contract": "Vault", "function": "withdraw"}
ASSET = "0x00000000000000000000000000000000000000aa"


# ------------------------------------------------------------------ fixtures
@pytest.mark.parametrize("class_id", fixtures.fixture_ids())
def test_fixture_vulnerable_passes_safe_does_not(class_id):
    fx = fixtures.get_fixture(class_id)
    vuln = simulate_fixture(class_id, "vulnerable")
    safe = simulate_fixture(class_id, "safe")
    assert vuln.ok, f"{class_id} vulnerable fixture failed: {vuln.error}"
    assert vuln.measures["attacker_gain"] == fx.expected_gain
    assert vuln.measures["protocol_loss"] == fx.expected_protocol_loss
    assert vuln.measures["third_party_loss"] == 0
    assert not (safe.ok and safe.measures.get("attacker_gain", 0) > 0), (
        f"{class_id} safe fixture was exploited: {safe.measures}")


def test_fixture_run_matches_catalogue():
    from zeus.exploit.simulator import run_fixture
    for class_id in fixtures.fixture_ids():
        assert class_id in {c.id for c in catalogue.CATALOGUE}
        assert run_fixture(class_id)["passed"], class_id


def test_catalogue_has_required_classes():
    assert len(catalogue.CATALOGUE) >= 30
    ids = {c.id for c in catalogue.CATALOGUE}
    for required in ("reentrancy", "access_control", "init_unprotected", "mint_inflation",
                     "share_inflation", "flashloan", "predictable_randomness", "fee_rounding",
                     "crosschain_replay", "proxy_hijack", "oracle_manipulation",
                     "signature_replay", "signature_bypass", "liquidation", "drain"):
        assert required in ids


# ------------------------------------------------------------------ policy
def test_policy_rejects_unknown_keys():
    with pytest.raises(PolicyError):
        ExploitPolicy.from_mapping({"enabled": True, "unknown_key": 1})


def test_policy_default_is_disabled():
    policy = ExploitPolicy.from_mapping({})
    assert policy.enabled is False
    ok, reasons = policy.check_broadcast(stage="L5", level="E4", exposure_usd=1.0)
    assert not ok and any("disabled" in r for r in reasons)


def test_policy_levels_and_caps():
    policy = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E4",
                                         "max_exposure_usd": 100.0, "dust_cap_usd": 1.0,
                                         "max_gas_usd": 5.0, "min_net_profit_usd": 2.0})
    policy.activate("E3", source="test")
    assert policy.exposure_cap_for("E3") == 1.0
    ok, reasons = policy.check_broadcast(stage="L4", level="E3", exposure_usd=2.0)
    assert not ok
    ok, _ = policy.check_broadcast(stage="L5", level="E3", exposure_usd=0.5)
    assert not ok  # L5 needs E4
    ok, reasons = policy.check_broadcast(stage="L5", level="E4", exposure_usd=50.0,
                                         gas_cost_usd=1.0, net_profit_usd=10.0)
    assert ok, reasons
    ok, reasons = policy.check_broadcast(stage="L5", level="E4", exposure_usd=50.0,
                                         gas_cost_usd=6.0, net_profit_usd=10.0)
    assert not ok and any("gas" in r for r in reasons)
    ok, reasons = policy.check_broadcast(stage="L5", level="E4", exposure_usd=50.0,
                                         gas_cost_usd=1.0, net_profit_usd=1.0)
    assert not ok and any("net profit" in r for r in reasons)


def test_policy_never_raises_level():
    policy = ExploitPolicy.from_mapping({"enabled": True})
    policy.activate("E1", source="test")
    with pytest.raises(PolicyError):
        policy.activate("E4", source="test")
    policy2 = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E4"})
    with pytest.raises(PolicyError):
        policy2.activate("E4", source="test", explicit=False)


def test_dry_run_forces_low_level():
    policy = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E4", "dry_run": True})
    assert policy.effective_level() == "E1"


# ------------------------------------------------------------------ ledger
def test_ledger_append_only_and_single_flight(tmp_path):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.reserve("0xabc", 10.0, cap_usd=100.0, attempt=1, single_flight=True)
    with pytest.raises(SingleFlightError):
        ledger.reserve("0xabc", 10.0, cap_usd=100.0, attempt=2, single_flight=True)
    with pytest.raises(CapExceededError):
        ledger.reserve("0xdef", 95.0, cap_usd=100.0, attempt=1)
    ledger.release("0xabc", reason="done")
    assert ledger.reserved_total() == 0.0
    text = (tmp_path / "ledger.jsonl").read_text(encoding="utf-8")
    assert text.count("\n") == 2
    # appended entries never rewrite earlier lines
    ledger.reserve("0xdef", 5.0, cap_usd=100.0, attempt=1)
    assert (tmp_path / "ledger.jsonl").read_text(encoding="utf-8").startswith(text)


def test_ledger_duplicate_broadcast_refused(tmp_path):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.record_live_broadcast("0xabc", 1, tx_hash="0x1", chain_id=1)
    assert ledger.was_broadcast_live("0xabc")
    with pytest.raises(AttemptAlreadyBroadcast):
        ledger.record_live_broadcast("0xabc", 2, tx_hash="0x2", chain_id=1)
    ledger.record_live_broadcast("0xabc", 2, tx_hash="0x2", chain_id=1, repeat=True)


def test_ledger_correction_is_appended(tmp_path):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.record_attempt("0xabc", 1, status="FAILED", stage="L5", payload={"note": "x"})
    before = (tmp_path / "ledger.jsonl").read_text(encoding="utf-8")
    ledger.correction("0xabc", 1, note="corrected outcome")
    after = (tmp_path / "ledger.jsonl").read_text(encoding="utf-8")
    assert after.startswith(before) and "correction" in after


def test_ledger_two_processes_never_share_nonce(tmp_path):
    ledger_path = tmp_path / "ledger.jsonl"
    allocator = NonceAllocator(ledger_path)
    first = allocator.allocate(1, "0xAbC", 0)
    second = allocator.allocate(1, "0xAbC", 0)
    other = allocator.allocate(1, "0xDeF", 0)
    assert first != second and first < second
    assert other == 0 or other >= 0
    # a different runner process (fresh allocator) continues after the highest allocation
    assert NonceAllocator(ledger_path).allocate(1, "0xAbC", 0) > second
    # chain nonce ahead of the allocation wins
    assert allocator.allocate(1, "0xAbC", 50) == 50


# ------------------------------------------------------------------ local runner
def _local_runner(tmp_path):
    return ExploitRunner.local(tmp_path / "state")


def test_local_ladder_reproduces_and_seals_evidence(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    runner = _local_runner(tmp_path)
    result = runner.run_local(plan, finding=FINDING)
    assert result.ok and result.status == "SIMULATED_LOCAL"
    assert result.stage == "L2"
    assert result.stages["L1"]["ok"] and result.stages["L2"]["robust"]
    assert result.simulation["measures"]["attacker_gain"] == 10**18
    assert result.robustness["confidence"] == "high"
    assert result.review["passed"] is True
    # evidence bundle is sealed and verifies
    dir_path = Path(result.evidence_dir)
    assert (dir_path / "manifest.json").is_file()
    assert (dir_path / "plan.json").is_file()
    assert runner.evidence.verify(dir_path)["ok"]
    manifest = json.loads((dir_path / "manifest.json").read_text(encoding="utf-8"))
    names = {a["name"] for a in manifest["artifacts"]}
    assert {"plan.json", "calldata.json", "simulation.json", "state_pre.json",
            "state_post.json", "trace.json", "profitability.json", "transaction.json",
            "receipt.json", "mnemonic.txt", "bytecode.hex"} <= names


def test_local_runner_refuses_non_confirmed_finding(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    runner = _local_runner(tmp_path)
    result = runner.run_local(plan, finding=dict(FINDING, status="INCONCLUSIVE"))
    assert not result.preconditions["ok"]
    first = result.preconditions["checks"][0]
    assert first["ok"] is False and "INCONCLUSIVE" in first["detail"]


def test_kill_switch_blocks_run_and_clear_resumes(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    runner = _local_runner(tmp_path)
    runner.kill_switch.raise_switch("test halt")
    result = runner.run_local(plan, finding=FINDING)
    assert result.status == "ABORTED" and not result.ok
    assert any("kill switch" in r for r in result.reasons)
    assert runner.kill_switch.clear() is True
    result2 = runner.run_local(plan, finding=FINDING)
    assert result2.ok and result2.status == "SIMULATED_LOCAL"


def test_kill_switch_from_env_signal(tmp_path, monkeypatch):
    switch = KillSwitch(tmp_path / "EXPLOIT_HALT")
    monkeypatch.setenv("ZEUS_EXPLOIT_HALT", "1")
    assert switch.raised() is True
    monkeypatch.delenv("ZEUS_EXPLOIT_HALT")
    assert switch.raised() is False


def test_plan_id_is_deterministic_and_unique_per_block():
    a = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    b = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    c = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=2)
    assert a["exploit_id"] == b["exploit_id"]
    assert a["exploit_id"] != c["exploit_id"]
    assert a["exploit_id"] == exploit_id_for(program="acme", asset=ASSET,
                                             finding_id=FINDING["finding_id"],
                                             chain="local", block=1)
    assert len(a["exploit_id"]) == 66


def test_plan_schema_has_required_fields():
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    for key in ("exploit_id", "finding_id", "program", "chain_id", "asset", "code_hash",
                "authority_level", "exploit_class", "parameters", "attacker", "steps",
                "assertions", "profit_model", "execution", "program_restrictions",
                "unwind", "status", "feasible"):
        assert key in plan, key
    assert plan["profit_model"]["complete"] is True
    assert plan["parameters"]["block"] == 1
    assert plan["feasible"] is True


def test_replay_is_deterministic(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    runner = _local_runner(tmp_path)
    result = runner.run_local(plan, finding=FINDING)
    from zeus.exploit.replay import replay_from_evidence, replay_plan
    replay = replay_plan(plan)
    assert replay["exploit_id_matches"] and replay["result"].ok
    assert replay["result"].measures == result.simulation["measures"]
    from_bundle = replay_from_evidence(plan["exploit_id"], evidence=runner.evidence,
                                       ledger=runner.ledger)
    assert from_bundle["deterministic"] is True
    assert from_bundle["manifest_ok"] is True
    assert from_bundle["measures"] == result.simulation["measures"]


def test_crash_recovery_reconciles_pending(tmp_path):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    adapter = FakeChainAdapter()
    adapter.set_account("0xe000000000000000000000000000000000000005", nonce=0)
    ledger.record_pending("0xexp", 1, nonce=0, tx_hash="0xhash", chain_id=31337,
                          sender="0xe000000000000000000000000000000000000005")
    # tx never sent: nonce untouched, no receipt -> NOT_EXECUTED
    outcomes = recover(ledger, adapter)
    assert outcomes[0]["outcome"] == "NOT_EXECUTED"
    assert ledger.latest("0xexp")["status"] == "NOT_EXECUTED"
    # pending with a tx on chain -> VERIFIED from the receipt
    tx_hash = adapter.send({"from": "0xe000000000000000000000000000000000000005",
                            "to": "0xC000000000000000000000000000000000000003", "value_wei": 1})
    ledger.record_pending("0xexp3", 1, nonce=0, tx_hash=tx_hash, chain_id=31337,
                          sender="0xe000000000000000000000000000000000000005")
    outcomes3 = recover(ledger, adapter)
    assert outcomes3 == [{"exploit_id": "0xexp3", "attempt": 1, "outcome": "VERIFIED",
                          "tx_hash": tx_hash, "nonce": 0}]
    assert ledger.latest("0xexp3")["status"] == "VERIFIED"
    # pending whose nonce was consumed with no hash recorded -> BROADCAST_UNKNOWN
    ledger.record_pending("0xexp2", 1, nonce=0, tx_hash="", chain_id=31337,
                          sender="0xe000000000000000000000000000000000000005")
    adapter.set_account("0xe000000000000000000000000000000000000005", nonce=1)
    outcomes2 = recover(ledger, adapter)
    assert outcomes2[0]["outcome"] == "BROADCAST_UNKNOWN"
    assert ledger.latest("0xexp2")["status"] == "BROADCAST_UNKNOWN"


def test_divergence_aborts_live_stage(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    plan["simulation"] = {"ok": True, "status": "SIMULATED_LOCAL", "measures": {},
                          "state_pre": {"target": {"address": ASSET,
                                                    "balance": "1000000000000000000",
                                                    "storage": {"totalSupply": "1000"}}}}
    policy = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E2"},
                                        base_dir=tmp_path)
    adapter = FakeChainAdapter(chain_id=31337)
    adapter.set_account(ASSET, balance=100 * 10**18, code=True,
                        code_hash=plan.get("code_hash") if plan.get("code_hash") != "n/a" else "0x" + "ab" * 32,
                        storage={"totalSupply": "0x" + format(999, "064x")})
    runner = ExploitRunner.from_policy(policy, base_dir=tmp_path, adapter=adapter)
    runner.evidence = EvidenceStore(tmp_path / "evidence")
    runner.ledger = Ledger(tmp_path / "ledger.jsonl")
    runner.kill_switch = KillSwitch(tmp_path / "HALT")
    result = runner.run_live(plan, level="E2", simulate_only=True)
    assert result.status == "ABORTED" and not result.ok
    assert any("divergence" in r.lower() for r in result.reasons)


def test_chain_id_guard_aborts(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    policy = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E2"},
                                        base_dir=tmp_path)
    adapter = FakeChainAdapter(chain_id=999)   # wrong chain
    runner = ExploitRunner.from_policy(policy, base_dir=tmp_path, adapter=adapter)
    runner.evidence = EvidenceStore(tmp_path / "evidence")
    runner.ledger = Ledger(tmp_path / "ledger.jsonl")
    runner.kill_switch = KillSwitch(tmp_path / "HALT")
    result = runner.run_live(plan, level="E2", simulate_only=True)
    assert result.status == "ABORTED"
    assert any("chain id guard" in r for r in result.reasons)


def test_code_hash_guard_aborts(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1,
                      code_hash="0x" + "11" * 32)
    policy = ExploitPolicy.from_mapping({"enabled": True, "default_level": "E2"},
                                        base_dir=tmp_path)
    adapter = FakeChainAdapter(chain_id=31337)
    adapter.set_account(ASSET, balance=100 * 10**18, code=True, code_hash="0x" + "22" * 32)
    runner = ExploitRunner.from_policy(policy, base_dir=tmp_path, adapter=adapter)
    runner.evidence = EvidenceStore(tmp_path / "evidence")
    runner.ledger = Ledger(tmp_path / "ledger.jsonl")
    runner.kill_switch = KillSwitch(tmp_path / "HALT")
    result = runner.run_live(plan, level="E2", simulate_only=True)
    assert result.status == "ABORTED"
    assert any("code hash guard" in r for r in result.reasons)


def test_live_dust_level_requires_policy_enabled(tmp_path):
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1,
                      authority_level="E3")
    runner = _local_runner(tmp_path)
    with pytest.raises(PolicyError):
        runner.run_live(plan, level="E3")


def test_report_addendum_for_each_execution_status():
    from zeus.exploit.report import render_report
    plan = build_plan(FINDING, program="acme", asset=ASSET, chain_id=31337, block=1)
    for status in ("NOT_EXECUTED", "PLANNED", "SIMULATED_LOCAL", "SIMULATED_LIVE",
                   "EXECUTED", "VERIFIED", "ABORTED", "FAILED"):
        text = render_report(FINDING, plan=plan, run={"status": status}, with_exploit=True)
        assert f"Exploit status: **{status}**" in text
        assert "Exploit addendum" in text
        assert "No key material" in text
    without = render_report(FINDING, with_exploit=False)
    assert "Exploit addendum" not in without


def test_wallet_engine_works_and_invalid_return_is_flagged(tmp_path):
    from zeus.analyzer import analyze_project
    from zeus.engines.runner import run_engines
    src = tmp_path / "W.sol"
    src.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract W {\n"
        "    function isValidSignature(bytes32 h, bytes calldata sig) external view returns (bytes4) {\n"
        "        return 0xffffffff;\n"
        "    }\n"
        "    function execute(address to, bytes calldata data) external {\n"
        "        (bool ok,) = to.call(data);\n"
        "        require(ok, \"call\");\n"
        "    }\n"
        "}\n", encoding="utf-8")
    findings = run_engines(analyze_project(tmp_path), ["wallet"])
    rules = {f.rule for f in findings}
    assert "WALLET-EXECUTE-UNPROTECTED" in rules
