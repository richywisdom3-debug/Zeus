"""Foundry proof harness + live Cantina feed tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from zeus.cantina_feed import (FeedError, fetch_program, group_scopes, list_programs,
                               profile_from_feed, scope_from_assets)
from zeus.exploit import proof

VULN_VAULT = """pragma solidity ^0.8.20;
contract Vault {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 b = balances[msg.sender];
        require(b > 0, "empty");
        (bool ok,) = msg.sender.call{value: b}("");
        require(ok, "send");
        balances[msg.sender] = 0;
    }
}
"""

SAFE_VAULT = """pragma solidity ^0.8.20;
contract Vault {
    mapping(address => uint256) public balances;
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function withdraw() external {
        uint256 b = balances[msg.sender];
        require(b > 0, "empty");
        balances[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: b}("");
        require(ok, "send");
    }
}
"""


def _project(tmp_path: Path, source: str) -> Path:
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Vault.sol").write_text(source, encoding="utf-8")
    return root


def _finding() -> dict:
    return {"finding_id": "Z-proof", "rule": "CODE-REENTRANCY",
            "contract": "Vault", "function": "withdraw", "status": "INCONCLUSIVE"}


def test_forge_and_solc_discovered():
    assert proof.forge_available()
    assert proof.solc_available()


def test_proof_confirms_realistic_vulnerable_contract(tmp_path):
    if not proof.forge_available():
        pytest.skip("forge not installed")
    root = _project(tmp_path, VULN_VAULT)
    result = proof.proof_for_finding(_finding(), root,
                                     artifacts_dir=tmp_path / "proof")
    assert result.confirmed is True, result.reason
    assert result.status == "CONFIRMED"
    assert "test_zeus_proof_reentrancy_drain" in result.test_source
    assert (tmp_path / "proof" / "ZEUSProof.t.sol").is_file()


def test_proof_does_not_confirm_safe_contract(tmp_path):
    if not proof.forge_available():
        pytest.skip("forge not installed")
    root = _project(tmp_path, SAFE_VAULT)
    result = proof.proof_for_finding(_finding(), root)
    assert result.confirmed is False
    assert result.status == "INCONCLUSIVE"
    assert "failed" in result.reason.lower() or "not reproduced" in result.reason.lower()


def test_proof_honest_when_source_missing(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    result = proof.proof_for_finding(_finding(), root)
    assert result.confirmed is False
    assert result.status == "INCONCLUSIVE"


def test_proof_without_contract_name_is_inconclusive(tmp_path):
    result = proof.proof_for_finding({"rule": "CODE-REENTRANCY", "contract": "",
                                      "function": "withdraw", "finding_id": "x"},
                                     tmp_path)
    assert result.confirmed is False and result.status == "INCONCLUSIVE"


def test_feed_scope_extracts_asset_groups():
    raw = {
        "id": "abc", "name": "Uniswap", "status": "live", "kind": "public_bounty",
        "totalRewardPot": "15500000", "currencyCode": "USDC",
        "kycRequired": True, "instructions": "rules",
        "timeframe": {"start": "2024-11-26T14:00:00Z", "end": None},
        "company": {"name": "Uniswap Labs", "github": "Uniswap"},
        "assetGroups": [
            {"name": "Smart Contracts", "outOfScope": False,
             "rewards": [{"severity": "critical", "maxReward": "15500000.00"}],
             "assets": [
                 {"name": "V4 Core",
                  "description": "https://github.com/Uniswap/v4-core/tree/abc",
                  "reference": ""},
                 {"name": "Router", "reference": "https://github.com/Uniswap/universal-router"},
             ]},
            {"name": "Out of Scope", "outOfScope": True, "assets": [
                {"name": "Old", "reference": "https://example.invalid/old"}]},
        ],
    }
    scope = scope_from_assets(raw)
    names = {a.name: a for a in scope}
    assert names["V4 Core"].repository == "https://github.com/Uniswap/v4-core/tree/abc"
    assert names["V4 Core"].out_of_scope is False
    assert names["Old"].out_of_scope is True
    profile = profile_from_feed(raw, "uniswap")
    assert profile.source == "cantina-feed"
    assert profile.classification == "bounty"
    assert profile.status == "live"
    assert profile.eligibility == "KYC required"
    assert profile.rewards["total"] == "15500000"
    groups = group_scopes(raw)
    assert groups[0]["rewards"]["critical"] == "15500000.00"
    assert groups[1]["outOfScope"] is True


def test_feed_snapshot_roundtrip(tmp_path):
    payload = [{"id": "1", "name": "Demo", "status": "live", "kind": "public_bounty",
                "totalRewardPot": "100", "currencyCode": "USDC",
                "assetGroups": [{"name": "Contracts", "outOfScope": False,
                                 "assets": [{"name": "C", "reference": "https://github.com/a/b"}]}]}]
    snapshot = tmp_path / "feed.json"
    snapshot.write_text(json.dumps(payload), encoding="utf-8")
    profile, raw = fetch_program("demo", snapshot=str(snapshot))
    assert profile.slug == "demo"
    assert raw["name"] == "Demo"
    assert profile.scope[0].repository == "https://github.com/a/b"


def test_feed_unknown_kind_raises():
    with pytest.raises(FeedError):
        list_programs("nope")


def test_feed_uses_cache_when_network_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEUS_CANTINA_CACHE", str(tmp_path))
    payload = [{"id": "1", "name": "Cached", "status": "live", "kind": "public_bounty",
                "totalRewardPot": "42", "currencyCode": "USDC", "assetGroups": []}]
    (tmp_path / "bounty.json").write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr("zeus.cantina_feed._request_json",
                        lambda *a, **k: (_ for _ in ()).throw(FeedError("offline")))
    programs = list_programs("bounty", timeout=1.0)
    assert len(programs) == 1
    assert programs[0].name == "Cached"
    assert programs[0].cached is True
