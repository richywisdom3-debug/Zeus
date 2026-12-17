"""OPSEC, cryptography and evolution: the paths that must keep working.

Each test here was written after driving the real code (and the real workspace
buttons offscreen). They guard the behaviours that were verified by hand:
the audit chain is read from the table ZEUS actually writes, AES round-trips in
every supported mode, GCM rejects tampering, and a genome can only be promoted
after a passing evaluation with an explicit approval - and rolled back.
"""
from __future__ import annotations

import os
import sqlite3

import pytest


# --------------------------------------------------------------------- opsec
def test_posture_reads_the_real_audit_table(tmp_path):
    """Regression: posture used to query ``audit_log``, which never existed."""
    from zeus import self_protection as sp
    from zeus.database import Database

    database = Database(tmp_path / "zeus.db")
    try:
        database.audit("tester", "posture.probe", {"ok": True})
        findings = sp.audit_audit_chain(database.conn)
        assert [f.code for f in findings] == [], [f.code for f in findings]
        ok, count = database.verify_audit()
        assert ok and count >= 1
    finally:
        database.close()


def test_a_tampered_row_breaks_the_chain(tmp_path):
    from zeus import self_protection as sp
    from zeus.database import Database

    database = Database(tmp_path / "zeus.db")
    try:
        database.audit("tester", "one", {})
        database.audit("tester", "two", {})
        database.execute("UPDATE audit SET event='rewritten' WHERE id=1")
        findings = sp.audit_audit_chain(database.conn)
        assert findings[0].code == "audit-chain-broken"
        assert findings[0].severity == "critical"
    finally:
        database.close()


def test_posture_on_a_root_with_no_database_is_honest(tmp_path):
    from zeus import self_protection as sp

    report = sp.assess(None, tmp_path, {})
    payload = report.as_dict() if hasattr(report, "as_dict") else report.render()
    assert payload


# --------------------------------------------------------------- cryptography
@pytest.mark.parametrize("mode,key_len,iv_len", [
    ("gcm", 32, 12), ("gcm", 16, 12), ("cbc", 32, 16), ("ctr", 16, 16)])
def test_aes_round_trips_in_every_supported_mode(mode, key_len, iv_len):
    from zeus.crypto_engine import aes_decrypt, aes_encrypt

    key, iv = os.urandom(key_len), os.urandom(iv_len)
    blob = aes_encrypt(key, iv, b"payload-123", mode=mode)
    back = aes_decrypt(key, iv, blob["ciphertext"], mode=mode, tag=blob.get("tag"))
    assert back["plaintext"] == b"payload-123"
    assert back["verified"] is True


def test_gcm_rejects_every_tamper_case():
    from zeus.crypto_verify import verify_gcm_rejects_tampering

    result = verify_gcm_rejects_tampering()
    assert result["passed"] is True
    assert result["intact_accepted"] is True
    assert result["tamper_cases_rejected"] == result["tamper_cases"] >= 3


def test_known_answer_vectors_pass():
    from zeus.crypto_verify import run_all_kats

    out = run_all_kats()
    assert out["failed"] == 0, [r["name"] for r in out["results"] if not r["passed"]]
    assert out["total"] >= 6


def test_the_configuration_audit_flags_ecb_and_weak_keys():
    from zeus.crypto_verify import audit_aes_configuration

    weak = audit_aes_configuration(b"short", "ecb")
    checks = {finding.check: finding.severity for finding in weak}
    assert checks.get("key_length") == "critical"
    assert checks.get("mode") == "critical"


# ------------------------------------------------------------------ evolution
@pytest.fixture()
def evolution(tmp_path):
    from zeus.database import Database
    from zeus.engine_service import EngineService
    from zeus.evolution_lab import EvolutionLab
    from zeus.genome import GeneRegistry

    database = Database(tmp_path / "zeus.db")
    # The real gene schema comes from the engine, exactly as the app builds it.
    engine_module = getattr(EngineService(tmp_path, tmp_path / "zeus.db"), "engine", None)
    registry = GeneRegistry(dict(getattr(engine_module, "GENOME_SCHEMA", {}) or {}),
                            dict(getattr(engine_module, "DEFAULT_GENOME", {}) or {}))
    lab = EvolutionLab(registry, database, audit=database.audit)
    try:
        yield lab, database
    finally:
        database.close()


def test_a_candidate_evaluates_against_the_sandbox(evolution):
    lab, _db = evolution
    lab.seed_baseline()
    candidate = lab.propose(rate=0.25, strength=1.0)
    result = lab.evaluate(candidate["uid"], suite="full")
    assert set(result["fitness"]) >= {"total", "grade", "missing"}
    assert [check["name"] for check in result["checks"]][:2] == [
        "validation", "security-boundary"]


def test_unsafe_genes_fail_the_sandbox(evolution):
    from zeus.evolution_lab import Sandbox

    lab, _db = evolution
    sandbox = Sandbox(lab.registry)
    genes = lab.registry.defaults()
    unsafe = {**genes, "scan_timeout": 999.0}
    result = sandbox.evaluate(unsafe, suite="full")
    assert result.passed is False
    assert any(not check["passed"] for check in result.checks)


def test_promotion_needs_an_explicit_approval_and_a_pass(evolution):
    from zeus.evolution_lab import PromotionError

    lab, db = evolution
    lab.seed_baseline()
    candidate = lab.propose(rate=0.2)
    with pytest.raises(PromotionError):
        lab.promote(candidate["uid"])          # no approve=True
    with pytest.raises(PromotionError):
        lab.promote(candidate["uid"], approve=True)   # never evaluated
    result = lab.evaluate(candidate["uid"], suite="full")
    if not result["passed"]:
        pytest.skip("this mutation failed the sandbox; nothing to promote")
    out = lab.promote(candidate["uid"], approve=True, note="test")
    assert db.current_champion()["genome_uid"] == candidate["uid"]
    assert out["champion"]["genome_uid"] == candidate["uid"]


def test_rollback_restores_the_previous_champion(evolution):
    lab, db = evolution
    lab.seed_baseline()
    first = db.current_champion()["genome_uid"]
    candidate = lab.propose(rate=0.2)
    result = lab.evaluate(candidate["uid"], suite="full")
    if not result["passed"]:
        pytest.skip("this mutation failed the sandbox; nothing to promote")
    lab.promote(candidate["uid"], approve=True)
    out = lab.rollback(reason="test")
    assert out["restored"] == first
    assert db.current_champion()["genome_uid"] == first


def test_regression_engine_detects_a_drop(evolution):
    from zeus.regression import RegressionTestingEngine

    _lab, db = evolution
    engine = RegressionTestingEngine(db)
    engine.run("suite", {"accuracy": 0.9, "latency": 120.0})
    degraded = engine.run("suite", {"accuracy": 0.6, "latency": 300.0})
    assert degraded["regressions"], degraded


def test_relational_engine_genome_mutation_is_bounded(evolution):
    from zeus.evolution_engine import MutationEngine

    lab, _db = evolution
    engine = MutationEngine(lab.registry)
    genes = lab.registry.defaults()
    candidate = engine.propose(genes, rate=0.5, strength=1.0)
    for change in candidate.changes:
        gene = lab.registry.get(change.gene)
        assert gene.low <= change.new <= gene.high
