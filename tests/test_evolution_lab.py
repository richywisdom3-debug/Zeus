"""Sandboxed evaluation, promotion, rollback and evolutionary memory."""
from __future__ import annotations

import pytest

from zeus.database import Database
from zeus.evolution_lab import EvolutionLab, PromotionError, Sandbox
from zeus.genome import GeneRegistry

ENGINE_SCHEMA = {
    "nmap_timing": (2, 5, 1, "int"),
    "task_workers": (4, 64, 1, "int"),
    "rate_rps": (20, 400, 1, "int"),
    "jitter": (0, 1, 1, "int"),
    "verify_tls": (0, 1, 1, "int"),
    "retries": (0, 5, 1, "int"),
}
ENGINE_DEFAULTS = {"nmap_timing": 4, "task_workers": 16, "rate_rps": 120,
                   "jitter": 1, "verify_tls": 0, "retries": 2}


@pytest.fixture()
def lab(tmp_path) -> EvolutionLab:
    db = Database(tmp_path / "zeus.db")
    registry = GeneRegistry(ENGINE_SCHEMA, ENGINE_DEFAULTS)
    audit = lambda event, detail: db.audit("test", event, detail)  # noqa: E731
    return EvolutionLab(registry, db, audit=audit)


@pytest.fixture()
def seeded(lab) -> tuple[EvolutionLab, str]:
    record = lab.seed_baseline()
    lab.evaluate(record["uid"])
    return lab, record["uid"]


def test_baseline_becomes_first_champion(lab):
    record = lab.seed_baseline()
    assert record["status"] == "champion"
    champion = lab.db.current_champion()
    assert champion["genome_uid"] == record["uid"]


def test_proposal_records_genome_and_mutations(lab):
    lab.seed_baseline()
    candidate = lab.propose(seed=3, rate=0.4)
    assert lab.db.genome(candidate["uid"])
    mutations = lab.db.mutations(candidate["uid"])
    assert len(mutations) == len(candidate["changes"])


def test_evaluation_persists_measured_dimensions(seeded):
    lab, uid = seeded
    runs = lab.db.evolution_runs(uid)
    assert runs and runs[0]["passed"]
    metrics = runs[0]["metrics"]
    assert "reliability" in metrics and "checks" in metrics


def test_security_breach_fails_the_sandbox(lab):
    genes = dict(lab.registry.defaults(), verify_tls=0)
    result = Sandbox(lab.registry).evaluate(genes)
    assert not result.passed
    assert any(check["name"] == "security-boundary" and not check["passed"]
               for check in result.checks)


def test_pacing_budget_rejects_an_unmeetable_genome(lab):
    genes = dict(lab.registry.defaults(), task_workers=64, rate_rps=20,
                 retries=5, scan_timeout=5.0)
    result = Sandbox(lab.registry).evaluate(genes, suite="performance")
    pacing = next(c for c in result.checks if c["name"] == "pacing-budget")
    assert not pacing["passed"]
    assert "budget" in pacing["detail"]


def test_promotion_requires_explicit_approval(seeded):
    lab, _uid = seeded
    candidate = lab.propose(seed=11, rate=0.3)
    lab.evaluate(candidate["uid"])
    with pytest.raises(PromotionError):
        lab.promote(candidate["uid"])
    with pytest.raises(PromotionError):
        lab.promote(candidate["uid"], approve=False)


def test_promotion_requires_a_passing_run(seeded):
    lab, _uid = seeded
    candidate = lab.propose(seed=12, rate=0.3)
    with pytest.raises(PromotionError):
        lab.promote(candidate["uid"], approve=True)


def test_promotion_retires_the_previous_champion(seeded):
    lab, baseline_uid = seeded
    candidate = lab.propose(seed=13, rate=0.3)
    lab.evaluate(candidate["uid"])
    result = lab.promote(candidate["uid"], approve=True)
    assert result["previous"] == baseline_uid
    assert lab.db.current_champion()["genome_uid"] == candidate["uid"]
    assert lab.db.genome(baseline_uid)["status"] == "retired"


def test_promotion_refuses_a_regression(seeded):
    lab, _uid = seeded
    champion_uid = lab.db.current_champion()["genome_uid"]
    # A candidate that fails its checks scores lower than the champion.
    bad = lab.propose(seed=14, rate=0.3)
    genes = dict(lab.db.genome(bad["uid"])["genes"], task_workers=64, rate_rps=20,
                 retries=5, scan_timeout=5.0)
    lab.db.update_genome(bad["uid"], genes=genes)
    lab.evaluate(bad["uid"])
    with pytest.raises(PromotionError):
        lab.promote(bad["uid"], approve=True)
    assert lab.db.current_champion()["genome_uid"] == champion_uid


def test_rollback_restores_the_previous_champion(seeded):
    lab, baseline_uid = seeded
    candidate = lab.propose(seed=15, rate=0.3)
    lab.evaluate(candidate["uid"])
    lab.promote(candidate["uid"], approve=True)
    result = lab.rollback()
    assert result["restored"] == baseline_uid
    assert lab.db.current_champion()["genome_uid"] == baseline_uid
    assert lab.db.genome(baseline_uid)["status"] == "champion"


def test_rollback_without_history_is_refused(lab):
    lab.seed_baseline()
    with pytest.raises(PromotionError):
        lab.rollback()


def test_recombination_requires_recorded_parents(lab):
    record = lab.seed_baseline()
    with pytest.raises(PromotionError):
        lab.recombine(record["uid"], "G-missing")


def test_recombination_lineage_is_recorded(lab):
    a = lab.seed_baseline()
    lab.evaluate(a["uid"])
    b = lab.propose(seed=21, rate=0.3)
    child = lab.recombine(a["uid"], b["uid"], seed=4)
    stored = lab.db.genome(child["uid"])
    assert stored["parent_a"] == a["uid"] and stored["parent_b"] == b["uid"]
    assert stored["generation"] >= 1


def test_live_genome_tracks_the_champion(seeded):
    lab, baseline_uid = seeded
    candidate = lab.propose(seed=17, rate=0.4)
    lab.evaluate(candidate["uid"])
    if not lab.db.evolution_runs(candidate["uid"])[0]["passed"]:
        pytest.skip("candidate failed its checks, nothing to promote")
    lab.promote(candidate["uid"], approve=True)
    assert lab.live == lab.db.genome(candidate["uid"])["genes"]
    lab.rollback()
    assert lab.live == lab.db.genome(baseline_uid)["genes"]


def test_every_action_is_in_the_audit_chain(seeded):
    lab, _uid = seeded
    candidate = lab.propose(seed=18, rate=0.3)
    lab.evaluate(candidate["uid"])
    ok, count = lab.db.verify_audit()
    assert ok and count >= 3
    events = {row["event"] for row in lab.db.audit_records(50)}
    assert {"evolution.proposed", "evolution.evaluated"} <= events
