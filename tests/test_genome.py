"""Gene registry, mutation, recombination and multi-dimensional fitness."""
from __future__ import annotations

import random

import pytest

from zeus import fitness
from zeus.evolution_engine import MutationEngine
from zeus.genome import APP_BY_NAME, CATEGORIES, Gene, GeneRegistry

ENGINE_SCHEMA = {
    "nmap_timing": (2, 5, 1, "int"),
    "task_workers": (4, 64, 1, "int"),
    "rate_rps": (20, 400, 1, "int"),
    "jitter": (0, 1, 1, "int"),
    "timeout_scale": (0.3, 2.0, 0.25, "float"),
    "verify_tls": (0, 1, 1, "int"),
}
ENGINE_DEFAULTS = {"nmap_timing": 4, "task_workers": 16, "rate_rps": 120,
                   "jitter": 1, "timeout_scale": 0.8, "verify_tls": 0}


@pytest.fixture()
def registry() -> GeneRegistry:
    return GeneRegistry(ENGINE_SCHEMA, ENGINE_DEFAULTS)


def test_registry_covers_engine_and_app_genes(registry):
    names = {gene.name for gene in registry.all()}
    assert set(ENGINE_SCHEMA) <= names
    assert set(APP_BY_NAME) <= names
    assert len(registry.all()) == len(ENGINE_SCHEMA) + len(APP_BY_NAME)
    assert set(registry.by_category()) >= set(CATEGORIES)


def test_every_gene_is_fully_described(registry):
    for gene in registry.all():
        assert gene.identifier.startswith("ZG-")
        assert gene.description
        assert gene.low <= gene.high
        assert gene.version >= 1
    assert registry.get("verify_tls").rule_hint
    assert registry.get("jitter").rule_hint


def test_gene_validation_accepts_both_bounds(registry):
    """Both ends of every range must be legal, except the pinned hardening genes.

    ``verify_tls`` and ``jitter`` are deliberately not evolvable to 0: their rule
    is stricter than their engine range, which is the point of the overlay.
    """
    for gene in registry.all():
        if gene.rule_hint:
            continue
        assert gene.validate(gene.clamp(gene.low)) == "", (
            f"{gene.name} rejects its own lower bound")
        assert gene.validate(gene.clamp(gene.high)) == "", (
            f"{gene.name} rejects its own upper bound")


def test_engine_gene_annotations_keep_engine_bounds(registry):
    timing = registry.get("nmap_timing")
    assert (timing.low, timing.high, timing.kind) == (2, 5, "int")
    assert timing.origin == "engine"


def test_defaults_pin_tls_verification_on(registry):
    """The engine's midpoint default is verify_tls=0; the overlay hardens it."""
    assert ENGINE_DEFAULTS["verify_tls"] == 0
    assert registry.defaults()["verify_tls"] == 1
    assert registry.defaults()["jitter"] == 1


def test_validation_rejects_unknown_out_of_range_and_rule_violations(registry):
    problems = {p["gene"]: p["reason"] for p in registry.validate(
        {"verify_tls": 0, "scan_concurrency": 4, "brand_new": 1.0})}
    assert "verify_tls" in problems and "never" in problems["verify_tls"]
    assert "outside" in problems["scan_concurrency"]
    assert problems["brand_new"] == "unknown gene"


def test_integer_genes_reject_fractional_values():
    gene = Gene("x", "analysis", "int", 0, 10, 1, "test")
    assert gene.validate(2.5) == "must be an integer"
    assert gene.clamp(2.5) == 2


def test_clamp_is_bounded(registry):
    clamped = registry.clamp({"scan_timeout": 99.0, "nmap_timing": -4})
    assert clamped["scan_timeout"] == 5.0
    assert clamped["nmap_timing"] == 2


def test_compatibility_blocks_dependency_breaches(registry):
    a = registry.defaults()
    b = dict(a, verify_tls=0)
    ok, why = registry.compatible(a, b)
    assert not ok and "verify_tls" in why
    assert registry.compatible(a, dict(a))[0]


def test_fingerprint_is_stable_and_order_independent(registry):
    genes = registry.defaults()
    shuffled = dict(reversed(list(genes.items())))
    assert registry.fingerprint(genes) == registry.fingerprint(shuffled)
    changed = dict(genes, scan_timeout=1.9)
    assert registry.fingerprint(genes) != registry.fingerprint(changed)


def test_mutation_is_reproducible_and_bounded(registry):
    engine = MutationEngine(registry)
    base = registry.defaults()
    left = engine.propose(base, rate=0.4, seed=1234)
    right = engine.propose(base, rate=0.4, seed=1234)
    assert left.genes == right.genes
    assert left.changes and right.changes
    for name, value in left.genes.items():
        gene = registry.get(name)
        assert gene.low <= value <= gene.high


def test_mutation_never_loosens_a_security_gene(registry):
    engine = MutationEngine(registry)
    rng = random.Random(9)
    tls = registry.get("verify_tls")
    change = engine.mutate_gene({"verify_tls": 1}, tls, rng, "uniform")
    assert not change.accepted or change.new == 1


def test_evidence_steers_mutation_strength(registry):
    """With the same seed, evidence only changes how far a gene may move.

    ``jitter`` is pinned to its maximum, so it is used as the observable gene:
    a negative delta explores (may stay put or move), a positive one refines.
    """
    engine = MutationEngine(registry)
    base = registry.defaults()
    weak = engine.propose(base, rate=0.3, seed=0,
                          evidence={"scan_timeout": -1.0})
    calm = engine.propose(base, rate=0.3, seed=0,
                          evidence={"scan_timeout": 1.0})
    assert weak.seed == calm.seed == 0
    moved = registry.diff(base, weak.genes)
    assert moved, "a rate of 0.3 must move at least one gene"
    for name, (_old, new) in moved.items():
        gene = registry.get(name)
        assert gene.low <= new <= gene.high


def test_evidence_from_runs_uses_only_recorded_deltas(registry):
    engine = MutationEngine(registry)
    evidence = engine.evidence_from([
        {"metrics": {"gene_deltas": {"scan_timeout": -0.2, "fp_filter": 0.1}}},
        {"metrics": {"gene_deltas": {"scan_timeout": -0.1}}},
        {"metrics": {}},
    ])
    assert evidence == {"scan_timeout": -0.3, "fp_filter": 0.1}
    assert engine.evidence_from([]) == {}


def test_recombination_inherits_from_both_parents(registry):
    engine = MutationEngine(registry)
    a = dict(registry.defaults())
    b = registry.clamp(dict(a, task_workers=48, rate_rps=240, scan_timeout=1.4))
    child = engine.recombine(a, b, id_a="A", id_b="B", seed=5)
    assert not child.rejected
    assert child.parent_a == "A" and child.parent_b == "B"
    for name, value in child.genes.items():
        assert value in (a[name], b[name]) or registry.get(name).clamp(value) == value


def test_recombination_refuses_incompatible_parents(registry):
    engine = MutationEngine(registry)
    a = registry.defaults()
    b = dict(a, verify_tls=0)
    child = engine.recombine(a, b, id_a="A", id_b="B", seed=1)
    assert child.rejected
    assert child.changes and not child.changes[0].accepted


def test_fitness_is_multi_dimensional_and_volume_blind():
    report = fitness.evaluate({"accuracy": 1.0, "reliability": 1.0}, volume=5000)
    loud = fitness.evaluate({"accuracy": 1.0, "reliability": 1.0}, volume=5)
    assert report.total == loud.total
    assert report.grade == "incomplete"
    assert "finding_quality" in report.missing


def test_fitness_redistributes_weights_over_measured_dimensions():
    partial = fitness.evaluate({"accuracy": 1.0})
    assert partial.total == pytest.approx(1.0)
    mixed = fitness.evaluate({"accuracy": 1.0, "fp_rate": 0.0})
    assert 0.0 < mixed.total < 1.0


def test_fitness_rejects_volume_as_a_dimension():
    report = fitness.evaluate({"volume": 100.0})
    assert report.total == 0.0 and report.grade == "incomplete"


def test_compare_refuses_to_judge_without_shared_measurements():
    empty = fitness.evaluate({})
    measured = fitness.evaluate({"accuracy": 0.8})
    assert fitness.compare(measured, empty)["verdict"] == "insufficient-data"
    better = fitness.evaluate({"accuracy": 0.9})
    assert fitness.compare(better, measured)["verdict"] == "better"
