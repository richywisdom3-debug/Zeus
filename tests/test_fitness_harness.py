"""Genome → agent coupling: mapping, real measurement, scoring, history."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from zeus.fitness_harness import (
    GENES_TO_RUNTIME, FitnessHarness, RunRecord, environment_fingerprint,
)
from zeus.genome import GeneRegistry


def _registry() -> GeneRegistry:
    return GeneRegistry({"scan_timeout": (0.1, 5.0, 0.05, "float"),
                         "rate_rps": (10, 500, 10, "int"),
                         "retries": (0, 5, 1, "int"),
                         "verify_tls": (0, 1, 1, "int"),
                         "jitter": (0, 1, 1, "int")},
                        {"scan_timeout": 0.55, "rate_rps": 120, "retries": 2,
                         "verify_tls": 0, "jitter": 1})


def _harness(runs: list[RunRecord] | None = None, **kwargs) -> FitnessHarness:
    queue = list(runs or [])

    def runner(task: str) -> RunRecord:
        if queue:
            return queue.pop(0)
        return RunRecord(task=task, status="done", ok=True, elapsed=1.0, output_len=10)

    return FitnessHarness(_registry(), runner=runner, **kwargs)


# ---------------------------------------------------------------- mapping
def test_mapping_reports_only_genes_with_a_runtime_destination():
    genes = _registry().defaults()
    harness = _harness()
    mapped = {m.gene for m in harness.mapping(genes)}
    assert mapped == set(genes) & set(GENES_TO_RUNTIME)
    assert "scan_timeout" in mapped


def test_unmapped_genes_are_reported_not_silently_dropped():
    genes = dict(_registry().defaults(), invented_gene=1.0)
    unmapped = _harness().unmapped(genes)
    assert "invented_gene" in unmapped
    assert "scan_timeout" not in unmapped


def test_apply_writes_through_and_reports_failures():
    written: dict[str, float] = {}

    def setter(name, value):
        if name == "retries":
            raise RuntimeError("read-only")
        written[name] = value

    harness = _harness(zset=setter)
    applied = harness.apply({"scan_timeout": 1.0, "retries": 3})
    assert applied == ["scan_timeout"]
    assert written == {"scan_timeout": 1.0}


# ------------------------------------------------------------- measurement
def test_no_runs_means_no_measurements():
    assert _harness().measure([]) == []


def test_reliability_is_computed_from_observations():
    runs = [RunRecord("a", "done", True, 1.0), RunRecord("b", "fail", False, 2.0),
            RunRecord("c", "done", True, 3.0), RunRecord("d", "skip", False, 0.0)]
    found = {m.name: m for m in _harness().measure(runs)}
    assert found["reliability"].value == pytest.approx(2 / 3)
    assert found["reliability"].detail["completed"] == 3
    # A skipped task is not counted either way.
    assert found["reliability"].samples == 3


def test_efficiency_without_reference_is_labelled_self_relative():
    runs = [RunRecord("a", "done", True, 1.0), RunRecord("b", "done", True, 2.0)]
    found = {m.name: m for m in _harness().measure(runs)}
    assert found["efficiency"].detail["comparability"] == "self-relative"


def test_efficiency_against_a_reference_is_absolute():
    runs = [RunRecord("a", "done", True, 2.0), RunRecord("b", "done", True, 2.0)]
    found = {m.name: m for m in _harness().measure(runs, reference_seconds=1.0)}
    assert found["efficiency"].value == pytest.approx(0.5)
    assert found["efficiency"].detail["basis"] == "plan wall time vs reference plan"


def test_accuracy_needs_a_verdict_and_fp_rate_is_never_invented():
    plain = [RunRecord("a", "done", True, 1.0)]
    names = {m.name for m in _harness().measure(plain)}
    assert "accuracy" not in names and "fp_rate" not in names
    judged = [RunRecord("a", "hit", True, 1.0), RunRecord("b", "fail", False, 1.0)]
    found = {m.name: m for m in _harness().measure(judged)}
    assert found["accuracy"].value == pytest.approx(0.5)
    assert "fp_rate" not in found


# -------------------------------------------------------------- experiment
def test_experiment_is_reproducible_for_a_fixed_seed():
    genes = _registry().defaults()
    a = _harness().run_experiment("G-1", genes, ["t1", "t2"], seed=99)
    b = _harness().run_experiment("G-1", genes, ["t1", "t2"], seed=99)
    assert a.reproduce() == b.reproduce()
    assert a.as_dict()["plan"] == b.as_dict()["plan"]
    assert a.fingerprint == b.fingerprint == environment_fingerprint()


def test_experiment_scores_only_measured_dimensions():
    exp = _harness().run_experiment("G-1", _registry().defaults(), ["t"], seed=1)
    assert set(exp.report.measured) == {"reliability", "efficiency"}
    assert "accuracy" in exp.report.missing
    assert exp.report.grade == "incomplete"


def test_runner_exception_is_recorded_as_a_failure_not_a_crash():
    def runner(task: str) -> RunRecord:
        raise OSError("executor unavailable")

    exp = FitnessHarness(_registry(), runner=runner).run_experiment(
        "G-1", _registry().defaults(), ["t"], seed=1)
    assert exp.runs[0].ok is False and "unavailable" in exp.runs[0].error
    assert exp.report.total < 1.0


def test_comparison_refuses_to_rank_different_plans():
    genes = _registry().defaults()
    a = _harness().run_experiment("G-1", genes, ["t1", "t2"], seed=1)
    b = _harness().run_experiment("G-2", genes, ["t3"], seed=1)
    result = _harness().compare(a, b)
    assert result["verdict"] == "not-comparable"
    assert result["same_plan"] is False


def test_comparison_of_the_same_plan_is_decided_by_its_deltas():
    genes = _registry().defaults()
    fast = [RunRecord("a", "done", True, 0.5), RunRecord("b", "done", True, 0.5)]
    slow = [RunRecord("a", "done", True, 5.0), RunRecord("b", "done", True, 5.0)]
    a = _harness(fast).run_experiment("G-1", genes, ["t1", "t2"], seed=1,
                                      reference_seconds=0.5)
    b = _harness(slow).run_experiment("G-2", genes, ["t1", "t2"], seed=1,
                                      reference_seconds=0.5)
    result = _harness().compare(a, b)
    assert result["verdict"] == "better"
    assert result["deltas"]["efficiency"] > 0


# --------------------------------------------------------- live integration
@pytest.fixture()
def service(tmp_path):
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data", tmp_path / "data" / "zeus.db")
    try:
        yield svc
    finally:
        svc.close()


def test_genes_reach_the_live_engine(service):
    registry = GeneRegistry(dict(service.engine.GENOME_SCHEMA),
                            dict(service.engine.DEFAULT_GENOME))
    harness = service.fitness_harness(registry)
    harness.apply({"scan_timeout": 1.5, "rate_rps": 210, "retries": 0,
                   "timeout_scale": 1.5})
    assert service.scan_timeout == 1.5
    assert service.gene_value("rate_rps") == 210
    assert service.executor.retries == 0
    assert service.executor.scale == 1.5


def test_engine_owned_genes_land_in_the_engine_genome(service):
    registry = GeneRegistry(dict(service.engine.GENOME_SCHEMA),
                            dict(service.engine.DEFAULT_GENOME))
    service.fitness_harness(registry).apply({"crawl_depth": 3})
    assert service.genome.get("crawl_depth") == 3


def test_security_genes_cannot_be_disabled_through_the_harness(service):
    registry = GeneRegistry(dict(service.engine.GENOME_SCHEMA),
                            dict(service.engine.DEFAULT_GENOME))
    harness = service.fitness_harness(registry)
    with pytest.raises(ValueError):
        service.set_gene("verify_tls", 0)
    with pytest.raises(ValueError):
        service.set_gene("jitter", 0)
    assert harness.apply({"verify_tls": 0}) == []


def test_real_experiment_executes_tasks_and_keeps_history(service):
    registry = GeneRegistry(dict(service.engine.GENOME_SCHEMA),
                            dict(service.engine.DEFAULT_GENOME))
    genes = registry.defaults()
    genes.update({"rate_rps": 480, "retries": 0})
    exp = service.fitness_harness(registry).run_experiment(
        "G-live", genes, ["probe-1", "probe-2"], seed=7)
    assert [r.task for r in exp.runs] == ["probe-1", "probe-2"]
    assert all(r.status not in ("", None) for r in exp.runs)
    assert exp.report.total > 0
    topics = [topic for topic, _payload in service.drain(80)]
    assert "runtime.audit" in topics
    payload = json.dumps(exp.as_dict())
    assert "measurements" in payload and "fingerprint" in payload


def test_scan_defaults_to_the_genome_timeout(service):
    service.set_gene("scan_timeout", 0.3)
    captured: dict[str, float] = {}

    def fake_scan_ports(host, timeout=0.55, progress=None):
        captured["timeout"] = timeout
        return []

    service.scan_ports = fake_scan_ports
    service._scan("127.0.0.1", None, None)
    assert captured["timeout"] == 0.3
