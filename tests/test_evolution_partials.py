"""DNA Evolution Engine components: genomes, capabilities, tuning, regression,
version lineage and system health, plus their specialized-agent wiring."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from zeus import specialized_agents as sa
from zeus.capabilities import CapabilityMappingEngine, CapabilityMappingError
from zeus.crypto_integrity import CryptoIntegrityMonitor
from zeus.crypto_report import CryptoReportEngine
from zeus.crypto_research import CryptoResearchAgent
from zeus.health import HealthMonitorError, SystemHealthMonitor
from zeus.key_intel import KeyIntelligenceManager
from zeus.module_genome import ModuleGenomeError, ModuleGenomeManager
from zeus.optimizer import AdaptiveOptimizationEngine, AdaptiveOptimizationError
from zeus.regression import RegressionError, RegressionTestingEngine
from zeus.version_genome import VersionGenomeError, VersionGenomeManager


def _package(root: Path) -> Path:
    package = root / "zeus"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    return package


def test_module_genome_sync_diff_and_dependencies(workspace, tmp_path):
    package = _package(tmp_path)
    (package / "alpha.py").write_text("import beta\n\n\ndef run():\n    return 1\n",
                                      encoding="utf-8")
    (package / "beta.py").write_text("VALUE = 2\n", encoding="utf-8")
    manager = ModuleGenomeManager(workspace["db"], root=tmp_path)
    first = manager.sync()
    assert sorted(first["added"]) == ["alpha", "beta"]
    assert first["unchanged"] == 0
    assert manager.diff()["clean"] is True
    alpha = manager.genome("alpha.py")
    assert alpha["version"] == "v1"
    assert alpha["genes"]["functions"] == 1
    assert "beta" in manager.dependencies("alpha")
    assert manager.dependencies("alpha", recursive=True) == ["beta"]
    with pytest.raises(ModuleGenomeError):
        manager.dependencies("missing")

    (package / "alpha.py").write_text("import beta\n\n\ndef run():\n    return 3\n",
                                      encoding="utf-8")
    (package / "beta.py").unlink()
    second = manager.sync()
    assert [item["module"] for item in second["changed"]] == ["alpha"]
    assert second["removed"] == ["beta"]
    assert manager.genome("alpha")["version"] == "v2"
    assert manager.genome("beta")["status"] == "missing"
    status = manager.status()
    assert status["modules"] == 2
    assert status["by_status"]["missing"] == 1
    assert manager.genomes("missing")[0]["module"] == "beta"
    assert manager.diff()["clean"] is True


def test_capability_mapping_define_validate_and_seed(workspace, tmp_path):
    package = _package(tmp_path)
    (package / "agents.py").write_text("", encoding="utf-8")
    (package / "security.py").write_text("", encoding="utf-8")
    engine = CapabilityMappingEngine(workspace["db"], root=tmp_path)
    record = engine.define("approval-gate", description="gate",
                           modules=["agents", "security"],
                           genes="approve, deny",
                           verification="verified", evidence="tests/test_security.py")
    assert record["status"] == "validated"
    assert record["score"] == 1.0
    assert record["genes"] == ["approve", "deny"]

    partial = engine.define("partial-cap", modules=["agents", "missing"])
    assert partial["score"] == 0.5
    assert partial["status"] == "partial"

    validated = engine.validate("partial-cap", evidence="manual evidence")
    assert validated["status"] == "mapped"
    assert validated["evidence"] == "manual evidence"
    assert engine.locate("security")[0]["name"] == "approval-gate"
    assert engine.map()["capabilities"]
    with pytest.raises(CapabilityMappingError):
        engine.define("")
    with pytest.raises(CapabilityMappingError):
        engine.validate("missing-cap")

    seeded = engine.seed_defaults(refresh=True)
    assert seeded["added"] >= 1
    assert seeded["total"] >= 2
    assert engine.status()["capabilities"] >= 2
    listing = engine.capabilities("validated")
    assert all(row["status"] == "validated" for row in listing)


def test_optimizer_analysis_apply_and_tunings(workspace):
    engine = AdaptiveOptimizationEngine(workspace["db"])
    result = engine.analyse({"dispatch_ms": 1.1, "p95_ms": 5.0,
                             "cpu_percent": 40.0, "pass_rate": 0.99},
                            subject="hot path")
    assert result["id"].startswith("opt_")
    assert result["score"] < 100.0
    assert any(item["metric"] == "p95_ms" for item in result["recommendations"])
    applied = engine.apply(result["id"], rationale="tighten tail")
    assert applied["count"] >= 1
    assert all(item["parameter"] for item in applied["applied"])
    tuned = engine.tune("dispatch_ms", 1.5, rationale="cap dispatch",
                        old_value=2.0)
    assert tuned["new_value"] == "1.5"
    assert engine.history()[0]["id"] == result["id"]
    assert engine.tunings()[0]["parameter"] == "dispatch_ms"
    status = engine.status()
    assert status["runs"] == 1
    assert status["tunings"] >= 1
    empty = engine.analyse({})
    assert empty["recommendations"][0]["parameter"] == "metrics"
    with pytest.raises(AdaptiveOptimizationError):
        engine.tune("", 1)
    with pytest.raises(AdaptiveOptimizationError):
        engine.apply("missing-run")


def test_regression_baselines_compare_and_suite_runs(workspace):
    engine = RegressionTestingEngine(workspace["db"])
    baseline = engine.set_baseline("dispatch", {"dispatch_ms": 1.0,
                                                "pass_rate": 0.90},
                                   revision="abc")
    assert baseline["baseline_id"] == "base_dispatch"
    assert engine.baseline("dispatch")["revision"] == "abc"
    assert len(engine.baselines()) == 1

    improved = engine.compare({"dispatch_ms": 0.8, "pass_rate": 1.0},
                              baseline_name="dispatch")
    assert improved["ok"] is True
    assert len(improved["improvements"]) == 2
    regressed = engine.compare({"dispatch_ms": 1.5, "pass_rate": 0.80},
                               baseline_name="dispatch")
    assert regressed["ok"] is False
    assert {item["metric"] for item in regressed["regressions"]} == {
        "dispatch_ms", "pass_rate"}
    assert engine.compare({"dispatch_ms": 1.0})["baseline_missing"] is True

    run = engine.run("dispatch", {"dispatch_ms": 0.9, "pass_rate": 0.99})
    assert run["passed"] is True
    failing = engine.run("dispatch", {"dispatch_ms": 2.0, "pass_rate": 0.99})
    assert failing["passed"] is False
    assert run["id"] != failing["id"]
    recorded = engine.record_suite("unit", 18, 20, 120.5)
    assert recorded["passed"] is True
    assert engine.regressions()[0]["id"] == failing["id"]
    status = engine.status()
    assert status["runs"] == 3
    assert status["regressed"] >= 1
    assert engine.history(limit=2)[0]["suite"] == "unit"
    with pytest.raises(RegressionError):
        engine.set_baseline("", {"dispatch_ms": 1.0})
    with pytest.raises(RegressionError):
        engine.set_baseline("empty", {"skip": object()})


def test_version_genome_snapshots_diff_lineage_and_rollback(workspace, tmp_path):
    package = _package(tmp_path)
    module_file = package / "module.py"
    module_file.write_text("VALUE = 1\n", encoding="utf-8")
    genomes = ModuleGenomeManager(workspace["db"], root=tmp_path)
    genomes.sync()
    capabilities = CapabilityMappingEngine(workspace["db"], root=tmp_path)
    capabilities.define("sample-cap", modules=["module"], verification="verified")
    manager = VersionGenomeManager(workspace["db"], root=tmp_path,
                                   module_manager=genomes,
                                   capability_engine=capabilities)
    first = manager.snapshot(label="initial", note="baseline")
    assert first["version"] == "v1"
    assert first["parent"] == ""
    assert "module" in first["modules"]
    assert manager.latest()["version"] == "v1"

    module_file.write_text("VALUE = 2\n", encoding="utf-8")
    genomes.sync()
    capabilities.define("extra-cap", modules=["module"])
    second = manager.snapshot(label="second")
    assert second["version"] == "v2"
    assert second["parent"] == "v1"
    diff = manager.diff("v1", "v2")
    assert diff["fingerprint_changed"] is True
    assert diff["modules"]["changed"] == ["module"]
    assert "extra-cap" in diff["capabilities"]["added"]
    lineage = manager.lineage()
    assert [row["version"] for row in lineage] == ["v1", "v2"]
    target = manager.rollback_target("v1")
    assert target["version"] == "v1"
    assert manager.versions()[0]["version"] == "v2"
    status = manager.status()
    assert status["versions"] == 2
    assert status["latest"] == "v2"
    with pytest.raises(VersionGenomeError):
        manager.snapshot(parent="v99")
    with pytest.raises(VersionGenomeError):
        manager.diff("v1", "v99")
    assert manager.get("v99") is None


def test_health_monitor_checks_errors_and_snapshots(workspace, tmp_path):
    package = _package(tmp_path)
    (package / "sample.py").write_text(
        "VALUE = 1\n\n\ndef add(a, b):\n    return a + b\n", encoding="utf-8")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_sample.py").write_text(
        "from zeus import sample\n", encoding="utf-8")
    modules = ModuleGenomeManager(workspace["db"], root=tmp_path)
    modules.sync()
    monitor = SystemHealthMonitor(workspace["db"], root=tmp_path)
    result = monitor.check_module("sample.py")
    assert result["status"] == "healthy"
    assert result["score"] == 100.0
    assert all(check["passed"] for check in result["checks"])
    assert monitor.check_all()[0]["module"] == "sample"

    recorded = monitor.record_error("sample", "boom")
    assert recorded["resolved"] == 0
    assert monitor.errors("sample", unresolved_only=True)
    assert monitor.check_module("sample")["unresolved_errors"] == 1
    assert monitor.resolve_error("sample") == 1
    assert monitor.check_module("sample")["score"] == 100.0

    report = monitor.snapshot()
    assert report["status"] == "healthy"
    assert report["modules"] == 1
    assert report["by_status"]["healthy"] == 1
    assert monitor.latest("sample")["status"] == "healthy"
    assert monitor.latest()
    assert monitor.history("sample")
    status = monitor.status()
    assert status["snapshots"] >= 1
    assert status["open_errors"] == 0
    missing = monitor.check_module("missing")
    assert missing["status"] == "unhealthy"
    with pytest.raises(HealthMonitorError):
        monitor.check_module("")
    with pytest.raises(HealthMonitorError):
        monitor.record_error("", "boom")


def test_specialized_agents_wire_all_partial_services(workspace, tmp_path):
    package = _package(tmp_path)
    (package / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_sample.py").write_text("zeus.sample\n", encoding="utf-8")
    db = workspace["db"]
    modules = ModuleGenomeManager(db, root=tmp_path)
    capabilities = CapabilityMappingEngine(db, root=tmp_path)
    capabilities.seed_defaults()
    optimizer = AdaptiveOptimizationEngine(db)
    regression = RegressionTestingEngine(db)
    versions = VersionGenomeManager(db, root=tmp_path,
                                    module_manager=modules,
                                    capability_engine=capabilities)
    health = SystemHealthMonitor(db, root=tmp_path)
    keys = KeyIntelligenceManager(db)
    integrity = CryptoIntegrityMonitor(db, root=tmp_path)
    research = CryptoResearchAgent(db)
    reporter = CryptoReportEngine(db, root=tmp_path, key_manager=keys,
                                  integrity=integrity)
    ctx = SimpleNamespace(
        db=db, project_id=workspace["project_id"], operator=lambda: "richy",
        key_intel=keys, crypto_integrity=integrity, crypto_research=research,
        crypto_report=reporter, module_genome=modules,
        capabilities=capabilities, optimizer=optimizer,
        regression=regression, version_genome=versions, health=health)
    manager = sa.build_manager(ctx)

    def call(agent, action, params=None):
        envelope = manager.dispatch(agent, action, params or {})
        assert envelope["ok"], (agent, action, envelope["error"])
        return envelope["result"]

    assert call("evolution", "genomes", {"op": "sync"})["scanned"] == 1
    assert call("evolution", "genomes", {"op": "list"})["genomes"]
    assert call("evolution", "capabilities", {"op": "list"})["capabilities"]
    analysed = call("evolution", "optimize", {"op": "analyse",
                                              "metrics": {"dispatch_ms": 0.9}})
    assert analysed["score"] <= 100.0
    snap = call("evolution", "versions", {"op": "snapshot", "label": "auto"})
    assert snap["version"] == "v1"
    assert call("evolution", "versions", {"op": "status"})["versions"] == 1
    assert call("qa", "regression", {"op": "status"})["runs"] == 0
    assert call("qa", "health", {"op": "module",
                                 "module": "sample"})["status"] == "healthy"

    assert call("cryptography", "keys", {"op": "register",
                                         "name": "agent-key"})["name"] == "agent-key"
    assert "keys" in call("cryptography", "keys", {"op": "inventory"})
    assert "clean" in call("cryptography", "integrity", {"op": "verify"})
    investigated = call("cryptography", "research",
                        {"op": "investigate", "text": "hello world"})
    assert investigated["status"] == "completed"
    rendered = call("cryptography", "report",
                    {"op": "render", "format": "md"})
    assert "Cryptographic Assessment" in rendered["content"]
