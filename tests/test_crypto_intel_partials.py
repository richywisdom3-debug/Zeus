"""Cryptographic intelligence components: keys, integrity, research, reports."""
from __future__ import annotations

import json

import pytest

from zeus.crypto_integrity import CryptoIntegrityMonitor
from zeus.crypto_lab import CryptoLab
from zeus.crypto_report import CryptoReportEngine, CryptoReportError
from zeus.crypto_research import CryptoResearchAgent, CryptoResearchError
from zeus.key_intel import KeyIntelligenceError, KeyIntelligenceManager


def test_key_intelligence_lifecycle(workspace):
    db = workspace["db"]
    manager = KeyIntelligenceManager(db)
    record = manager.register(
        "tls-primary", algorithm="ecdsa-p256", purpose="server key",
        expires="2020-01-01T00:00:00+00:00",
        policy={"max_uses": 2, "rotation_days": 30})
    assert record["name"] == "tls-primary"
    assert manager.get(record["id"])["fingerprint"]
    with pytest.raises(KeyIntelligenceError):
        manager.register("tls-primary")

    policy = manager.set_policy("tls-primary", {"max_uses": 2})
    assert policy["policy"]["max_uses"] == 2
    used = manager.record_use("tls-primary", 2)
    assert used["usage_count"] == 2
    assert used["status"] == "rotation-required"

    rotated = manager.rotate("tls-primary", fingerprint="abcd1234")
    assert rotated["fingerprint"] == "abcd1234"
    assert rotated["usage_count"] == 0
    assert rotated["status"] == "active"

    expired = manager.expire_due(now="2030-01-01T00:00:00+00:00")
    assert "tls-primary" in expired
    inventory = manager.inventory()
    assert inventory["total"] == 1
    assert inventory["by_algorithm"]["ecdsa-p256"] == 1
    status = manager.status()
    assert status["keys"] == 1
    with pytest.raises(KeyIntelligenceError):
        manager.rotate("missing")
    with pytest.raises(KeyIntelligenceError):
        manager.record_use("missing")
    with pytest.raises(KeyIntelligenceError):
        manager.set_policy("missing", {})


def test_key_intelligence_syncs_secret_store(workspace):
    class Store:
        mode = "encrypted"

        def get(self, name):
            return "secret-value" if name == "api-key" else ""

        def keys(self):
            return ["api-key", "ssh-key"]

    manager = KeyIntelligenceManager(workspace["db"], secret_store=Store())
    result = manager.sync_from_store()
    assert sorted(result["added"]) == ["api-key", "ssh-key"]
    assert result["store_mode"] == "encrypted"
    assert len(manager.get("api-key")["fingerprint"]) == 32
    assert manager.sync_from_store()["added"] == []
    with pytest.raises(KeyIntelligenceError):
        KeyIntelligenceManager(workspace["db"]).sync_from_store()


def test_integrity_monitor_detects_change_missing_and_added(workspace, tmp_path):
    root = tmp_path / "integrity-root"
    (root / "zeus").mkdir(parents=True)
    (root / "vault").mkdir(parents=True)
    source = root / "zeus" / "crypto_engine.py"
    source.write_text("VALUE = 1\n", encoding="utf-8")
    keyfile = root / "vault" / "id_test.pem"
    keyfile.write_text("KEY\n", encoding="utf-8")

    monitor = CryptoIntegrityMonitor(workspace["db"], root=root)
    base = monitor.baseline()
    assert base["artifacts"] == 2
    clean = monitor.verify()
    assert clean["clean"] is True
    assert clean["unchanged"] == 2

    source.write_text("VALUE = 2\n", encoding="utf-8")
    changed = monitor.verify()
    assert changed["clean"] is False
    assert [item["path"] for item in changed["changed"]] == ["zeus/crypto_engine.py"]

    keyfile.unlink()
    missing = monitor.verify()
    assert missing["clean"] is False
    assert missing["missing"] == ["vault/id_test.pem"]

    added_file = root / "vault" / "new.crt"
    added_file.write_text("CERT\n", encoding="utf-8")
    monitor.baseline()
    assert monitor.verify()["clean"] is True
    (root / "vault" / "extra.key").write_text("EXTRA\n", encoding="utf-8")
    added = monitor.verify()
    assert [item["path"] for item in added["added"]] == ["vault/extra.key"]
    assert monitor.status()["artifacts"] >= 2

    subset = monitor.verify(paths=["zeus/crypto_engine.py"])
    assert subset["clean"] is True


def test_crypto_research_investigates_and_tracks_status(workspace):
    db = workspace["db"]
    lab = CryptoLab(db, audit=lambda e, d: db.audit("test", e, d))
    agent = CryptoResearchAgent(db, lab=lab)
    result = agent.investigate("hello world", title="Sample material")
    assert result["id"].startswith("CR-")
    assert result["subject"] == "Sample material"
    assert result["status"] == "completed"
    assert "statistics" in result
    records = agent.history()
    assert records and records[0]["id"] == result["id"]
    status = agent.status()
    assert status["research"] == 1
    assert "pqc_available" in status
    pqc = agent.pqc_status()
    assert "backend" in pqc
    with pytest.raises(CryptoResearchError):
        agent.investigate("   ")


def test_crypto_report_engine_renders_and_generates(workspace, tmp_path):
    db = workspace["db"]
    keys = KeyIntelligenceManager(db)
    keys.register("report-key", algorithm="rsa-2048", purpose="test")
    engine = CryptoReportEngine(db, root=tmp_path)
    data = engine.collect(workspace["project_id"])
    assert data["summary"]["keys"] == 1
    markdown = engine.render("md", data=data)
    assert "# ZEUS Cryptographic Assessment" in markdown
    assert "report-key" in markdown
    html = engine.render("html", data=data)
    assert "<html" in html and "report-key" in html
    payload = json.loads(engine.render("json", data=data))
    assert payload["summary"]["keys"] == 1

    generated = engine.generate("md", output_dir=tmp_path / "reports",
                                report_id="crypto-test")
    assert generated.is_file()
    assert "report-key" in generated.read_text(encoding="utf-8")
    status = engine.status()
    assert status["keys"]["keys"] == 1
    with pytest.raises(CryptoReportError):
        engine.render("docx", data=data)
