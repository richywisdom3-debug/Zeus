"""Configuration validation, persistence and recovery."""
from __future__ import annotations

import json

import pytest

from zeus.config import Config


@pytest.fixture()
def config(tmp_path):
    return Config(tmp_path / "cfg")


def test_defaults_are_typed_and_complete(config):
    snapshot = config.snapshot()
    assert snapshot["ui"]["theme"] == "matrix"
    assert isinstance(snapshot["monitoring"]["interval_ms"], int)
    assert snapshot["security"]["auto_approve_level"] == "OFF"
    assert snapshot["ai"]["provider"] == "bitllm"
    assert snapshot["audio"]["master"] == pytest.approx(0.55)


def test_set_get_and_persist(config, tmp_path):
    config.set("ui.theme", "tron")
    assert config.get("ui.theme") == "tron"
    assert config.get("ui.missing", "fallback") == "fallback"

    reloaded = Config(tmp_path / "cfg")
    assert reloaded.get("ui.theme") == "tron"
    assert json.loads((tmp_path / "cfg" / "config.json").read_text("utf-8"))["ui"]["theme"] == "tron"


def test_validation_repairs_out_of_range_values(config):
    config.update({
        "ui": {"accent": "lime", "font_size": 99, "density": "enormous"},
        "audio": {"master": 4.5},
        "security": {"auto_approve_level": "SOMETIMES", "auto_approve_tiers": ["T1", "T9"]},
        "network": {"request_timeout": 0},
        "ai": {"provider": "unknown-service"},
    })
    assert config.get("ui.accent") == "#41CD91"
    assert config.get("ui.font_size") == 22
    assert config.get("ui.density") == "comfortable"
    assert config.get("audio.master") == 1.0
    assert config.get("security.auto_approve_level") == "OFF"
    assert config.get("security.auto_approve_tiers") == ["T0", "T1"]
    assert config.get("network.request_timeout") == 3
    assert config.get("ai.provider") == "bitllm"


def test_validation_returns_human_readable_issues(config):
    assert config.validate() == []
    config.data["ui"]["accent"] = "nope"
    assert any("accent" in issue for issue in config.validate())


def test_corrupt_file_falls_back_and_preserves_evidence(tmp_path):
    directory = tmp_path / "cfg"
    directory.mkdir()
    (directory / "config.json").write_text("{not json", encoding="utf-8")
    config = Config(directory)
    assert config.get("ui.theme") == "matrix"
    assert config.last_error
    assert list(directory.glob("config.invalid.*.json"))


def test_utf8_bom_is_accepted_and_settings_are_not_reset(tmp_path):
    """A Windows editor BOM must not wipe the operator's configuration."""
    directory = tmp_path / "cfg"
    directory.mkdir()
    payload = json.dumps({
        "ui": {"theme": "tron"},
        "security": {"operator_shell": True},
        "ai": {"bitllm_model": "junmo-k/GLM-5.3-Flash-FP4-Local-Piecrust-Abliterated-MLX"},
    })
    (directory / "config.json").write_bytes(b"\xef\xbb\xbf" + payload.encode("utf-8"))
    config = Config(directory)
    assert config.last_error == ""
    assert config.get("ui.theme") == "tron"
    assert config.get("security.operator_shell") is True
    assert config.get("ai.bitllm_model").startswith("junmo-k/")
    assert not list(directory.glob("config.invalid.*.json"))


def test_unknown_keys_survive_without_breaking_known_values(tmp_path):
    directory = tmp_path / "cfg"
    directory.mkdir()
    (directory / "config.json").write_text(
        json.dumps({"ui": {"theme": "blade", "invented": True}}), encoding="utf-8")
    config = Config(directory)
    assert config.get("ui.theme") == "blade"


def test_save_creates_backup_of_previous_file(config, tmp_path):
    config.set("ui.theme", "blade")
    config.set("ui.theme", "amber")
    backups = list((tmp_path / "cfg" / "backups").glob("config_*.json"))
    assert backups


def test_reset_restores_defaults(config):
    config.set("ui.theme", "mono")
    config.reset()
    assert config.get("ui.theme") == "matrix"


def test_update_accepts_dotted_paths(config):
    """A dotted key must be expanded, never stored as a literal dotted key."""
    config.update({"ui.theme": "blade", "audio.master": 0.25})
    assert config.get("ui.theme") == "blade"
    assert config.get("audio.master") == pytest.approx(0.25)
    assert "ui.theme" not in config.snapshot()["ui"]
    assert "ui.theme" not in config.snapshot()

    config.set("ui.theme", "matrix")
    config.update({"ui": {"theme": "dune"}})
    assert config.get("ui.theme") == "dune"
