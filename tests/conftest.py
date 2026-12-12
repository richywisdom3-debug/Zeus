"""Shared fixtures. Qt runs offscreen so GUI tests work without a display."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture()
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path / "data"))
    from zeus.config import Config
    from zeus.database import Database
    from zeus.security import ApprovalEngine

    config = Config(tmp_path / "data")
    db = Database(tmp_path / "data" / "zeus.db")
    approvals = ApprovalEngine(db, config)
    project = db.create_project("Test Engagement")
    db.update_scope(project["id"], ["10.10.0.0/16", "lab.example.test"],
                    ["10.10.9.9"])
    return {
        "root": tmp_path,
        "config": config,
        "db": db,
        "approvals": approvals,
        "project": project,
        "project_id": project["id"],
    }


@pytest.fixture(scope="session")
def qapp():
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture(scope="session")
def theme(qapp):
    from zeus.theme import PALETTES, Theme, Typography

    return Theme(palette=PALETTES["matrix"],
                 typography=Typography.discover(base_size=10))
