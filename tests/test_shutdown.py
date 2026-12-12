"""Resource lifecycle: ZEUS must release its files when it shuts down.

A database held open is not visible from the UI — the window closes and the
process exits, so nothing looks wrong. What breaks is everything downstream: a
temporary data directory cannot be removed, a profile cannot be moved or backed
up while running, and a restart contends for the same WAL files. These tests pin
the behaviour so it cannot regress silently.
"""
from __future__ import annotations

import gc
import logging
import shutil
import sqlite3

import pytest

from zeus.app import shutdown
from zeus.database import Database


@pytest.fixture()
def data_dir(tmp_path):
    root = tmp_path / "profile"
    root.mkdir()
    return root


# ------------------------------------------------------------------- Database
def test_close_releases_the_database_files(data_dir):
    db = Database(data_dir / "zeus.db")
    db.create_project("Close Test")
    assert db.closed is False
    db.close()
    assert db.closed is True
    # The whole directory, including the -wal and -shm sidecars, can go.
    del db
    gc.collect()
    shutil.rmtree(data_dir)
    assert not data_dir.exists()


def test_close_is_idempotent(data_dir):
    db = Database(data_dir / "zeus.db")
    db.close()
    db.close()          # must not raise
    assert db.closed is True


def test_close_records_a_commit_failure_instead_of_hiding_it(data_dir):
    db = Database(data_dir / "zeus.db")
    db.close()
    # Closing an already-closed connection cannot commit; the close still runs,
    # and the reason is recorded rather than silently swallowed.
    db.close()
    assert "ProgrammingError" in db.close_error
    assert db.closed is True


def test_using_a_closed_database_says_so(data_dir):
    db = Database(data_dir / "zeus.db")
    db.close()
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        db.query("SELECT 1")


def test_close_persists_committed_work(data_dir):
    first = Database(data_dir / "zeus.db")
    project = first.create_project("Persisted")
    first.close()
    second = Database(data_dir / "zeus.db")
    try:
        names = [row["name"] for row in second.projects()]
        assert "Persisted" in names
        assert second.project(project["id"])["name"] == "Persisted"
    finally:
        second.close()


# -------------------------------------------------------------------- shutdown
def test_shutdown_closes_context_resources(workspace):
    ctx = _context(workspace)
    assert ctx.db.closed is False
    shutdown(ctx)
    assert ctx.db.closed is True
    assert ctx.engine._closed is True


def test_shutdown_is_safe_without_a_context_and_twice(workspace):
    ctx = _context(workspace)
    shutdown(ctx)
    shutdown(ctx)      # second call must not raise
    shutdown(None)     # no context at all


def test_shutdown_releases_file_handlers(workspace, tmp_path):
    log_path = tmp_path / "handler-test.log"
    logger = logging.getLogger("zeus")
    handler = logging.FileHandler(log_path, encoding="utf-8")
    logger.addHandler(handler)
    ctx = _context(workspace)
    shutdown(ctx)
    assert handler not in logger.handlers
    assert handler.stream is None or handler.stream.closed


def test_shutdown_survives_a_resource_that_raises(workspace):
    class Hostile:
        def close(self):
            raise RuntimeError("deliberate failure")

    ctx = _context(workspace)
    ctx.approvals = Hostile()      # shutdown must not propagate this
    shutdown(ctx)
    assert ctx.db.closed is True


def _context(workspace):
    """A minimal context carrying the resources shutdown must release."""
    from types import SimpleNamespace

    from zeus.engine_service import EngineService

    root = workspace["root"] / "engine"
    engine = EngineService(root, root / "engine.db")
    return SimpleNamespace(db=workspace["db"], engine=engine,
                           store=None, approvals=workspace["approvals"],
                           secrets=None)
