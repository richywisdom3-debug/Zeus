"""Evolutionary memory survives restarts and keeps its lineage intact."""
from __future__ import annotations

import sqlite3

from zeus.database import SCHEMA_VERSION, Database
from zeus.genome import GeneRegistry
from zeus.evolution_lab import EvolutionLab

ENGINE_SCHEMA = {"verify_tls": (0, 1, 1, "int"), "jitter": (0, 1, 1, "int"),
                 "task_workers": (4, 64, 1, "int")}
ENGINE_DEFAULTS = {"verify_tls": 0, "jitter": 1, "task_workers": 16}

EVOLUTION_TABLES = {
    "evolution_genomes", "evolution_runs", "evolution_mutations",
    "evolution_champions", "evolution_rollbacks", "crypto_experiments",
}


def _lab(db: Database) -> EvolutionLab:
    return EvolutionLab(GeneRegistry(ENGINE_SCHEMA, ENGINE_DEFAULTS), db)


def test_schema_version_is_current(tmp_path):
    db = Database(tmp_path / "zeus.db")
    row = db.query_one("SELECT value FROM meta WHERE key='schema_version'")
    assert int(row["value"]) == SCHEMA_VERSION >= 2


def test_new_tables_exist_on_a_fresh_database(tmp_path):
    db = Database(tmp_path / "zeus.db")
    names = {row[0] for row in db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert EVOLUTION_TABLES <= names


def test_memory_is_readable_after_reopen(tmp_path):
    path = tmp_path / "zeus.db"
    db = Database(path)
    lab = _lab(db)
    record = lab.seed_baseline()
    lab.evaluate(record["uid"])
    candidate = lab.propose(seed=5, rate=0.3)
    lab.evaluate(candidate["uid"])
    before = len(db.genomes(limit=100))
    db.conn.close()

    again = Database(path)
    assert again.current_champion()["genome_uid"] == record["uid"]
    assert len(again.genomes(limit=100)) == before
    assert again.genome(candidate["uid"])["genes"]
    assert again.mutations(candidate["uid"])
    assert again.evolution_runs(candidate["uid"])
    again.conn.close()


def test_existing_tables_are_untouched(tmp_path):
    """The overlay must not touch the engine's tables.

    ``genomes``/``metrics``/``journal`` belong to ``ZEUS_v9.3.py`` and are left
    alone: the overlay owns the ``evolution_*`` and ``crypto_experiments``
    tables instead of reusing names it does not control.
    """
    db = Database(tmp_path / "zeus.db")
    names = {row[0] for row in db.conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert not ({"genomes", "metrics", "journal"} & names)
    assert EVOLUTION_TABLES <= names


def test_wal_mode_and_audit_chain_survive(tmp_path):
    path = tmp_path / "zeus.db"
    db = Database(path)
    # Creating a database legitimately writes one bootstrap audit record.
    before = db.verify_audit()[1]
    db.audit("test", "evolution.proposed", {"uid": "G-1"})
    ok, count = db.verify_audit()
    assert ok and count == before + 1
    mode = db.query_one("PRAGMA journal_mode")
    assert "wal" in str(list(mode.values())[0]).lower()
    db.conn.close()
    reopened = Database(path)
    assert reopened.verify_audit() == (True, count)
    reopened.conn.close()


def test_migrations_are_idempotent(tmp_path):
    path = tmp_path / "zeus.db"
    Database(path).conn.close()
    Database(path).conn.close()
    raw = sqlite3.connect(path)
    names = {row[0] for row in raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    raw.close()
    assert EVOLUTION_TABLES <= names
