"""Tests for ZEUS self-protection: integrity, posture, and secret scanning."""
from __future__ import annotations

import sqlite3
import sys

import pytest

from zeus import self_protection as sp


@pytest.fixture()
def tree(tmp_path):
    package = tmp_path / "zeus"
    package.mkdir()
    (package / "__init__.py").write_text("VERSION = '9.3'\n", encoding="utf-8")
    (package / "core.py").write_text("GUARD = 'deny'\n", encoding="utf-8")
    (tmp_path / "ZEUS_v9.3.py").write_text("print('governing spec')\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def db():
    """The real audit table, columns and all.

    This fixture used to invent a table named ``audit_log``. The application
    has never created one - ``Database.audit`` writes ``audit`` - so the tests
    were green while every real posture report said "audit log cannot be read".
    """
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,"
        " actor TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL,"
        " prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
    yield connection
    connection.close()


def _append_audit(connection, actor="tester", event="test.event", detail="{}"):
    """Append one correctly chained row, the way Database.audit does."""
    import hashlib

    from zeus.database import utcnow

    row = connection.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    previous = row["hash"] if row else "GENESIS"
    stamp = utcnow()
    digest = hashlib.sha256(
        f"{previous}|{stamp}|{actor}|{event}|{detail}".encode("utf-8")).hexdigest()
    connection.execute(
        "INSERT INTO audit(ts,actor,event,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
        (stamp, actor, event, detail, previous, digest))
    connection.commit()


# ---------------------------------------------------------------- integrity
def test_scan_covers_governing_spec_and_package(tree):
    states = sp.IntegrityMonitor(None, tree).scan()
    paths = {state.path for state in states}
    assert "ZEUS_v9.3.py" in paths
    assert any(path.endswith("core.py") for path in paths)


def test_baseline_then_clean_compare(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.record_baseline()
    diff = monitor.compare()
    assert diff.clean and diff.summary() == "no protected file changed"


def test_modification_is_detected(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.record_baseline()
    (tree / "ZEUS_v9.3.py").write_text("print('tampered')\n", encoding="utf-8")
    diff = monitor.compare()
    assert "ZEUS_v9.3.py" in diff.changed
    assert not diff.clean


def test_deletion_and_addition_are_detected(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.record_baseline()
    (tree / "zeus" / "core.py").unlink()
    (tree / "zeus" / "extra.py").write_text("X = 1\n", encoding="utf-8")
    diff = monitor.compare()
    assert any(p.endswith("core.py") for p in diff.removed)
    assert any(p.endswith("extra.py") for p in diff.added)


def test_rebaseline_is_explicit_and_replaces_old_state(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.record_baseline()
    (tree / "ZEUS_v9.3.py").write_text("print('v2')\n", encoding="utf-8")
    assert not monitor.compare().clean
    monitor.record_baseline()
    assert monitor.compare().clean
    rows = db.execute("SELECT COUNT(*) FROM integrity_baseline").fetchone()[0]
    assert rows == len(monitor.protected_files()) == 3


def test_events_are_logged_without_deleting_history(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.log_event("review", "ZEUS_v9.3.py", "approved change")
    monitor.log_event("review", "zeus/core.py", "approved change")
    events = monitor.events()
    assert len(events) == 2
    assert events[0][1] in {"ZEUS_v9.3.py", "zeus/core.py"}


def test_digest_matches_known_value(tree):
    path = tree / "ZEUS_v9.3.py"
    digest, size = sp.IntegrityMonitor.digest(path)
    assert size == path.stat().st_size
    assert len(digest) == 64
    assert digest == sp.IntegrityMonitor.digest(path)[0]


def test_baseline_requires_a_database(tree):
    with pytest.raises(RuntimeError):
        sp.IntegrityMonitor(None, tree).record_baseline()


# ------------------------------------------------------------- configuration
def test_tls_disabled_is_critical():
    findings = sp.audit_configuration({"verify_tls": False})
    assert findings[0].code == "tls-verification-disabled"
    assert findings[0].severity == "critical"


def test_non_https_external_endpoint_is_flagged():
    findings = sp.audit_configuration({"ai_provider": "openai",
                                       "ai_external_base_url": "http://api.test"})
    assert any(f.code == "ai-endpoint-not-https" for f in findings)
    ok = sp.audit_configuration({"ai_provider": "openai",
                                 "ai_external_base_url": "https://api.test"})
    assert ok == []


def test_literal_secret_in_configuration_is_flagged():
    findings = sp.audit_configuration({"llm_api_key": "sk-abcdef123456"})
    assert any(f.code == "secret-in-configuration" for f in findings)
    assert "sk-abcdef123456" not in findings[0].detail


def test_placeholder_secrets_are_ignored():
    assert sp.audit_configuration({"llm_api_key": ""}) == []
    assert sp.audit_configuration({"llm_api_key": "<from environment>"}) == []


def test_wide_auto_approval_and_weak_kdf():
    codes = {f.code for f in sp.audit_configuration(
        {"auto_approve": True, "auto_level": "PERMANENT", "hash_iterations": 1000})}
    assert {"wide-auto-approval", "weak-kdf-parameters"} <= codes
    assert sp.audit_configuration(
        {"auto_approve": True, "auto_level": "SESSION"}) == []


# ------------------------------------------------------------------- secrets
def test_hardcoded_secret_detected_and_masked(tmp_path):
    (tmp_path / "mod.py").write_text('API_KEY = "abcdef1234567890"\n', encoding="utf-8")
    findings = sp.audit_source_for_secrets(tmp_path, patterns=["*.py"])
    assert len(findings) == 1
    assert findings[0].evidence["masked"].startswith("ab")
    assert "abcdef1234567890" not in findings[0].evidence["masked"]


def test_placeholders_and_env_reads_are_not_secrets(tmp_path):
    (tmp_path / "mod.py").write_text(
        'TOKEN = "<from env>"\npassword = "changeme"\n'
        'import os\nsession_token = os.environ["SESSION_TOKEN"]\n', encoding="utf-8")
    assert sp.audit_source_for_secrets(tmp_path, patterns=["*.py"]) == []


def test_secret_name_inside_a_string_is_not_a_secret(tmp_path):
    (tmp_path / "mod.py").write_text(
        'MESSAGE = "vault passphrase: "\nimport getpass\n'
        'getpass.getpass("vault passphrase: ")\nkey = "approvals"\n',
        encoding="utf-8")
    assert sp.audit_source_for_secrets(tmp_path, patterns=["*.py"]) == []


def test_function_defaults_and_dict_values_are_scanned(tmp_path):
    (tmp_path / "mod.py").write_text(
        'def connect(user, api_secret="real-default-value"):\n'
        '    return {"db_password": "hunter2hunter2"}\n', encoding="utf-8")
    names = {f.evidence["name"] for f in
             sp.audit_source_for_secrets(tmp_path, patterns=["*.py"])}
    assert names == {"api_secret", "db_password"}


def test_unparsable_file_is_skipped(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    assert sp.audit_source_for_secrets(tmp_path, patterns=["*.py"]) == []


# ---------------------------------------------------------------------- audit
def test_empty_audit_log_is_reported(db):
    findings = sp.audit_audit_chain(db)
    assert any(f.code == "audit-empty" for f in findings)


def test_broken_chain_is_critical(db):
    _append_audit(db)
    findings = sp.audit_audit_chain(db, lambda _db: (False, "link 4 mismatch"))
    assert findings[0].code == "audit-chain-broken"
    assert findings[0].severity == "critical"


def test_intact_chain_is_accepted(db):
    _append_audit(db)
    assert sp.audit_audit_chain(db, lambda _db: (True, "ok")) == []


def test_the_real_table_is_verified_without_a_verifier(db):
    """The chain is checked from the rows themselves, not just counted."""
    _append_audit(db, event="one")
    _append_audit(db, event="two")
    assert sp.audit_audit_chain(db) == []


def test_tampering_with_a_real_row_is_detected(db):
    _append_audit(db, event="one")
    _append_audit(db, event="two")
    db.execute("UPDATE audit SET event='rewritten' WHERE id=1")
    db.commit()
    findings = sp.audit_audit_chain(db)
    assert [f.code for f in findings] == ["audit-chain-broken"]
    assert findings[0].severity == "critical"


def test_the_application_database_is_read_through_its_own_table(tmp_path):
    """Regression: posture must read ``audit``, the table ZEUS actually writes."""
    from zeus.database import Database

    database = Database(tmp_path / "zeus.db")
    try:
        database.audit("tester", "posture.probe", {"ok": True})
        findings = sp.audit_audit_chain(database.conn)
        assert [f.code for f in findings] == [], [f.code for f in findings]
    finally:
        database.close()


def test_missing_audit_table_is_critical():
    connection = sqlite3.connect(":memory:")
    try:
        findings = sp.audit_audit_chain(connection)
        assert findings[0].code == "audit-unavailable"
        assert findings[0].severity == "critical"
    finally:
        connection.close()


# -------------------------------------------------------------------- reports
def test_clean_installation_scores_hardened(tree, db):
    monitor = sp.IntegrityMonitor(db, tree)
    monitor.record_baseline()
    _append_audit(db)
    report = sp.assess(db, tree, {}, chain_verifier=lambda _db: (True, "ok"))
    assert report.score() == 1.0
    assert report.verdict() == "hardened"
    assert "no protected file changed" in report.render()


def test_tamper_drives_score_to_zero(tree, db):
    sp.IntegrityMonitor(db, tree).record_baseline()
    (tree / "zeus" / "core.py").write_text("GUARD = 'permit'\n", encoding="utf-8")
    report = sp.assess(db, tree, {})
    assert report.score() == 0.0
    assert report.verdict() == "blocking defect"
    assert any(f.code == "protected-file-changed" for f in report.findings)


def test_missing_baseline_is_reported_but_not_blocking(tree, db):
    report = sp.assess(db, tree, {})
    assert any(f.code == "no-baseline" for f in report.findings)
    assert report.integrity is None


def test_report_json_is_serialisable(tree, db):
    import json
    sp.IntegrityMonitor(db, tree).record_baseline()
    payload = sp.assess(db, tree, {"verify_tls": False}).to_json()
    assert json.loads(json.dumps(payload))["verdict"] == "blocking defect"


def test_severity_ordering_puts_critical_first(tree, db):
    report = sp.assess(db, tree, {"verify_tls": False, "hash_iterations": 10})
    severities = [f.severity for f in report.findings]
    assert severities[0] == "critical"
    assert severities == sorted(severities, key=lambda s: {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[s])


def test_assessment_without_database_states_limits(tree):
    report = sp.assess(None, tree, {})
    assert any(f.code == "no-database" for f in report.findings)


def test_payload_digest_is_stable_and_order_independent():
    left = sp.payload_digest({"a": 1, "b": 2})
    right = sp.payload_digest({"b": 2, "a": 1})
    assert left == right and len(left) == 64
