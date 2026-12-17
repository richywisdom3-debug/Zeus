"""SQLite persistence, schema migrations and a tamper-evident audit chain."""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS projects(
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT DEFAULT '',
    scope_mode TEXT NOT NULL DEFAULT 'allowlist',
    allow_json TEXT NOT NULL DEFAULT '[]', deny_json TEXT NOT NULL DEFAULT '[]',
    created TEXT NOT NULL, updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS assets(
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, value TEXT NOT NULL,
    kind TEXT DEFAULT 'host', label TEXT DEFAULT '', lat REAL, lon REAL,
    status TEXT DEFAULT 'registered', created TEXT NOT NULL,
    UNIQUE(project_id, value));

CREATE TABLE IF NOT EXISTS operations(
    id TEXT PRIMARY KEY, project_id TEXT, target TEXT NOT NULL, mode TEXT NOT NULL,
    status TEXT NOT NULL, started TEXT NOT NULL, finished TEXT,
    plan TEXT DEFAULT '', result_json TEXT DEFAULT '{}',
    requested_by TEXT DEFAULT 'operator');

CREATE TABLE IF NOT EXISTS findings(
    id TEXT PRIMARY KEY, operation_id TEXT, project_id TEXT, asset TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
    confidence REAL NOT NULL DEFAULT 0.0, description TEXT DEFAULT '',
    evidence TEXT DEFAULT '', remediation TEXT DEFAULT '',
    verification TEXT DEFAULT 'unverified', ts TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS evidence(
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT, path TEXT NOT NULL,
    sha256 TEXT NOT NULL, description TEXT DEFAULT '', ts TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS reports(
    id TEXT PRIMARY KEY, project_id TEXT, title TEXT NOT NULL, report_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DRAFT', author TEXT NOT NULL, reviewer TEXT DEFAULT '',
    content_json TEXT NOT NULL DEFAULT '{}', version INTEGER NOT NULL DEFAULT 1,
    created TEXT NOT NULL, updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS approvals(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, requester TEXT NOT NULL,
    category TEXT NOT NULL, action TEXT NOT NULL, target TEXT DEFAULT '',
    scope TEXT DEFAULT '', tier TEXT NOT NULL, classification TEXT NOT NULL,
    reason TEXT DEFAULT '', evidence TEXT DEFAULT '', rollback TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING', decision TEXT DEFAULT '',
    reviewer TEXT DEFAULT '', decided TEXT DEFAULT '', comments TEXT DEFAULT '',
    expires TEXT DEFAULT '', auto INTEGER NOT NULL DEFAULT 0,
    project_id TEXT DEFAULT '', campaign_id TEXT DEFAULT '',
    execution_status TEXT DEFAULT '', execution_detail TEXT DEFAULT '');

CREATE TABLE IF NOT EXISTS approval_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, approval_id TEXT NOT NULL, ts TEXT NOT NULL,
    decision TEXT NOT NULL, reviewer TEXT NOT NULL, comments TEXT DEFAULT '',
    remembered TEXT DEFAULT '');

CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
    event TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS indicators(
    id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL,
    source TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'medium',
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, notes TEXT DEFAULT '',
    created TEXT NOT NULL, UNIQUE(type, value, source));

CREATE TABLE IF NOT EXISTS investigations(
    id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT DEFAULT 'open',
    description TEXT DEFAULT '', project_id TEXT, created TEXT NOT NULL,
    updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS tasks(
    id TEXT PRIMARY KEY, project_id TEXT, title TEXT NOT NULL, status TEXT DEFAULT 'queued',
    agent TEXT DEFAULT 'operator', detail TEXT DEFAULT '', created TEXT NOT NULL,
    updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS agents(
    name TEXT PRIMARY KEY, role TEXT NOT NULL, permissions TEXT NOT NULL DEFAULT 'read',
    status TEXT NOT NULL DEFAULT 'idle', last_run TEXT DEFAULT '');

CREATE TABLE IF NOT EXISTS broadcasts(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, channel TEXT DEFAULT 'general',
    severity TEXT DEFAULT 'info', title TEXT NOT NULL, body TEXT DEFAULT '');

CREATE TABLE IF NOT EXISTS graph_nodes(
    id TEXT PRIMARY KEY, project_id TEXT, type TEXT NOT NULL, title TEXT NOT NULL,
    description TEXT DEFAULT '', status TEXT DEFAULT 'open', source TEXT DEFAULT '',
    evidence TEXT DEFAULT '', confidence TEXT DEFAULT 'hypothesis',
    action TEXT DEFAULT '', approval_state TEXT DEFAULT 'not requested',
    x REAL DEFAULT 0, y REAL DEFAULT 0, created TEXT NOT NULL, updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS graph_edges(
    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
    label TEXT DEFAULT '', created TEXT NOT NULL,
    UNIQUE(source, target, kind));

CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, tier);
CREATE INDEX IF NOT EXISTS idx_audit_id ON audit(id);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value);
CREATE INDEX IF NOT EXISTS idx_operations_project ON operations(project_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_source ON graph_edges(source);

-- Evolutionary memory and cryptanalysis experiments. Additive only: every
-- statement is CREATE ... IF NOT EXISTS, so existing databases upgrade in place
-- without touching rows written by earlier versions.
CREATE TABLE IF NOT EXISTS evolution_genomes(
    uid TEXT PRIMARY KEY, created TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 0,
    parent_a TEXT DEFAULT '', parent_b TEXT DEFAULT '', origin TEXT DEFAULT '',
    genes_json TEXT NOT NULL DEFAULT '{}', fingerprint TEXT DEFAULT '',
    fitness REAL DEFAULT 0.0, status TEXT NOT NULL DEFAULT 'candidate',
    note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS evolution_runs(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, genome_uid TEXT NOT NULL,
    suite TEXT NOT NULL, sandbox INTEGER NOT NULL DEFAULT 1,
    metrics_json TEXT NOT NULL DEFAULT '{}', fitness REAL DEFAULT 0.0,
    passed INTEGER NOT NULL DEFAULT 0, detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS evolution_mutations(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, genome_uid TEXT NOT NULL, gene TEXT NOT NULL,
    strategy TEXT NOT NULL, old_value TEXT DEFAULT '', new_value TEXT DEFAULT '',
    rate REAL DEFAULT 0.0, accepted INTEGER NOT NULL DEFAULT 0, reason TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS evolution_champions(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, genome_uid TEXT NOT NULL, fitness REAL NOT NULL,
    previous TEXT DEFAULT '', actor TEXT DEFAULT 'operator', note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS evolution_rollbacks(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, from_uid TEXT DEFAULT '', to_uid TEXT NOT NULL,
    reason TEXT DEFAULT '', actor TEXT DEFAULT 'operator');
CREATE TABLE IF NOT EXISTS crypto_experiments(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, title TEXT NOT NULL, kind TEXT NOT NULL,
    input_json TEXT NOT NULL DEFAULT '{}', result_json TEXT NOT NULL DEFAULT '{}',
    genome_uid TEXT DEFAULT '', fingerprint TEXT DEFAULT '',
    reproducible INTEGER NOT NULL DEFAULT 1, project_id TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_evolution_runs_genome ON evolution_runs(genome_uid);
CREATE INDEX IF NOT EXISTS idx_evolution_mut_gene ON evolution_mutations(gene);
CREATE INDEX IF NOT EXISTS idx_crypto_experiments_kind ON crypto_experiments(kind);

-- v10: traffic evidence, evidence links, campaign/planner state and the dual
-- asset/exploration graph with coverage anchors. Additive only.
CREATE TABLE IF NOT EXISTS traffic_exchanges(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
    campaign_id TEXT DEFAULT '', intent_id TEXT DEFAULT '',
    method TEXT NOT NULL, url TEXT NOT NULL, scheme TEXT DEFAULT 'http',
    host TEXT NOT NULL DEFAULT '', port INTEGER DEFAULT 0, path TEXT DEFAULT '',
    status INTEGER DEFAULT 0, request_headers TEXT NOT NULL DEFAULT '{}',
    response_headers TEXT NOT NULL DEFAULT '{}',
    request_body TEXT DEFAULT '', response_body TEXT DEFAULT '',
    request_bytes INTEGER DEFAULT 0, response_bytes INTEGER DEFAULT 0,
    request_truncated INTEGER NOT NULL DEFAULT 0,
    response_truncated INTEGER NOT NULL DEFAULT 0,
    body_limit INTEGER DEFAULT 65536, redacted INTEGER NOT NULL DEFAULT 0,
    source TEXT DEFAULT 'proxy', started TEXT NOT NULL, finished TEXT DEFAULT '',
    duration_ms REAL DEFAULT 0.0, request_sha256 TEXT DEFAULT '',
    response_sha256 TEXT DEFAULT '', error TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_traffic_project_time ON traffic_exchanges(project_id, started);
CREATE INDEX IF NOT EXISTS idx_traffic_host ON traffic_exchanges(host);
CREATE INDEX IF NOT EXISTS idx_traffic_campaign ON traffic_exchanges(campaign_id, intent_id);

CREATE TABLE IF NOT EXISTS evidence_links(
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL DEFAULT '',
    finding_id TEXT NOT NULL, exchange_id TEXT NOT NULL, excerpt TEXT DEFAULT '',
    relation TEXT DEFAULT 'observed_in', created TEXT NOT NULL,
    UNIQUE(finding_id, exchange_id));
CREATE INDEX IF NOT EXISTS idx_evidence_links_finding ON evidence_links(finding_id);
CREATE INDEX IF NOT EXISTS idx_evidence_links_exchange ON evidence_links(exchange_id);

CREATE TABLE IF NOT EXISTS campaigns(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
    mode TEXT NOT NULL DEFAULT 'deterministic', budget_json TEXT NOT NULL DEFAULT '{}',
    usage_json TEXT NOT NULL DEFAULT '{}', criteria_json TEXT NOT NULL DEFAULT '{}',
    params_json TEXT NOT NULL DEFAULT '{}', planner_state TEXT DEFAULT '',
    error TEXT DEFAULT '', created TEXT NOT NULL, updated TEXT NOT NULL,
    started TEXT DEFAULT '', finished TEXT DEFAULT '', paused_at TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_campaigns_project ON campaigns(project_id, created);

CREATE TABLE IF NOT EXISTS campaign_goals(
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, project_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
    criteria_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'open',
    created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_campaign_goals_campaign ON campaign_goals(campaign_id);

CREATE TABLE IF NOT EXISTS campaign_intents(
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, project_id TEXT NOT NULL,
    goal_id TEXT DEFAULT '', kind TEXT NOT NULL DEFAULT 'scan',
    action TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'pending',
    priority INTEGER NOT NULL DEFAULT 0, depends_on_json TEXT NOT NULL DEFAULT '[]',
    dedup_key TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '{}',
    attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 2,
    claimed_by TEXT DEFAULT '', claimed_at TEXT DEFAULT '', approval_id TEXT DEFAULT '',
    error TEXT DEFAULT '', created TEXT NOT NULL, updated TEXT NOT NULL,
    started TEXT DEFAULT '', finished TEXT DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS idx_intent_dedup ON campaign_intents(campaign_id, dedup_key)
    WHERE dedup_key != '';
CREATE INDEX IF NOT EXISTS idx_intent_campaign_status ON campaign_intents(campaign_id, status, priority);
CREATE INDEX IF NOT EXISTS idx_intent_goal ON campaign_intents(goal_id);

CREATE TABLE IF NOT EXISTS campaign_attempts(
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, intent_id TEXT NOT NULL,
    attempt_no INTEGER NOT NULL DEFAULT 1, worker_id TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running', output_json TEXT NOT NULL DEFAULT '{}',
    error TEXT DEFAULT '', started TEXT NOT NULL, finished TEXT DEFAULT '',
    duration_ms REAL DEFAULT 0.0);
CREATE INDEX IF NOT EXISTS idx_attempts_intent ON campaign_attempts(intent_id);

CREATE TABLE IF NOT EXISTS campaign_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, campaign_id TEXT NOT NULL,
    event TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}',
    actor TEXT DEFAULT 'planner');
CREATE INDEX IF NOT EXISTS idx_campaign_events_campaign ON campaign_events(campaign_id, id);

CREATE TABLE IF NOT EXISTS campaign_todolist(
    id TEXT PRIMARY KEY, campaign_id TEXT NOT NULL, title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', owner TEXT DEFAULT 'planner',
    intent_id TEXT DEFAULT '', created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_todolist_campaign ON campaign_todolist(campaign_id, status);

CREATE TABLE IF NOT EXISTS asset_nodes(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, kind TEXT NOT NULL,
    key TEXT NOT NULL, value TEXT NOT NULL, label TEXT DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}', created TEXT NOT NULL,
    updated TEXT NOT NULL, UNIQUE(project_id, kind, key));
CREATE INDEX IF NOT EXISTS idx_asset_nodes_project_kind ON asset_nodes(project_id, kind, key);
-- Coverage pages read assets ordered by (kind, value); this index satisfies that
-- ORDER BY so the query never sorts the whole graph on the UI thread.
CREATE INDEX IF NOT EXISTS idx_asset_nodes_project_order ON asset_nodes(project_id, kind, value);

CREATE TABLE IF NOT EXISTS asset_edges(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, source TEXT NOT NULL,
    target TEXT NOT NULL, kind TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}',
    created TEXT NOT NULL, UNIQUE(source, target, kind));
CREATE INDEX IF NOT EXISTS idx_asset_edges_source ON asset_edges(source, kind);
CREATE INDEX IF NOT EXISTS idx_asset_edges_target ON asset_edges(target, kind);

CREATE TABLE IF NOT EXISTS exploration_nodes(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, campaign_id TEXT DEFAULT '',
    kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
    body TEXT DEFAULT '', status TEXT DEFAULT 'open', confidence TEXT DEFAULT 'observed',
    metadata_json TEXT NOT NULL DEFAULT '{}', created TEXT NOT NULL,
    updated TEXT NOT NULL, UNIQUE(project_id, campaign_id, kind, key));
CREATE INDEX IF NOT EXISTS idx_exploration_campaign ON exploration_nodes(campaign_id, kind);
CREATE INDEX IF NOT EXISTS idx_exploration_project ON exploration_nodes(project_id, kind);

CREATE TABLE IF NOT EXISTS exploration_edges(
    id TEXT PRIMARY KEY, project_id TEXT NOT NULL, campaign_id TEXT DEFAULT '',
    source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
    label TEXT DEFAULT '', created TEXT NOT NULL, UNIQUE(source, target, kind));
CREATE INDEX IF NOT EXISTS idx_exploration_edges_source ON exploration_edges(source, kind);
CREATE INDEX IF NOT EXISTS idx_exploration_edges_target ON exploration_edges(target, kind);

CREATE TABLE IF NOT EXISTS asset_anchors(
    id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL,
    exploration_node_id TEXT NOT NULL, asset_node_id TEXT NOT NULL,
    campaign_id TEXT DEFAULT '', kind TEXT DEFAULT 'observes',
    intent_id TEXT DEFAULT '', attempt_id TEXT DEFAULT '',
    finding_id TEXT DEFAULT '', exchange_id TEXT DEFAULT '',
    note TEXT DEFAULT '', created TEXT NOT NULL,
    UNIQUE(exploration_node_id, asset_node_id, kind));
CREATE INDEX IF NOT EXISTS idx_anchors_asset ON asset_anchors(asset_node_id, kind);
CREATE INDEX IF NOT EXISTS idx_anchors_exploration ON asset_anchors(exploration_node_id);
CREATE INDEX IF NOT EXISTS idx_anchors_project ON asset_anchors(project_id, campaign_id);

CREATE TABLE IF NOT EXISTS api_tokens(
    token_sha256 TEXT PRIMARY KEY, role TEXT NOT NULL DEFAULT 'operator',
    project_id TEXT DEFAULT '', created TEXT NOT NULL,
    last_used TEXT DEFAULT '', revoked INTEGER NOT NULL DEFAULT 0);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Database:
    """One connection guarded by a re-entrant lock; WAL and foreign keys on."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        # Batch depth is per thread: a batch holds the connection lock for its
        # whole duration, so another thread's writes must never be folded into
        # (and possibly rolled back with) someone else's unit of work.
        self._batch_local = threading.local()
        # Process-unique identity. ``id(self)`` is reused after collection and
        # must not key a cache that outlives a database.
        self.uid = uuid.uuid4().hex
        self.close_error = ""
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.initialize()

    def initialize(self) -> None:
        with self.lock:
            self._legacy_findings_alias()
            self.conn.executescript(SCHEMA)
            row = self.conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            current = int(row["value"]) if row else 0
            needs_stamp = current < SCHEMA_VERSION
            if current < 1:
                current = 1
            if current < 2:
                self._migrate_v2()
                current = 2
            if current < 3:
                self._migrate_v3()
                current = 3
            if current < 4:
                self._migrate_v4()
                current = 4
            if needs_stamp or current < SCHEMA_VERSION:
                # Record the version only after every migration has succeeded.
                self.conn.execute(
                    "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
                    (str(SCHEMA_VERSION),))
            self.conn.commit()
            if not self.conn.execute("SELECT 1 FROM projects LIMIT 1").fetchone():
                self.create_project("Default Engagement", "Primary ZEUS project")
            for name, role in (
                ("architect", "Chief Architect"), ("research", "Research"),
                ("backend", "Python Backend"), ("gui", "GUI Development"),
                ("security", "Security Review"), ("qa", "Quality Assurance"),
                ("docs", "Documentation"), ("repair", "Build Repair"),
            ):
                self.conn.execute(
                    "INSERT OR IGNORE INTO agents(name,role,permissions,status) VALUES(?,?,?,?)",
                    (name, role, "read", "idle"))
            self.conn.commit()
        from .specialized_agents import seed_registry
        seed_registry(self)

    def _migrate_v2(self) -> None:
        existing = {r["name"] for r in self.conn.execute("PRAGMA table_info(approvals)")}
        for name, ddl in {
            "project_id": "ALTER TABLE approvals ADD COLUMN project_id TEXT DEFAULT ''",
        }.items():
            if name not in existing:
                self.conn.execute(ddl)

    def _migrate_v3(self) -> None:
        """Additive v10 migration and backfill; safe to run repeatedly."""
        rows = self.conn.execute(
            "SELECT id, project_id, name, goal, criteria_json, created FROM campaigns c "
            "WHERE NOT EXISTS (SELECT 1 FROM campaign_goals g WHERE g.campaign_id=c.id)"
        ).fetchall()
        for row in rows:
            self.conn.execute(
                "INSERT INTO campaign_goals(id,campaign_id,project_id,title,description,"
                "criteria_json,status,created,updated) VALUES(?,?,?,?,?,?,?,?,?)",
                (new_id("goal"), row["id"], row["project_id"], row["name"] or "Goal",
                 row["goal"] or "", row["criteria_json"] or "{}", "open",
                 row["created"], utcnow()))

    def _legacy_findings_alias(self) -> None:
        """Move a legacy port-style ``findings`` table aside before the schema runs.

        The engine shipped a ``findings(target, port, service, ...)`` INSERT that
        the canonical ``findings(asset, title, ...)`` table rejects. If a file
        ever holds such a table, ``executescript(SCHEMA)`` fails on
        ``CREATE INDEX ... ON findings(project_id)`` and ZEUS cannot open its own
        database. Every affected row was previously dropped, so the rows are kept
        in ``findings_legacy`` (renamed, never deleted) and the canonical table is
        then created normally. Runs before the schema, and is a no-op elsewhere.
        """
        try:
            columns = {row["name"] for row in
                       self.conn.execute("PRAGMA table_info(findings)")}
        except sqlite3.Error:
            return
        if not columns or "project_id" in columns or "target" not in columns:
            return
        self.conn.execute("ALTER TABLE findings RENAME TO findings_legacy")
        self.conn.commit()

    def _migrate_v4(self) -> None:
        """Link approvals to the campaign they authorise and to its execution.

        The gate can only hand work to the engine if the request says which
        campaign raised it, and the operator can only see what happened if the
        outcome is stored next to the decision. Additive and repeatable.
        """
        existing = {r["name"] for r in self.conn.execute("PRAGMA table_info(approvals)")}
        for name, ddl in {
            "campaign_id": "ALTER TABLE approvals ADD COLUMN campaign_id TEXT DEFAULT ''",
            "execution_status":
                "ALTER TABLE approvals ADD COLUMN execution_status TEXT DEFAULT ''",
            "execution_detail":
                "ALTER TABLE approvals ADD COLUMN execution_detail TEXT DEFAULT ''",
        }.items():
            if name not in existing:
                self.conn.execute(ddl)
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_approvals_campaign "
                          "ON approvals(campaign_id)")

    @contextmanager
    def batch(self) -> Iterator[sqlite3.Connection]:
        """Coalesce many writes into a single durable commit.

        ``transaction()`` commits on exit; under WAL each commit is a file sync.
        Graph write-back for one exchange touches a dozen rows, so it is done in
        one batch and made durable once. Nesting is safe: only the outermost
        batch commits, and an inner failure propagates to it and rolls back.
        """
        depth = getattr(self._batch_local, "depth", 0)
        with self.lock:
            self._batch_local.depth = depth + 1
            try:
                yield self.conn
            except Exception:
                self._batch_local.depth = depth
                if depth == 0:
                    self.conn.rollback()
                raise
            else:
                self._batch_local.depth = depth
                if depth == 0:
                    self.conn.commit()

    def flush(self) -> None:
        """Make pending writes visible to readers without ending a batch.

        Rows written inside a batch are readable on this connection, but code
        that writes a node and then links to it needs the row to be durable
        before the link's own reads run.
        """
        with self.lock:
            self.conn.commit()

    @contextmanager
    def reading(self) -> Iterator[sqlite3.Connection]:
        """A lookup that leaves no transaction open on the shared connection.

        Outside a batch there is nothing pending, so the implicit read
        transaction is discarded without a commit (a commit here would be a
        needless WAL sync). Inside a batch there may be unsent writes, and
        rolling back would silently discard them, so the batch owns that work
        and its flush boundary is respected.
        """
        with self.lock:
            if getattr(self._batch_local, "depth", 0):
                yield self.conn
                return
            conn = self.conn
            try:
                yield conn
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            else:
                if conn.in_transaction:
                    conn.rollback()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        if getattr(self._batch_local, "depth", 0):
            # Inside a batch the work is committed once, by the outer scope.
            yield self.conn
            return
        with self.lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def close(self) -> None:
        """Close the connection and release the database file.

        SQLite keeps the ``-wal`` and ``-shm`` files open while a connection
        exists. Without this, the data directory cannot be removed or replaced
        until the process exits, which breaks temporary environments and any
        backup or move of a live profile.

        Safe to call more than once. The connection object is kept (closed), so a
        later use raises SQLite's own ``ProgrammingError: Cannot operate on a
        closed database`` rather than a confusing ``AttributeError``.
        """
        with self.lock:
            try:
                self.conn.commit()
            except sqlite3.Error as exc:
                # Nothing to persist (already closed, or read-only medium). The
                # close below still runs — releasing the file matters more — but
                # the reason is kept rather than silently discarded.
                self.close_error = f"{type(exc).__name__}: {exc}"
            self.conn.close()

    @property
    def closed(self) -> bool:
        """True once :meth:`close` has released the file."""
        try:
            self.conn.execute("SELECT 1")
        except sqlite3.ProgrammingError:
            return True
        except sqlite3.Error:
            return False
        return False

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        values = tuple(params)
        try:
            with self.lock:
                cur = self.conn.execute(sql, values)
                self.conn.commit()
                return cur
        except sqlite3.ProgrammingError as exc:
            # A ProgrammingError is raised before anything is written, so the
            # database is intact. Report it with the statement and the offending
            # parameter values so the caller can be found from the log alone.
            offenders = [(index, type(value).__name__)
                         for index, value in enumerate(values)
                         if isinstance(value, (dict, list, tuple, set))]
            logging.getLogger("zeus.database").error(
                "bind failure: %s | statement: %s | non-scalar parameters: %s",
                exc, " ".join(sql.split())[:200], offenders or "none")
            raise

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self.lock:
            self.conn.executemany(sql, rows)
            self.conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    # ---- projects / scope ----
    def create_project(self, name: str, description: str = "",
                       scope_mode: str = "allowlist") -> dict:
        pid = new_id("prj")
        now = utcnow()
        with self.lock:
            self.conn.execute(
                "INSERT INTO projects(id,name,description,scope_mode,allow_json,deny_json,created,updated)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (pid, name.strip(), description, scope_mode, "[]", "[]", now, now))
            self.conn.commit()
        self.audit("system", "project.created", {"id": pid, "name": name})
        return self.project(pid)

    def project(self, project_id: str | None = None) -> dict:
        if project_id:
            row = self.query_one("SELECT * FROM projects WHERE id=?", (project_id,))
        else:
            row = self.query_one("SELECT * FROM projects ORDER BY created LIMIT 1")
        if not row:
            raise KeyError("project not found")
        row["allow"] = json.loads(row.pop("allow_json") or "[]")
        row["deny"] = json.loads(row.pop("deny_json") or "[]")
        return row

    def projects(self) -> list[dict]:
        rows = self.query("SELECT * FROM projects ORDER BY name")
        for row in rows:
            row["allow"] = json.loads(row.pop("allow_json") or "[]")
            row["deny"] = json.loads(row.pop("deny_json") or "[]")
        return rows

    def update_scope(self, project_id: str, allow: list[str], deny: list[str],
                     scope_mode: str | None = None) -> None:
        project = self.project(project_id)
        with self.lock:
            self.conn.execute(
                "UPDATE projects SET allow_json=?,deny_json=?,scope_mode=?,updated=? WHERE id=?",
                (json.dumps(sorted(set(allow))), json.dumps(sorted(set(deny))),
                 scope_mode or project["scope_mode"], utcnow(), project_id))
            self.conn.commit()
        self.audit("operator", "scope.updated",
                   {"project_id": project_id, "allow": allow, "deny": deny})

    # ---- assets ----
    def add_asset(self, project_id: str, value: str, kind: str = "host", label: str = "",
                  lat: float | None = None, lon: float | None = None) -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO assets(project_id,value,kind,label,lat,lon,status,created)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (project_id, value.strip(), kind, label, lat, lon, "registered", utcnow()))
            self.conn.commit()
            if cur.rowcount == 0:
                row = self.conn.execute(
                    "SELECT id FROM assets WHERE project_id=? AND value=? ORDER BY id LIMIT 1",
                    (project_id, value.strip())).fetchone()
                return int(row["id"]) if row else 0
            return int(cur.lastrowid or 0)

    def assets(self, project_id: str | None = None) -> list[dict]:
        if project_id:
            return self.query("SELECT * FROM assets WHERE project_id=? ORDER BY value", (project_id,))
        return self.query("SELECT * FROM assets ORDER BY value")

    # ---- operations ----
    def create_operation(self, project_id: str, target: str, mode: str) -> str:
        oid = new_id("op")
        with self.lock:
            self.conn.execute(
                "INSERT INTO operations(id,project_id,target,mode,status,started,plan)"
                " VALUES(?,?,?,?,?,?,?)",
                (oid, project_id, target, mode, "planning", utcnow(), ""))
            self.conn.commit()
        self.audit("operator", "operation.started", {"id": oid, "target": target, "mode": mode})
        return oid

    def update_operation(self, operation_id: str, **fields: Any) -> None:
        allowed = {"status", "finished", "plan", "result_json"}
        values = {k: v for k, v in fields.items() if k in allowed}
        if not values:
            return
        sets = ",".join(f"{k}=?" for k in values)
        with self.lock:
            self.conn.execute(f"UPDATE operations SET {sets} WHERE id=?",
                              (*values.values(), operation_id))
            self.conn.commit()

    def operations(self, limit: int = 100) -> list[dict]:
        return self.query("SELECT * FROM operations ORDER BY started DESC LIMIT ?", (limit,))

    # ---- findings and evidence ----
    def add_finding(self, asset: str, title: str, severity: str = "info",
                    confidence: float = 0.0, description: str = "", evidence: str = "",
                    remediation: str = "", project_id: str = "",
                    operation_id: str = "", verification: str = "unverified") -> str:
        fid = new_id("fnd")
        with self.lock:
            self.conn.execute(
                "INSERT INTO findings(id,operation_id,project_id,asset,title,severity,confidence,"
                "description,evidence,remediation,verification,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (fid, operation_id, project_id, asset, title, severity, float(confidence),
                 description, evidence, remediation, verification, utcnow()))
            self.conn.commit()
        self.audit("operator", "finding.created", {"id": fid, "asset": asset, "title": title})
        try:
            from .graph_model import auto_hook_finding
            auto_hook_finding(self, fid, project_id or "", asset, title, severity,
                              description)
        except Exception:
            # Graph write-back is additive; a hook failure must never lose a finding.
            pass
        return fid

    def findings(self, limit: int = 200) -> list[dict]:
        return self.query("SELECT * FROM findings ORDER BY ts DESC LIMIT ?", (limit,))

    def add_evidence(self, path: str, sha256: str, finding_id: str = "",
                     description: str = "") -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO evidence(finding_id,path,sha256,description,ts) VALUES(?,?,?,?,?)",
                (finding_id, path, sha256, description, utcnow()))
            self.conn.commit()
            return int(cur.lastrowid)

    # ---- approvals ----
    def add_approval(self, req: dict) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO approvals(id,ts,requester,category,action,target,scope,tier,"
                "classification,reason,evidence,rollback,status,decision,reviewer,decided,"
                "comments,expires,auto,project_id,campaign_id,execution_status,"
                "execution_detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (req["id"], req["ts"], req["requester"], req["category"], req["action"],
                 req.get("target", ""), req.get("scope", ""), req["tier"],
                 req["classification"], req.get("reason", ""), req.get("evidence", ""),
                 req.get("rollback", ""), req.get("status", "PENDING"),
                 req.get("decision", ""), req.get("reviewer", ""), req.get("decided", ""),
                 req.get("comments", ""), req.get("expires", ""), int(req.get("auto", 0)),
                 req.get("project_id", ""), req.get("campaign_id", ""),
                 req.get("execution_status", ""), req.get("execution_detail", "")))
            self.conn.commit()

    def add_approval_event(self, approval_id: str, decision: str, reviewer: str,
                           comments: str = "", remembered: str = "") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO approval_events(approval_id,ts,decision,reviewer,comments,remembered)"
                " VALUES(?,?,?,?,?,?)",
                (approval_id, utcnow(), decision, reviewer, comments, remembered))
            self.conn.commit()

    def update_approval(self, approval_id: str, **fields: Any) -> None:
        allowed = {"status", "decision", "reviewer", "decided", "comments",
                   "campaign_id", "execution_status", "execution_detail"}
        values = {k: v for k, v in fields.items() if k in allowed}
        if not values:
            return
        sets = ",".join(f"{k}=?" for k in values)
        with self.lock:
            self.conn.execute(f"UPDATE approvals SET {sets} WHERE id=?",
                              (*values.values(), approval_id))
            self.conn.commit()

    def approvals(self, status: str | None = None, limit: int = 300) -> list[dict]:
        if status:
            return self.query(
                "SELECT * FROM approvals WHERE status=? ORDER BY ts DESC LIMIT ?",
                (status, limit))
        return self.query("SELECT * FROM approvals ORDER BY ts DESC LIMIT ?", (limit,))

    def approval_events(self, approval_id: str) -> list[dict]:
        return self.query(
            "SELECT * FROM approval_events WHERE approval_id=? ORDER BY id", (approval_id,))

    # ---- audit ----
    def audit(self, actor: str, event: str, detail: dict | str) -> str:
        ts = utcnow()
        text = detail if isinstance(detail, str) else json.dumps(
            detail, sort_keys=True, separators=(",", ":"), default=str)
        with self.lock:
            row = self.conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else "GENESIS"
            digest = hashlib.sha256(
                f"{prev}|{ts}|{actor}|{event}|{text}".encode("utf-8")).hexdigest()
            self.conn.execute(
                "INSERT INTO audit(ts,actor,event,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                (ts, actor, event, text, prev, digest))
            self.conn.commit()
        return digest

    def audit_records(self, limit: int = 500) -> list[dict]:
        return self.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    def verify_audit(self) -> tuple[bool, int]:
        with self.lock:
            rows = self.conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
            prev = "GENESIS"
            for row in rows:
                digest = hashlib.sha256(
                    f"{prev}|{row['ts']}|{row['actor']}|{row['event']}|{row['detail']}"
                    .encode("utf-8")).hexdigest()
                if row["prev_hash"] != prev or row["hash"] != digest:
                    return False, int(row["id"])
                prev = row["hash"]
            return True, len(rows)

    # ---- indicators, reports, tasks ----
    def add_indicator(self, kind: str, value: str, source: str,
                      confidence: str = "medium", notes: str = "") -> int:
        now = utcnow()
        with self.lock:
            self.conn.execute(
                "INSERT INTO indicators(type,value,source,confidence,first_seen,last_seen,notes,created)"
                " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(type,value,source) DO UPDATE SET"
                " last_seen=excluded.last_seen,confidence=excluded.confidence,notes=excluded.notes",
                (kind, value, source, confidence, now, now, notes, now))
            self.conn.commit()
            row = self.conn.execute(
                "SELECT id FROM indicators WHERE type=? AND value=? AND source=?",
                (kind, value, source)).fetchone()
            return int(row["id"])

    def indicators(self, limit: int = 1000) -> list[dict]:
        return self.query("SELECT * FROM indicators ORDER BY last_seen DESC LIMIT ?", (limit,))

    def add_report(self, title: str, report_type: str, author: str,
                   project_id: str = "", content: dict | None = None) -> str:
        rid = new_id("rpt")
        now = utcnow()
        with self.lock:
            self.conn.execute(
                "INSERT INTO reports(id,project_id,title,report_type,status,author,reviewer,"
                "content_json,version,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (rid, project_id, title, report_type, "DRAFT", author, "",
                 json.dumps(content or {}), 1, now, now))
            self.conn.commit()
        self.audit(author, "report.created", {"id": rid, "title": title})
        return rid

    def reports(self) -> list[dict]:
        rows = self.query("SELECT * FROM reports ORDER BY created DESC")
        for row in rows:
            row["content"] = json.loads(row.pop("content_json") or "{}")
        return rows

    def set_report_status(self, report_id: str, status: str, reviewer: str = "",
                          comments: str = "") -> None:
        row = self.query_one("SELECT * FROM reports WHERE id=?", (report_id,))
        if not row:
            raise KeyError(report_id)
        if row["author"] == reviewer and status in {"APPROVED", "PUBLISHED"}:
            raise PermissionError("author cannot approve their own report")
        with self.lock:
            self.conn.execute(
                "UPDATE reports SET status=?,reviewer=?,updated=?,version=version+1 WHERE id=?",
                (status, reviewer, utcnow(), report_id))
            self.conn.commit()
        self.audit(reviewer or "system", "report.status",
                   {"id": report_id, "status": status, "comments": comments})

    def add_task(self, title: str, project_id: str = "", agent: str = "operator",
                 detail: str = "") -> str:
        tid = new_id("tsk")
        now = utcnow()
        with self.lock:
            self.conn.execute(
                "INSERT INTO tasks(id,project_id,title,status,agent,detail,created,updated)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (tid, project_id, title, "queued", agent, detail, now, now))
            self.conn.commit()
        return tid

    def update_task(self, task_id: str, status: str) -> None:
        with self.lock:
            self.conn.execute("UPDATE tasks SET status=?,updated=? WHERE id=?",
                              (status, utcnow(), task_id))
            self.conn.commit()

    def tasks(self) -> list[dict]:
        return self.query("SELECT * FROM tasks ORDER BY created DESC LIMIT 200")

    def agents(self) -> list[dict]:
        return self.query("SELECT * FROM agents ORDER BY role")

    def upsert_agent(self, name: str, role: str, permissions: str = "read",
                     status: str = "idle", last_run: str = "") -> None:
        """Insert or update a registry row without clobbering live run state."""
        with self.lock:
            self.conn.execute(
                "INSERT INTO agents(name,role,permissions,status,last_run)"
                " VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET"
                " role=excluded.role, permissions=excluded.permissions,"
                " status=CASE WHEN agents.status='active' THEN agents.status"
                " ELSE excluded.status END,"
                " last_run=CASE WHEN excluded.last_run!='' THEN excluded.last_run"
                " ELSE agents.last_run END",
                (name, role, permissions, status, last_run))
            self.conn.commit()

    def mark_agent_run(self, name: str, status: str = "idle",
                       last_run: str | None = None) -> bool:
        """Record the latest status/time for a registered agent."""
        stamp = last_run if last_run is not None else utcnow()
        with self.lock:
            cur = self.conn.execute(
                "UPDATE agents SET status=?, last_run=? WHERE name=?",
                (status, stamp, name))
            self.conn.commit()
            return cur.rowcount > 0

    def broadcast(self, title: str, body: str = "", severity: str = "info",
                  channel: str = "general") -> int:
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO broadcasts(ts,channel,severity,title,body) VALUES(?,?,?,?,?)",
                (utcnow(), channel, severity, title, body))
            self.conn.commit()
            return int(cur.lastrowid)

    def broadcasts(self, limit: int = 300) -> list[dict]:
        return self.query("SELECT * FROM broadcasts ORDER BY id DESC LIMIT ?", (limit,))

    # ---- evolutionary memory ----
    def add_genome(self, uid: str, genes: dict, generation: int = 0, parent_a: str = "",
                   parent_b: str = "", origin: str = "", fingerprint: str = "",
                   fitness: float = 0.0, status: str = "candidate",
                   note: str = "") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO evolution_genomes(uid,created,generation,parent_a,"
                "parent_b,origin,genes_json,fingerprint,fitness,status,note)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (uid, utcnow(), int(generation), parent_a, parent_b, origin,
                 json.dumps(genes, sort_keys=True), fingerprint, float(fitness),
                 status, note))
            self.conn.commit()

    def genomes(self, limit: int = 200, status: str | None = None) -> list[dict]:
        # rowid breaks same-second timestamp ties so lineage order is stable.
        rows = self.query(
            "SELECT * FROM evolution_genomes ORDER BY created DESC, rowid DESC LIMIT ?",
            (limit,))
        for row in rows:
            try:
                row["genes"] = json.loads(row.get("genes_json") or "{}")
            except ValueError:
                row["genes"] = {}
        if status:
            rows = [row for row in rows if row.get("status") == status]
        return rows

    def genome(self, uid: str) -> dict | None:
        row = self.query_one("SELECT * FROM evolution_genomes WHERE uid=?", (uid,))
        if row:
            try:
                row["genes"] = json.loads(row.get("genes_json") or "{}")
            except ValueError:
                row["genes"] = {}
        return row

    def update_genome(self, uid: str, **fields: Any) -> None:
        genes = fields.pop("genes", None)
        if genes is not None:
            fields["genes_json"] = json.dumps(genes, sort_keys=True)
        if not fields:
            return
        columns = ", ".join(f"{key}=?" for key in fields)
        with self.lock:
            self.conn.execute(f"UPDATE evolution_genomes SET {columns} WHERE uid=?",
                              (*fields.values(), uid))
            self.conn.commit()

    def add_evolution_run(self, uid: str, genome_uid: str, suite: str, metrics: dict,
                          fitness: float, sandbox: bool = True, passed: bool = False,
                          detail: str = "") -> str:
        with self.lock:
            self.conn.execute(
                "INSERT INTO evolution_runs(id,ts,genome_uid,suite,sandbox,metrics_json,"
                "fitness,passed,detail) VALUES(?,?,?,?,?,?,?,?,?)",
                (uid, utcnow(), genome_uid, suite, 1 if sandbox else 0,
                 json.dumps(metrics, sort_keys=True), float(fitness),
                 1 if passed else 0, detail))
            self.conn.commit()
        return uid

    def evolution_runs(self, genome_uid: str | None = None,
                        limit: int = 200) -> list[dict]:
        if genome_uid:
            rows = self.query(
                "SELECT * FROM evolution_runs WHERE genome_uid=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?", (genome_uid, limit))
        else:
            rows = self.query(
                "SELECT * FROM evolution_runs ORDER BY ts DESC, rowid DESC LIMIT ?",
                (limit,))
        for row in rows:
            try:
                row["metrics"] = json.loads(row.get("metrics_json") or "{}")
            except ValueError:
                row["metrics"] = {}
        return rows

    def add_mutation(self, uid: str, genome_uid: str, gene: str, strategy: str,
                     old: Any, new: Any, rate: float, accepted: bool,
                     reason: str = "") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO evolution_mutations(id,ts,genome_uid,gene,strategy,old_value,"
                "new_value,rate,accepted,reason) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (uid, utcnow(), genome_uid, gene, strategy, str(old), str(new),
                 float(rate), 1 if accepted else 0, reason))
            self.conn.commit()

    def mutations(self, genome_uid: str | None = None, gene: str | None = None,
                  limit: int = 300) -> list[dict]:
        if genome_uid and gene:
            return self.query(
                "SELECT * FROM evolution_mutations WHERE genome_uid=? AND gene=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?", (genome_uid, gene, limit))
        if genome_uid:
            return self.query(
                "SELECT * FROM evolution_mutations WHERE genome_uid=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?", (genome_uid, limit))
        if gene:
            return self.query(
                "SELECT * FROM evolution_mutations WHERE gene=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?", (gene, limit))
        return self.query(
            "SELECT * FROM evolution_mutations ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))

    def add_champion(self, uid: str, genome_uid: str, fitness: float,
                     previous: str = "", actor: str = "operator",
                     note: str = "") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO evolution_champions(id,ts,genome_uid,fitness,previous,actor,"
                "note) VALUES(?,?,?,?,?,?,?)",
                (uid, utcnow(), genome_uid, float(fitness), previous, actor, note))
            self.conn.commit()

    def champions(self, limit: int = 50) -> list[dict]:
        return self.query(
            "SELECT * FROM evolution_champions ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))

    def current_champion(self) -> dict | None:
        return self.query_one(
            "SELECT * FROM evolution_champions ORDER BY ts DESC, rowid DESC LIMIT 1")

    def add_rollback(self, uid: str, to_uid: str, from_uid: str = "",
                     reason: str = "", actor: str = "operator") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO evolution_rollbacks(id,ts,from_uid,to_uid,reason,actor)"
                " VALUES(?,?,?,?,?,?)",
                (uid, utcnow(), from_uid, to_uid, reason, actor))
            self.conn.commit()

    def rollbacks(self, limit: int = 50) -> list[dict]:
        return self.query(
            "SELECT * FROM evolution_rollbacks ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))

    # ---- cryptanalysis experiments ----
    def add_experiment(self, uid: str, title: str, kind: str, payload: dict,
                       result: dict, genome_uid: str = "", fingerprint: str = "",
                       reproducible: bool = True, project_id: str = "") -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO crypto_experiments(id,ts,title,kind,input_json,result_json,"
                "genome_uid,fingerprint,reproducible,project_id)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (uid, utcnow(), title, kind, json.dumps(payload, sort_keys=True),
                 json.dumps(result, sort_keys=True, default=str), genome_uid,
                 fingerprint, 1 if reproducible else 0, project_id))
            self.conn.commit()

    def experiments(self, kind: str | None = None, limit: int = 200) -> list[dict]:
        if kind:
            rows = self.query(
                "SELECT * FROM crypto_experiments WHERE kind=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?", (kind, limit))
        else:
            rows = self.query(
                "SELECT * FROM crypto_experiments ORDER BY ts DESC, rowid DESC LIMIT ?",
                (limit,))
        for row in rows:
            for key, name in (("input_json", "input"), ("result_json", "result")):
                try:
                    row[name] = json.loads(row.get(key) or "{}")
                except ValueError:
                    row[name] = {}
        return rows

    def experiment(self, uid: str) -> dict | None:
        rows = [row for row in self.experiments(limit=5000) if row.get("id") == uid]
        return rows[0] if rows else None
