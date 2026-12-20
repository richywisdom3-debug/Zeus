"""SQLite persistence for integration tasks, step state, logs and reports."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .util import redact, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    parent_id TEXT DEFAULT '',
    goal TEXT NOT NULL,
    status TEXT NOT NULL,
    actor TEXT DEFAULT '',
    role TEXT DEFAULT 'operator',
    project_id TEXT DEFAULT '',
    created TEXT NOT NULL,
    started TEXT DEFAULT '',
    finished TEXT DEFAULT '',
    updated TEXT NOT NULL,
    options_json TEXT DEFAULT '{}',
    context_json TEXT DEFAULT '{}',
    steps_json TEXT DEFAULT '[]',
    result_json TEXT DEFAULT '{}',
    report_json TEXT DEFAULT '{}',
    report_md TEXT DEFAULT '',
    error TEXT DEFAULT '',
    cancel_requested INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS task_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    level TEXT DEFAULT 'info',
    step_id TEXT DEFAULT '',
    message TEXT NOT NULL,
    data_json TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_logs_task ON task_logs(task_id, id);
CREATE INDEX IF NOT EXISTS idx_tasks_updated ON tasks(updated DESC);
CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT DEFAULT '',
    role TEXT DEFAULT '',
    tool TEXT NOT NULL,
    ok INTEGER DEFAULT 1,
    error_code TEXT DEFAULT '',
    duration_ms REAL DEFAULT 0,
    arguments_json TEXT DEFAULT '{}',
    result_json TEXT DEFAULT '{}'
);
"""

TASK_COLUMNS = {
    "parent_id", "goal", "status", "actor", "role", "project_id",
    "created", "started", "finished", "updated", "options_json",
    "context_json", "steps_json", "result_json", "report_json",
    "report_md", "error", "cancel_requested",
}


class IntegrationDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False,
                                    timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except Exception:
                pass

    def _json(self, value: Any) -> str:
        return json.dumps(redact(value), sort_keys=True, default=str)

    def _decode(self, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        item = dict(row)
        mapping = {
            "options_json": "options", "context_json": "context",
            "steps_json": "steps", "result_json": "result",
            "report_json": "report",
        }
        for source, target in mapping.items():
            raw = item.pop(source, None)
            try:
                item[target] = json.loads(raw) if raw else {}
            except (TypeError, ValueError):
                item[target] = {} if source != "steps_json" else []
        item["cancel_requested"] = bool(item.get("cancel_requested"))
        return item

    # ---- tasks --------------------------------------------------------
    def create_task(self, *, task_id: str, goal: str, actor: str, role: str,
                    project_id: str, options: dict, context: dict,
                    steps: list[dict], parent_id: str = "") -> dict:
        now = utcnow()
        with self._lock:
            self.conn.execute(
                "INSERT INTO tasks(id,parent_id,goal,status,actor,role,project_id,"
                "created,updated,options_json,context_json,steps_json) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, parent_id, goal, "queued", actor, role, project_id, now,
                 now, self._json(options), self._json(context),
                 self._json(steps)))
            self.conn.commit()
        return self.get_task(task_id) or {}

    def update_task(self, task_id: str, **fields: Any) -> None:
        updates: dict[str, Any] = {}
        for key, value in fields.items():
            if key in ("options", "context", "steps", "result", "report"):
                updates[f"{key}_json"] = self._json(value)
            elif key in TASK_COLUMNS:
                updates[key] = value
        if not updates:
            return
        updates["updated"] = utcnow()
        columns = ", ".join(f"{column}=?" for column in updates)
        values = list(updates.values()) + [task_id]
        with self._lock:
            self.conn.execute(f"UPDATE tasks SET {columns} WHERE id=?", values)
            self.conn.commit()

    def get_task(self, task_id: str) -> dict | None:
        with self._lock:
            row = self.conn.execute("SELECT * FROM tasks WHERE id=?",
                                    (task_id,)).fetchone()
        return self._decode(row)

    def list_tasks(self, limit: int = 50, status: str = "") -> list[dict]:
        limit = max(1, min(500, int(limit or 50)))
        with self._lock:
            if status:
                rows = self.conn.execute(
                    "SELECT * FROM tasks WHERE status=? ORDER BY created DESC LIMIT ?",
                    (status, limit)).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM tasks ORDER BY created DESC LIMIT ?",
                    (limit,)).fetchall()
        out = []
        for row in rows:
            item = self._decode(row)
            if item is not None:
                # Listing omits bulky report markdown and full step results.
                item.pop("report_md", None)
                out.append(item)
        return out

    def count_tasks(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM tasks").fetchone()
        return int(row["n"] if row else 0)

    def mark_interrupted(self) -> int:
        """Tasks left running by a previous process cannot continue safely."""
        with self._lock:
            cursor = self.conn.execute(
                "UPDATE tasks SET status='interrupted', error=?, updated=? "
                "WHERE status IN ('queued','running')",
                ("integration process restarted while task was active", utcnow()))
            self.conn.commit()
            return int(cursor.rowcount or 0)

    # ---- logs ---------------------------------------------------------
    def add_log(self, task_id: str, message: str, *, level: str = "info",
                step_id: str = "", data: Any = None) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO task_logs(task_id,ts,level,step_id,message,data_json) "
                "VALUES(?,?,?,?,?,?)",
                (task_id, utcnow(), str(level), str(step_id or ""),
                 str(message), self._json(data or {})))
            self.conn.commit()

    def logs(self, task_id: str, limit: int = 500, since_id: int = 0) -> list[dict]:
        limit = max(1, min(5000, int(limit or 500)))
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM task_logs WHERE task_id=? AND id>? "
                "ORDER BY id ASC LIMIT ?", (task_id, int(since_id or 0), limit)
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            raw = item.pop("data_json", "{}")
            try:
                item["data"] = json.loads(raw) if raw else {}
            except (TypeError, ValueError):
                item["data"] = {}
            out.append(item)
        return out

    # ---- tool call history --------------------------------------------
    def record_tool_call(self, *, actor: str, role: str, tool: str, ok: bool,
                         arguments: Any, result: Any = None, error_code: str = "",
                         duration_ms: float = 0.0) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO tool_calls(ts,actor,role,tool,ok,error_code,duration_ms,"
                "arguments_json,result_json) VALUES(?,?,?,?,?,?,?,?,?)",
                (utcnow(), actor, role, tool, 1 if ok else 0, error_code,
                 float(duration_ms), self._json(arguments or {}),
                 self._json(result if result is not None else {})))
            self.conn.commit()

    def tool_calls(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(1000, int(limit or 100)))
        with self._lock:
            rows = self.conn.execute(
                "SELECT * FROM tool_calls ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for column, key in (("arguments_json", "arguments"),
                                ("result_json", "result")):
                raw = item.pop(column, "")
                try:
                    item[key] = json.loads(raw) if raw else {}
                except (TypeError, ValueError):
                    item[key] = raw
            out.append(item)
        return out
