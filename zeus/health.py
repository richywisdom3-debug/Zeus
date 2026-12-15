"""System health monitor: per-module checks, scoring and history.

Runs deterministic checks per ZEUS module — presence, compiles, static
analysis, test coverage evidence, genome synchronisation and unresolved errors
— and stores scored snapshots for trend tracking.
"""
from __future__ import annotations

import hashlib
import json
import secrets as _secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import zdeg

__all__ = ["HealthMonitorError", "SystemHealthMonitor"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS health_snapshots(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, module TEXT NOT NULL,
    status TEXT NOT NULL, score REAL NOT NULL DEFAULT 0.0,
    checks_json TEXT NOT NULL DEFAULT '[]', detail TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS health_errors(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, module TEXT NOT NULL,
    error TEXT NOT NULL, resolved INTEGER NOT NULL DEFAULT 0);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class HealthMonitorError(RuntimeError):
    """Raised when a health check cannot be performed."""


class SystemHealthMonitor:
    """Tracks health evidence for every module in the package."""

    def __init__(self, db, root: Path | str | None = None, audit=None):
        self.db = db
        self.root = Path(root) if root else Path(__file__).resolve().parents[1]
        self.audit = audit
        self._test_corpus: str | None = None
        self._test_stems: set[str] | None = None
        self._module_cache: tuple[str, ...] | None = None
        for statement in _SCHEMA.split(";"):
            if statement.strip():
                db.execute(statement)

    def _log(self, event: str, detail: dict[str, Any]) -> None:
        if self.audit is not None:
            try:
                self.audit(event, detail)
            except Exception:
                self.audit = None
        try:
            self.db.audit("health", event, detail)
        except Exception:
            self.audit = None

    def _package(self) -> Path:
        package = self.root / "zeus"
        return package if (package / "__init__.py").exists() else self.root

    def _modules(self) -> list[str]:
        if self._module_cache is None:
            self._module_cache = tuple(sorted(
                path.stem for path in self._package().glob("*.py")
                if path.name != "__init__.py"))
        return list(self._module_cache)

    def _tests(self) -> tuple[str, set[str]]:
        if self._test_corpus is None:
            test_root = self.root / "tests"
            corpus = []
            stems: set[str] = set()
            if test_root.is_dir():
                for path in test_root.glob("test_*.py"):
                    stems.add(path.stem.removeprefix("test_"))
                    try:
                        corpus.append(path.read_text(encoding="utf-8",
                                                    errors="replace"))
                    except OSError:
                        continue
            self._test_corpus = " ".join(corpus)
            self._test_stems = stems
        return self._test_corpus, self._test_stems or set()

    def _module_path(self, module: str) -> Path:
        name = str(module).removesuffix(".py")
        return self._package() / f"{name}.py"

    def _unresolved_errors(self, module: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM health_errors WHERE module=? AND resolved=0 "
            "ORDER BY ts DESC", (module,))

    def check_module(self, module: str) -> dict[str, Any]:
        name = str(module or "").removesuffix(".py").strip()
        if not name:
            raise HealthMonitorError("a module name is required")
        path = self._module_path(name)
        checks: list[dict[str, Any]] = []
        exists = path.is_file()
        checks.append({"name": "exists", "passed": exists, "weight": 20,
                       "detail": str(path) if exists else "module file missing"})
        source = ""
        if exists:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                source = ""
                checks.append({"name": "readable", "passed": False, "weight": 0,
                               "detail": str(exc)})
        compile_ok = False
        compile_detail = "not checked"
        if exists and source:
            try:
                compile(source, str(path), "exec")
                compile_ok = True
                compile_detail = "compiles"
            except SyntaxError as exc:
                compile_detail = f"SyntaxError line {exc.lineno}: {exc.msg}"
        checks.append({"name": "compiles", "passed": compile_ok, "weight": 25,
                       "detail": compile_detail})
        violations: list[dict[str, Any]] = []
        static_ok = False
        if exists and source:
            try:
                for violation in zdeg.scan_source(path, self.root):
                    violations.append({"code": violation.code,
                                       "severity": violation.severity,
                                       "line": violation.line,
                                       "message": violation.message})
            except Exception as exc:
                violations.append({"code": "ZDEG-ERR", "severity": "medium",
                                   "line": 0, "message": str(exc)})
            blocking = [item for item in violations
                        if item["severity"] in ("critical", "high", "medium")]
            static_ok = not blocking
        checks.append({"name": "static_analysis", "passed": static_ok,
                       "weight": 15,
                       "detail": f"{len(violations)} violation(s)"})
        corpus, stems = self._tests()
        covered = (name in stems
                   or f"zeus.{name}" in corpus
                   or any(name in stem for stem in stems))
        checks.append({"name": "test_evidence", "passed": covered, "weight": 15,
                       "detail": "test reference found" if covered
                       else "no test reference"})
        genome_ok = False
        genome_detail = "no genome"
        try:
            row = self.db.query_one(
                "SELECT fingerprint, generation, status FROM module_genomes"
                " WHERE module=?", (name,))
            if row:
                current = hashlib.sha256(path.read_bytes()).hexdigest() if exists else ""
                genome_ok = bool(current) and row["fingerprint"] == current \
                    and row.get("status") != "missing"
                genome_detail = f"generation {row['generation']} " + (
                    "in sync" if genome_ok else "drifted")
        except Exception as exc:
            genome_detail = str(exc)
        checks.append({"name": "genome_synced", "passed": genome_ok, "weight": 10,
                       "detail": genome_detail})
        errors = self._unresolved_errors(name)
        checks.append({"name": "no_open_errors", "passed": not errors, "weight": 15,
                       "detail": f"{len(errors)} unresolved error(s)"})
        score = round(sum(float(check["weight"]) for check in checks
                          if check["passed"]), 2)
        if not exists or not compile_ok:
            status = "unhealthy"
        elif score >= 85 and static_ok:
            status = "healthy"
        elif score >= 60:
            status = "degraded"
        else:
            status = "unhealthy"
        return {"module": name, "status": status, "score": score,
                "checks": checks, "violations": violations,
                "unresolved_errors": len(errors)}

    def check_all(self) -> list[dict[str, Any]]:
        return [self.check_module(name) for name in self._modules()]

    def record_error(self, module: str, error: str) -> dict[str, Any]:
        name = str(module or "").removesuffix(".py").strip()
        if not name:
            raise HealthMonitorError("a module name is required")
        error_id = f"err_{_secrets.token_hex(5)}"
        now = _now()
        self.db.execute(
            "INSERT INTO health_errors(id,ts,module,error,resolved)"
            " VALUES(?,?,?,?,0)", (error_id, now, name, str(error)[:2000]))
        self._log("error.recorded", {"id": error_id, "module": name,
                                     "error": str(error)[:200]})
        return {"id": error_id, "ts": now, "module": name,
                "error": str(error)[:2000], "resolved": 0}

    def resolve_error(self, module: str) -> int:
        name = str(module or "").removesuffix(".py").strip()
        row = self.db.query_one(
            "SELECT COUNT(*) AS total FROM health_errors"
            " WHERE module=? AND resolved=0", (name,)) or {}
        count = int(row.get("total") or 0)
        if count:
            self.db.execute(
                "UPDATE health_errors SET resolved=1 WHERE module=? AND resolved=0",
                (name,))
            self._log("error.resolved", {"module": name, "count": count})
        return count

    def errors(self, module: str | None = None,
               unresolved_only: bool = False) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if module:
            clauses.append("module=?")
            params.append(str(module).removesuffix(".py"))
        if unresolved_only:
            clauses.append("resolved=0")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return self.db.query(
            f"SELECT * FROM health_errors{where} ORDER BY ts DESC, rowid DESC"
            " LIMIT 200", params)

    def snapshot(self, *, persist: bool = True) -> dict[str, Any]:
        results = self.check_all()
        by_status: dict[str, int] = {}
        now = _now()
        for result in results:
            status = result["status"]
            by_status[status] = by_status.get(status, 0) + 1
            if persist:
                self.db.execute(
                    "INSERT INTO health_snapshots(id,ts,module,status,score,"
                    "checks_json,detail) VALUES(?,?,?,?,?,?,?)",
                    (f"h_{_secrets.token_hex(5)}", now, result["module"], status,
                     result["score"], json.dumps(result["checks"], default=str),
                     f"{len(result['violations'])} violations"))
        scores = [float(item["score"]) for item in results]
        average = round(sum(scores) / len(scores), 2) if scores else 0.0
        overall = ("healthy" if results and by_status.get("unhealthy", 0) == 0
                   and average >= 85 else
                   "degraded" if average >= 60 else "unhealthy")
        report = {"ts": now, "modules": len(results), "average_score": average,
                  "status": overall, "by_status": by_status,
                  "results": results}
        if persist:
            self._log("snapshot", {"modules": len(results), "average": average,
                                   "status": overall})
        return report

    def _decode(self, row: dict[str, Any]) -> dict[str, Any]:
        try:
            row["checks"] = json.loads(row.get("checks_json") or "[]")
        except ValueError:
            row["checks"] = []
        return row

    def latest(self, module: str | None = None) -> dict[str, Any] | list[dict]:
        if module:
            row = self.db.query_one(
                "SELECT * FROM health_snapshots WHERE module=? "
                "ORDER BY ts DESC, rowid DESC LIMIT 1",
                (str(module).removesuffix(".py"),))
            return self._decode(row) if row else {}
        latest_ts = self.db.query_one(
            "SELECT MAX(ts) AS ts FROM health_snapshots")
        if not latest_ts or not latest_ts.get("ts"):
            return []
        rows = self.db.query(
            "SELECT * FROM health_snapshots WHERE ts=? ORDER BY module",
            (latest_ts["ts"],))
        return [self._decode(row) for row in rows]

    def history(self, module: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        if module:
            rows = self.db.query(
                "SELECT * FROM health_snapshots WHERE module=? "
                "ORDER BY ts DESC, rowid DESC LIMIT ?",
                (str(module).removesuffix(".py"), limit))
        else:
            rows = self.db.query(
                "SELECT * FROM health_snapshots ORDER BY ts DESC, rowid DESC LIMIT ?",
                (limit,))
        return [self._decode(row) for row in rows]

    def status(self) -> dict[str, Any]:
        latest_ts = self.db.query_one(
            "SELECT MAX(ts) AS ts FROM health_snapshots")
        ts = (latest_ts or {}).get("ts") or ""
        rows = self.db.query(
            "SELECT status, COUNT(*) AS total FROM health_snapshots"
            " WHERE ts=? GROUP BY status", (ts,)) if ts else []
        errors = self.db.query_one(
            "SELECT COUNT(*) AS total FROM health_errors WHERE resolved=0") or {}
        return {"modules": len(self._modules()),
                "latest_snapshot": ts,
                "by_status": {row["status"]: int(row["total"]) for row in rows},
                "open_errors": int(errors.get("total") or 0),
                "snapshots": int((self.db.query_one(
                    "SELECT COUNT(*) AS total FROM health_snapshots") or {}
                                  ).get("total") or 0)}
