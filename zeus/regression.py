"""Regression testing engine: metric baselines, comparisons and history.

Baselines are named metric snapshots. Every run compares its metrics against
the named baseline with a relative tolerance and persists detected regressions
and improvements for review.
"""
from __future__ import annotations

import json
import secrets as _secrets
from datetime import datetime, timezone
from typing import Any

__all__ = ["RegressionError", "RegressionTestingEngine"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS regression_baselines(
    name TEXT PRIMARY KEY, metrics_json TEXT NOT NULL DEFAULT '{}',
    revision TEXT DEFAULT '', updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS regression_runs(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, suite TEXT NOT NULL,
    metrics_json TEXT NOT NULL DEFAULT '{}', baseline TEXT DEFAULT '',
    baseline_id TEXT DEFAULT '', passed INTEGER NOT NULL DEFAULT 1,
    regressions_json TEXT NOT NULL DEFAULT '[]',
    improvements_json TEXT NOT NULL DEFAULT '[]', detail TEXT DEFAULT '');
"""

_HIGHER_BETTER = {"pass_rate", "success_rate", "throughput", "fitness",
                  "score", "cache_hit_rate", "coverage"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class RegressionError(RuntimeError):
    """Raised when regression input is invalid."""


class RegressionTestingEngine:
    """Persistent baseline and regression detector."""

    def __init__(self, db, audit=None):
        self.db = db
        self.audit = audit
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
            self.db.audit("regression", event, detail)
        except Exception:
            self.audit = None

    @staticmethod
    def _metrics(metrics: dict[str, Any]) -> dict[str, float]:
        out: dict[str, float] = {}
        for key, value in (metrics or {}).items():
            if isinstance(value, bool):
                continue
            try:
                out[str(key)] = float(value)
            except (TypeError, ValueError):
                continue
        return out

    def set_baseline(self, name: str, metrics: dict[str, Any], *,
                     revision: str = "") -> dict[str, Any]:
        name = str(name or "").strip()
        if not name:
            raise RegressionError("a baseline name is required")
        values = self._metrics(metrics)
        if not values:
            raise RegressionError("baseline metrics are required")
        now = _now()
        payload = json.dumps(values, sort_keys=True)
        baseline_id = f"base_{name}"
        self.db.execute(
            "INSERT INTO regression_baselines(name,metrics_json,revision,updated)"
            " VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET"
            " metrics_json=excluded.metrics_json, revision=excluded.revision,"
            " updated=excluded.updated",
            (name, payload, revision, now))
        self._log("baseline.set", {"name": name, "metrics": values,
                                   "revision": revision})
        record = self.baseline(name) or {}
        record["baseline_id"] = baseline_id
        return record

    def baseline(self, name: str = "default") -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM regression_baselines WHERE name=?",
                                (name,))
        if not row:
            return None
        try:
            row["metrics"] = json.loads(row.get("metrics_json") or "{}")
        except ValueError:
            row["metrics"] = {}
        row["baseline_id"] = f"base_{name}"
        return row

    def baselines(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM regression_baselines ORDER BY name")
        return [self.baseline(row["name"]) or {} for row in rows]

    def compare(self, metrics: dict[str, Any], *, baseline_name: str = "default",
                tolerance: float = 0.05) -> dict[str, Any]:
        values = self._metrics(metrics)
        baseline = self.baseline(baseline_name)
        if baseline is None:
            return {"ok": True, "baseline": baseline_name, "baseline_missing": True,
                    "regressions": [], "improvements": [], "deltas": [],
                    "tolerance": len(values)}
        expected = baseline.get("metrics") or {}
        tolerance = max(0.0, float(tolerance))
        regressions: list[dict[str, Any]] = []
        improvements: list[dict[str, Any]] = []
        deltas: list[dict[str, Any]] = []
        for key, new in sorted(values.items()):
            if key not in expected:
                continue
            old = float(expected[key])
            higher = key in _HIGHER_BETTER
            delta = new - old
            percent = (delta / abs(old) * 100.0) if old else (0.0 if delta == 0 else 100.0)
            entry = {"metric": key, "baseline": old, "current": new,
                     "delta": round(delta, 6), "percent": round(percent, 3),
                     "direction": "higher" if higher else "lower"}
            deltas.append(entry)
            threshold = abs(old) * tolerance
            if higher:
                if delta < -threshold - 1e-12:
                    regressions.append(entry)
                elif delta > threshold + 1e-12:
                    improvements.append(entry)
            else:
                if delta > threshold + 1e-12:
                    regressions.append(entry)
                elif delta < -threshold - 1e-12:
                    improvements.append(entry)
        return {"ok": not regressions, "baseline": baseline_name,
                "baseline_missing": False, "regressions": regressions,
                "improvements": improvements, "deltas": deltas,
                "tolerance": tolerance}

    def run(self, suite: str, metrics: dict[str, Any], *,
            baseline_name: str = "default", tolerance: float = 0.05,
            auto_baseline: bool = True, detail: str = "") -> dict[str, Any]:
        suite = str(suite or "").strip() or "suite"
        values = self._metrics(metrics)
        if baseline_name == "default" and suite:
            baseline_name = suite
        if auto_baseline and self.baseline(baseline_name) is None and values:
            self.set_baseline(baseline_name, values)
        comparison = self.compare(values, baseline_name=baseline_name,
                                  tolerance=tolerance)
        run_id = f"reg_{_secrets.token_hex(5)}"
        now = _now()
        passed = bool(comparison["ok"])
        self.db.execute(
            "INSERT INTO regression_runs(id,ts,suite,metrics_json,baseline,"
            "baseline_id,passed,regressions_json,improvements_json,detail)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (run_id, now, suite, json.dumps(values, sort_keys=True),
             baseline_name, (self.baseline(baseline_name) or {}).get("baseline_id", ""),
             1 if passed else 0,
             json.dumps(comparison["regressions"], sort_keys=True),
             json.dumps(comparison["improvements"], sort_keys=True), detail))
        self._log("run.completed", {"id": run_id, "suite": suite,
                                    "passed": passed,
                                    "regressions": len(comparison["regressions"])})
        return {"id": run_id, "ts": now, "suite": suite, "metrics": values,
                "baseline": baseline_name, "passed": passed,
                "regressions": comparison["regressions"],
                "improvements": comparison["improvements"],
                "deltas": comparison["deltas"],
                "baseline_missing": comparison["baseline_missing"]}

    def record_suite(self, suite: str, passed: int, total: int,
                     duration_ms: float = 0.0, *,
                     baseline_name: str | None = None,
                     tolerance: float = 0.05) -> dict[str, Any]:
        total = max(1, int(total))
        rate = max(0.0, min(1.0, float(passed) / total))
        metrics = {"pass_rate": rate, "duration_ms": float(duration_ms),
                   "tests": float(total)}
        return self.run(suite, metrics,
                        baseline_name=baseline_name or suite,
                        tolerance=tolerance)

    def _decode_run(self, row: dict[str, Any]) -> dict[str, Any]:
        for key, name in (("metrics_json", "metrics"),
                          ("regressions_json", "regressions"),
                          ("improvements_json", "improvements")):
            try:
                row[name] = json.loads(row.get(key) or "null")
            except ValueError:
                row[name] = None
        return row

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        rows = self.db.query(
            "SELECT * FROM regression_runs ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))
        return [self._decode_run(row) for row in rows]

    def regressions(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        return [row for row in self.history(limit=limit) if not row["passed"]]

    def status(self) -> dict[str, Any]:
        runs = self.db.query_one(
            "SELECT COUNT(*) AS total, COALESCE(SUM(passed),0) AS passed "
            "FROM regression_runs") or {}
        baselines = self.db.query_one(
            "SELECT COUNT(*) AS total FROM regression_baselines") or {}
        total = int(runs.get("total") or 0)
        passed = int(runs.get("passed") or 0)
        return {"baselines": int(baselines.get("total") or 0),
                "runs": total, "passed": passed,
                "regressed": total - passed,
                "pass_rate": round(passed / total, 3) if total else 0.0}
