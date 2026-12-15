"""Adaptive optimization engine.

Analyses performance metrics against ZEUS thresholds, produces prioritized
recommendations and records every applied tuning with its rationale so changes
stay attributable and reversible.
"""
from __future__ import annotations

import json
import secrets as _secrets
from datetime import datetime, timezone
from typing import Any

__all__ = ["AdaptiveOptimizationError", "AdaptiveOptimizationEngine"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS optimization_runs(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, subject TEXT NOT NULL,
    metrics_json TEXT NOT NULL DEFAULT '{}',
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    score REAL NOT NULL DEFAULT 0.0, applied_json TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS optimization_tunings(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, parameter TEXT NOT NULL,
    old_value TEXT DEFAULT '', new_value TEXT DEFAULT '', rationale TEXT DEFAULT '',
    metrics_json TEXT NOT NULL DEFAULT '{}', run_id TEXT DEFAULT '');
"""

_TARGETS = {
    "dispatch_ms": 2.0, "p95_ms": 2.0, "cpu_percent": 85.0,
    "memory_mb": 1024.0, "error_rate": 0.01, "scan_seconds": 30.0,
}
_HIGHER_BETTER = {"throughput", "cache_hit_rate", "pass_rate"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class AdaptiveOptimizationError(RuntimeError):
    """Raised when optimization input or a tuning is invalid."""


class AdaptiveOptimizationEngine:
    """Evidence-based optimization analysis and tuning ledger."""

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
            self.db.audit("optimizer", event, detail)
        except Exception:
            self.audit = None

    @staticmethod
    def _metrics(metrics: dict[str, Any] | None) -> dict[str, float]:
        out: dict[str, float] = {}
        for key, value in (metrics or {}).items():
            if isinstance(value, bool):
                continue
            try:
                out[str(key)] = float(value)
            except (TypeError, ValueError):
                continue
        return out

    def _recommend(self, metrics: dict[str, float]) -> tuple[list[dict], float]:
        recommendations: list[dict] = []
        penalties = 0.0
        checks = (
            ("dispatch_ms", "hot-path-dispatch", "reduce dispatch/status overhead "
             "caching registry lookups and avoiding I/O in handlers"),
            ("p95_ms", "tail-latency", "trim tail latency with bounded queues and "
             "cached hot paths"),
            ("cpu_percent", "cpu-pressure", "lower worker concurrency or batch "
             "expensive analysis"),
            ("memory_mb", "memory-pressure", "trim caches and stream large results"),
            ("error_rate", "error-rate", "fix failing actions before tuning speed"),
            ("scan_seconds", "scan-duration", "tune worker pool and scanner timing"),
        )
        for key, parameter, action in checks:
            if key not in metrics:
                continue
            value = metrics[key]
            target = _TARGETS[key]
            if key in _HIGHER_BETTER:
                if value < target:
                    gap = (target - value) / max(target, 1e-9)
                    penalties += gap * 15.0
                    recommendations.append({
                        "parameter": parameter, "metric": key,
                        "current": value, "target": target,
                        "priority": "high" if gap > 0.5 else "medium",
                        "action": action, "expected_gain": round(gap, 3)})
            elif value > target:
                gap = (value - target) / max(target, 1e-9)
                penalties += gap * 15.0
                recommendations.append({
                    "parameter": parameter, "metric": key,
                    "current": value, "target": target,
                    "priority": "high" if value > target * 1.5 else "medium",
                    "action": action, "expected_gain": round(min(gap, 1.0), 3)})
        if not metrics:
            recommendations.append({
                "parameter": "metrics", "metric": "coverage", "current": 0,
                "target": 1, "priority": "low",
                "action": "capture dispatch, cpu, memory and error metrics",
                "expected_gain": 0.0})
            penalties += 10.0
        if "dispatch_ms" in metrics and "p95_ms" in metrics \
                and metrics["dispatch_ms"] > 0 and metrics["p95_ms"] > \
                metrics["dispatch_ms"] * 3:
            recommendations.append({
                "parameter": "tail-latency", "metric": "p95_ms",
                "current": metrics["p95_ms"], "target": metrics["dispatch_ms"] * 3,
                "priority": "medium",
                "action": "investigate first-call imports and blocking I/O",
                "expected_gain": 0.2})
            penalties += 5.0
        score = round(max(0.0, 100.0 - penalties), 2)
        recommendations.sort(key=lambda item: (
            {"high": 0, "medium": 1, "low": 2}.get(item["priority"], 3),
            -float(item["expected_gain"])))
        return recommendations, score

    def analyse(self, metrics: dict[str, Any] | None = None, *,
                subject: str = "system") -> dict[str, Any]:
        values = self._metrics(metrics)
        recommendations, score = self._recommend(values)
        run_id = f"opt_{_secrets.token_hex(5)}"
        now = _now()
        self.db.execute(
            "INSERT INTO optimization_runs(id,ts,subject,metrics_json,"
            "recommendations_json,score) VALUES(?,?,?,?,?,?)",
            (run_id, now, subject, json.dumps(values, sort_keys=True),
             json.dumps(recommendations, sort_keys=True), score))
        self._log("analysis.completed", {"id": run_id, "subject": subject,
                                         "score": score,
                                         "recommendations": len(recommendations)})
        return {"id": run_id, "ts": now, "subject": subject,
                "metrics": values, "recommendations": recommendations,
                "score": score}

    def tune(self, parameter: str, value: Any, *, rationale: str = "",
             old_value: Any = None, metrics: dict[str, Any] | None = None,
             run_id: str = "") -> dict[str, Any]:
        parameter = str(parameter or "").strip()
        if not parameter:
            raise AdaptiveOptimizationError("a tuning parameter is required")
        values = self._metrics(metrics)
        tuning_id = f"tune_{_secrets.token_hex(5)}"
        now = _now()
        old_text = "" if old_value is None else str(old_value)
        new_text = str(value)
        self.db.execute(
            "INSERT INTO optimization_tunings(id,ts,parameter,old_value,new_value,"
            "rationale,metrics_json,run_id) VALUES(?,?,?,?,?,?,?,?)",
            (tuning_id, now, parameter, old_text, new_text, rationale,
             json.dumps(values, sort_keys=True), run_id))
        try:
            self.db.execute(
                "INSERT INTO meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (f"optimizer.{parameter}", json.dumps(value, default=str)))
        except Exception:
            self.audit = None
        self._log("tuning.applied", {"id": tuning_id, "parameter": parameter,
                                     "old": old_text, "new": new_text,
                                     "rationale": rationale})
        return {"id": tuning_id, "ts": now, "parameter": parameter,
                "old_value": old_text, "new_value": new_text,
                "rationale": rationale, "metrics": values, "run_id": run_id}

    def apply(self, run_id: str, rationale: str = "") -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM optimization_runs WHERE id=?", (run_id,))
        if not row:
            raise AdaptiveOptimizationError(f"unknown optimization run: {run_id}")
        try:
            recommendations = json.loads(row.get("recommendations_json") or "[]")
        except ValueError:
            recommendations = []
        applied = [self.tune(item["parameter"], item.get("target", 0),
                             rationale=rationale or item.get("action", ""),
                             old_value=item.get("current"), run_id=run_id)
                   for item in recommendations
                   if item.get("parameter") not in ("metrics",)]
        self.db.execute("UPDATE optimization_runs SET applied_json=? WHERE id=?",
                        (json.dumps([item["id"] for item in applied]), run_id))
        return {"run_id": run_id, "applied": applied, "count": len(applied)}

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        rows = self.db.query(
            "SELECT * FROM optimization_runs ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))
        for row in rows:
            for key, name in (("metrics_json", "metrics"),
                              ("recommendations_json", "recommendations"),
                              ("applied_json", "applied")):
                try:
                    row[name] = json.loads(row.get(key) or "null")
                except ValueError:
                    row[name] = None
        return rows

    def tunings(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        rows = self.db.query(
            "SELECT * FROM optimization_tunings ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))
        for row in rows:
            try:
                row["metrics"] = json.loads(row.get("metrics_json") or "{}")
            except ValueError:
                row["metrics"] = {}
        return rows

    def status(self) -> dict[str, Any]:
        runs = self.db.query_one(
            "SELECT COUNT(*) AS total, COALESCE(AVG(score),0) AS avg "
            "FROM optimization_runs") or {}
        tunings = self.db.query_one(
            "SELECT COUNT(*) AS total FROM optimization_tunings") or {}
        return {"runs": int(runs.get("total") or 0),
                "average_score": round(float(runs.get("avg") or 0.0), 2),
                "tunings": int(tunings.get("total") or 0),
                "thresholds": dict(_TARGETS)}
