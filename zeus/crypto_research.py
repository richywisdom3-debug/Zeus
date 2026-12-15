"""Autonomous cryptographic research agent.

Turns supplied crypto material into evidence-backed findings and ranked
hypotheses, reusing the deterministic analysers in :mod:`zeus.crypto_engine`
and optionally recording reproducible experiments through ``CryptoLab``.
"""
from __future__ import annotations

import json
import secrets as _secrets
from datetime import datetime, timezone
from typing import Any

from . import crypto_engine as ce
from . import pqc

__all__ = ["CryptoResearchError", "CryptoResearchAgent"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS crypto_research(
    id TEXT PRIMARY KEY, ts TEXT NOT NULL, subject TEXT NOT NULL,
    input_json TEXT NOT NULL DEFAULT '{}', statistics_json TEXT NOT NULL DEFAULT '{}',
    findings_json TEXT NOT NULL DEFAULT '[]', hypotheses_json TEXT NOT NULL DEFAULT '[]',
    confidence REAL NOT NULL DEFAULT 0.0, experiment_id TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'completed');
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CryptoResearchError(RuntimeError):
    """Raised when a research request has no usable material."""


class CryptoResearchAgent:
    """Evidence-driven cryptanalysis and research workflow."""

    def __init__(self, db, lab=None, audit=None):
        self.db = db
        self.lab = lab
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
            self.db.audit("crypto_research", event, detail)
        except Exception:
            self.audit = None

    def _rank(self, report: dict[str, Any]) -> tuple[list[dict], list[dict]]:
        findings: list[dict] = []
        hypotheses: list[dict] = []
        for item in report.get("findings") or []:
            entry = dict(item)
            entry.setdefault("source", "crypto_engine")
            if entry.get("kind") == "confirmed":
                findings.append(entry)
            else:
                hypotheses.append(entry)
        stats = report.get("statistics") or {}
        entropy = float(stats.get("entropy") or 0.0)
        ic = float(stats.get("index_of_coincidence") or 0.0)
        n = int(report.get("input_bytes") or 0)
        if n and entropy >= 7.5:
            hypotheses.append({
                "title": "High-entropy material", "kind": "hypothesis",
                "detail": f"entropy {entropy:.2f} bits/byte over {n} bytes is "
                          "consistent with compressed or encrypted data",
                "confidence": 0.7, "evidence": "statistical",
                "category": "entropy", "source": "research", "data": {"entropy": entropy}})
        if n >= 32 and ic > 0.065:
            hypotheses.append({
                "title": "Substitution-like structure", "kind": "hypothesis",
                "detail": f"index of coincidence {ic:.3f} suggests language-like "
                          "repetition rather than a modern block cipher",
                "confidence": 0.65, "evidence": "statistical",
                "category": "periodicity", "source": "research",
                "data": {"index_of_coincidence": ic}})
        findings.sort(key=lambda item: float(item.get("confidence") or 0.0),
                      reverse=True)
        hypotheses.sort(key=lambda item: float(item.get("confidence") or 0.0),
                        reverse=True)
        return findings, hypotheses

    def investigate(self, text: str, *, title: str = "",
                    classical: bool = False) -> dict[str, Any]:
        raw = str(text or "")
        if not raw.strip():
            raise CryptoResearchError("research material is required")
        report = ce.analyse_text(raw)
        experiment_id = ""
        if classical and self.lab is not None and len(raw) <= 1024:
            lab_report = self.lab.analyse(raw, title or "Crypto research")
            report["classical"] = lab_report.get("classical")
            report["encoding_chain"] = lab_report.get("encoding_chain")
            experiment_id = str(lab_report.get("experiment_id") or "")
        elif self.lab is not None:
            record = getattr(self.lab, "_record", None)
            if callable(record):
                experiment_id = str(record(
                    title or "Crypto research", "research",
                    {"text": raw[:4000], "bytes": len(raw)}, report) or "")
        findings, hypotheses = self._rank(report)
        confidence = max((float(item.get("confidence") or 0.0)
                          for item in findings + hypotheses), default=0.0)
        stats = report.get("statistics") or {}
        research_id = f"CR-{_secrets.token_hex(5)}"
        now = _now()
        subject = (title or "Cryptographic material").strip()[:200]
        self.db.execute(
            "INSERT INTO crypto_research(id,ts,subject,input_json,statistics_json,"
            "findings_json,hypotheses_json,confidence,experiment_id,status)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (research_id, now, subject,
             json.dumps({"bytes": len(raw), "preview": raw[:240]}, sort_keys=True),
             json.dumps(stats, sort_keys=True),
             json.dumps(findings, default=str), json.dumps(hypotheses, default=str),
             round(confidence, 3), experiment_id, "completed"))
        self._log("research.completed", {"id": research_id, "subject": subject,
                                         "confidence": round(confidence, 3),
                                         "findings": len(findings),
                                         "hypotheses": len(hypotheses)})
        return {"id": research_id, "ts": now, "subject": subject,
                "statistics": stats, "findings": findings,
                "hypotheses": hypotheses, "confidence": round(confidence, 3),
                "experiment_id": experiment_id,
                "hashes": report.get("hashes") or {}, "status": "completed"}

    analyse = investigate

    def pqc_status(self, self_test: bool = False) -> dict[str, Any]:
        backend = pqc.backend_status()
        result: dict[str, Any] = {"backend": backend, "self_test": None}
        if self_test:
            try:
                outcome = pqc.self_test()
                result["self_test"] = {
                    "ok": bool(getattr(outcome, "ok", False)),
                    "checks": [{"name": getattr(check, "name", ""),
                                "passed": bool(getattr(check, "ok", getattr(check, "passed", False))),
                                "detail": getattr(check, "detail", "")}
                               for check in getattr(outcome, "checks", ())],
                    "elapsed_ms": round(
                        float(getattr(outcome, "elapsed", 0.0)) * 1000.0, 3)}
            except Exception as exc:
                result["self_test"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        elif self.db is not None:
            rows = self.db.experiments(kind="pqc-selftest", limit=1)
            if rows:
                result["last_experiment"] = {"id": rows[0]["id"],
                                             "ts": rows[0]["ts"]}
        return result

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        rows = self.db.query(
            "SELECT * FROM crypto_research ORDER BY ts DESC, rowid DESC LIMIT ?",
            (limit,))
        for row in rows:
            for key, name in (("input_json", "input"),
                              ("statistics_json", "statistics"),
                              ("findings_json", "findings"),
                              ("hypotheses_json", "hypotheses")):
                try:
                    row[name] = json.loads(row.get(key) or "null")
                except ValueError:
                    row[name] = None
        return rows

    def status(self) -> dict[str, Any]:
        row = self.db.query_one(
            "SELECT COUNT(*) AS total, COALESCE(AVG(confidence),0) AS avg "
            "FROM crypto_research")
        total = int((row or {}).get("total") or 0)
        return {"research": total, "average_confidence":
                round(float((row or {}).get("avg") or 0.0), 3),
                "pqc_available": bool(pqc.backend_status().get("available"))}
