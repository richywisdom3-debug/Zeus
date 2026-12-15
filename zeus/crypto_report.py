"""Cryptographic reporting engine.

Aggregates key inventory, integrity verification, research history,
reproducible experiments and PQC backend status into JSON, Markdown or HTML
artifacts suitable for an engagement report.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import pqc
from .crypto_integrity import CryptoIntegrityMonitor
from .key_intel import KeyIntelligenceManager

__all__ = ["CryptoReportError", "CryptoReportEngine"]

_FORMATS = {"md": "md", "markdown": "md", "json": "json", "html": "html"}
_EXTENSIONS = {"md": ".md", "json": ".json", "html": ".html"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CryptoReportError(RuntimeError):
    """Raised when a crypto report cannot be produced."""


class CryptoReportEngine:
    """Builds reproducible cryptographic assessment artifacts."""

    def __init__(self, db, root: Path | str | None = None,
                 key_manager: KeyIntelligenceManager | None = None,
                 integrity: CryptoIntegrityMonitor | None = None, audit=None):
        self.db = db
        self.root = Path(root) if root else Path(__file__).resolve().parents[1]
        self.keys = key_manager or KeyIntelligenceManager(db)
        self.integrity = integrity or CryptoIntegrityMonitor(db, self.root)
        self.audit = audit
        db.execute(
            "CREATE TABLE IF NOT EXISTS crypto_research("
            "id TEXT PRIMARY KEY, ts TEXT NOT NULL, subject TEXT NOT NULL,"
            "input_json TEXT NOT NULL DEFAULT '{}', statistics_json TEXT NOT NULL DEFAULT '{}',"
            "findings_json TEXT NOT NULL DEFAULT '[]', hypotheses_json TEXT NOT NULL DEFAULT '[]',"
            "confidence REAL NOT NULL DEFAULT 0.0, experiment_id TEXT DEFAULT '',"
            "status TEXT NOT NULL DEFAULT 'completed')")

    def _log(self, event: str, detail: dict[str, Any]) -> None:
        if self.audit is not None:
            try:
                self.audit(event, detail)
            except Exception:
                self.audit = None
        try:
            self.db.audit("crypto_report", event, detail)
        except Exception:
            self.audit = None

    def collect(self, project_id: str | None = None) -> dict[str, Any]:
        experiments = self.db.experiments(limit=500)
        project_experiments = [row for row in experiments
                               if not project_id or row.get("project_id") in ("", project_id)]
        by_kind: dict[str, int] = {}
        for row in experiments:
            kind = str(row.get("kind") or "unknown")
            by_kind[kind] = by_kind.get(kind, 0) + 1
        key_inventory = self.keys.inventory()
        integrity = self.integrity.verify()
        research = self.db.query(
            "SELECT id, ts, subject, confidence FROM crypto_research "
            "ORDER BY ts DESC, rowid DESC LIMIT 25")
        integrity_history = self.db.query(
            "SELECT path, sha256, status, checked_ts FROM crypto_integrity "
            "ORDER BY path LIMIT 100")
        summary = {
            "keys": key_inventory.get("total", 0),
            "keys_expired": key_inventory.get("expired", 0),
            "experiments": len(project_experiments),
            "research": len(research),
            "integrity_clean": bool(integrity.get("clean")),
        }
        return {
            "generated": _now(), "project_id": project_id or "",
            "summary": summary,
            "key_inventory": key_inventory,
            "integrity": integrity,
            "integrity_artifacts": integrity_history,
            "research": research,
            "experiments": {
                "total": len(experiments), "by_kind": by_kind,
                "recent": [{"id": row.get("id"), "ts": row.get("ts"),
                            "title": row.get("title"), "kind": row.get("kind"),
                            "fingerprint": row.get("fingerprint")}
                           for row in experiments[:25]]},
            "pqc": pqc.backend_status(),
        }

    def render_markdown(self, data: dict[str, Any]) -> str:
        summary = data.get("summary") or {}
        lines = [
            "# ZEUS Cryptographic Assessment",
            "",
            f"Generated: {data.get('generated', '')}",
            "",
            "## Summary",
            "",
            f"- Keys tracked: {summary.get('keys', 0)} "
            f"(expired: {summary.get('keys_expired', 0)})",
            f"- Experiments recorded: {summary.get('experiments', 0)}",
            f"- Research records: {summary.get('research', 0)}",
            f"- Integrity clean: {summary.get('integrity_clean')}",
            "",
            "## Key inventory",
            "",
            "| Name | Algorithm | Status | Expires | Uses |",
            "| --- | --- | --- | --- | --- |",
        ]
        for row in (data.get("key_inventory") or {}).get("keys") or []:
            lines.append(
                f"| {row.get('name', '')} | {row.get('algorithm', '')} | "
                f"{row.get('status', '')} | {row.get('expires', '')} | "
                f"{row.get('usage_count', 0)} |")
        if not (data.get("key_inventory") or {}).get("keys"):
            lines.append("| _(none)_ | | | | |")
        integrity = data.get("integrity") or {}
        lines += [
            "", "## Integrity", "",
            f"- Clean: {integrity.get('clean')}",
            f"- Changed: {len(integrity.get('changed') or [])}",
            f"- Missing: {len(integrity.get('missing') or [])}",
            f"- Added: {len(integrity.get('added') or [])}",
            "", "## Research", "",
        ]
        if data.get("research"):
            for row in data["research"]:
                lines.append(f"- {row.get('ts', '')} — {row.get('subject', '')} "
                             f"(confidence {row.get('confidence', 0)})")
        else:
            lines.append("- _(none)_")
        lines += ["", "## Experiments", ""]
        for kind, count in sorted((data.get("experiments") or {}).get("by_kind", {}).items()):
            lines.append(f"- {kind}: {count}")
        if not (data.get("experiments") or {}).get("by_kind"):
            lines.append("- _(none)_")
        lines += ["", "## Post-quantum", "",
                  f"- Backend available: {(data.get('pqc') or {}).get('available')}",
                  ""]
        return "\n".join(lines)

    def render_html(self, data: dict[str, Any]) -> str:
        def esc(value: Any) -> str:
            return html.escape("" if value is None else str(value))

        summary = data.get("summary") or {}
        rows = "".join(
            f"<tr><td>{esc(row.get('name'))}</td><td>{esc(row.get('algorithm'))}</td>"
            f"<td>{esc(row.get('status'))}</td><td>{esc(row.get('expires'))}</td>"
            f"<td>{esc(row.get('usage_count'))}</td></tr>"
            for row in (data.get("key_inventory") or {}).get("keys") or [])
        if not rows:
            rows = "<tr><td colspan='5'>none</td></tr>"
        integrity = data.get("integrity") or {}
        research = "".join(
            f"<li>{esc(row.get('ts'))} — {esc(row.get('subject'))} "
            f"(confidence {esc(row.get('confidence'))})</li>"
            for row in data.get("research") or []) or "<li>none</li>"
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>ZEUS Cryptographic Assessment</title>"
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;}"
            "table{border-collapse:collapse;width:100%;}td,th{border:1px solid #444;"
            "padding:.4rem;text-align:left;}code{background:#222;padding:.1rem;}</style>"
            "</head><body>"
            "<h1>ZEUS Cryptographic Assessment</h1>"
            f"<p>Generated: {esc(data.get('generated'))}</p>"
            "<h2>Summary</h2><ul>"
            f"<li>Keys tracked: {esc(summary.get('keys', 0))} "
            f"(expired: {esc(summary.get('keys_expired', 0))})</li>"
            f"<li>Experiments recorded: {esc(summary.get('experiments', 0))}</li>"
            f"<li>Research records: {esc(summary.get('research', 0))}</li>"
            f"<li>Integrity clean: {esc(summary.get('integrity_clean'))}</li>"
            "</ul><h2>Key inventory</h2>"
            "<table><thead><tr><th>Name</th><th>Algorithm</th><th>Status</th>"
            f"<th>Expires</th><th>Uses</th></tr></thead><tbody>{rows}</tbody></table>"
            "<h2>Integrity</h2><ul>"
            f"<li>Clean: {esc(integrity.get('clean'))}</li>"
            f"<li>Changed: {len(integrity.get('changed') or [])}</li>"
            f"<li>Missing: {len(integrity.get('missing') or [])}</li>"
            f"<li>Added: {len(integrity.get('added') or [])}</li></ul>"
            f"<h2>Research</h2><ul>{research}</ul>"
            "<h2>Experiments</h2><ul>"
            + "".join(f"<li>{esc(kind)}: {esc(count)}</li>" for kind, count in
                      sorted((data.get("experiments") or {}).get("by_kind", {}).items()))
            + "</ul><h2>Post-quantum</h2>"
            f"<p>Backend available: {esc((data.get('pqc') or {}).get('available'))}</p>"
            "</body></html>"
        )

    def render(self, fmt: str = "md", data: dict[str, Any] | None = None,
               project_id: str | None = None) -> str:
        fmt = str(fmt or "md").lower()
        if fmt not in _FORMATS:
            raise CryptoReportError(f"unsupported format: {fmt}")
        payload = data if data is not None else self.collect(project_id)
        canonical = _FORMATS[fmt]
        if canonical == "json":
            return json.dumps(payload, indent=2, sort_keys=True, default=str)
        if canonical == "html":
            return self.render_html(payload)
        return self.render_markdown(payload)

    def generate(self, fmt: str = "md", *, output_dir: str | Path | None = None,
                 project_id: str | None = None, report_id: str = "") -> Path:
        fmt = str(fmt or "md").lower()
        if fmt not in _FORMATS:
            raise CryptoReportError(f"unsupported format: {fmt}")
        canonical = _FORMATS[fmt]
        data = self.collect(project_id)
        body = self.render(fmt, data=data)
        directory = Path(output_dir) if output_dir else self.root / "artifacts"
        directory.mkdir(parents=True, exist_ok=True)
        name = report_id or f"crypto-assessment-{datetime.now():%Y%m%d-%H%M%S}"
        clean = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in name)
        path = directory / f"{clean}{_EXTENSIONS[canonical]}"
        path.write_text(body, encoding="utf-8", newline="\n")
        self._log("report.generated", {"path": str(path), "format": canonical,
                                       "keys": (data.get("summary") or {}).get("keys", 0)})
        return path

    def status(self) -> dict[str, Any]:
        keys = self.keys.status()
        integrity = self.integrity.status()
        experiments = self.db.query_one(
            "SELECT COUNT(*) AS total FROM crypto_experiments")
        research = self.db.query_one(
            "SELECT COUNT(*) AS total FROM crypto_research")
        return {"keys": keys, "integrity": integrity,
                "experiments": int((experiments or {}).get("total") or 0),
                "research": int((research or {}).get("total") or 0)}
