"""Run the audit engines over a project and merge their findings."""
from __future__ import annotations

from typing import Any

from ..analyzer import ProjectAnalysis
from . import appinfra, code, crypto, defi, exploitability, protocol, wallet, crosschain
from .base import ENGINES, FINDING_STATUSES, SEVERITIES, Finding

_RUNNERS = {
    "code": code.run, "protocol": protocol.run, "crypto": crypto.run, "defi": defi.run,
    "wallet": wallet.run, "crosschain": crosschain.run, "appinfra": appinfra.run,
}


def run_engines(analysis: ProjectAnalysis, engines: list[str] | tuple[str, ...] = ("all",),
                *, program: str = "") -> list[Finding]:
    selected = list(ENGINES) if (not engines or "all" in engines) else [
        e for e in engines if e in ENGINES]
    findings: list[Finding] = []
    for name in selected:
        if name == "exploitability":
            continue
        findings.extend(_RUNNERS[name](analysis))
    findings = merge_findings(findings)
    if "exploitability" in selected or not engines or "all" in engines:
        findings.extend(exploitability.assess_all([f for f in findings if f.status == "CONFIRMED"]))
    for f in findings:
        if not f.finding_id:
            f.assign_id(program)
    return findings


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate by root cause, keeping the highest severity and evidence."""
    merged: dict[str, Finding] = {}
    order = []
    for f in findings:
        key = f.dedup_key()
        if key not in merged:
            merged[key] = f
            order.append(key)
        else:
            existing = merged[key]
            if SEVERITIES.index(f.severity) < SEVERITIES.index(existing.severity):
                f.finding_id = existing.finding_id
                merged[key] = f
    return [merged[k] for k in order]


def summarise(findings: list[Finding]) -> dict[str, Any]:
    by_sev = {s: 0 for s in SEVERITIES}
    by_status = {s: 0 for s in FINDING_STATUSES}
    by_engine: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_status[f.status] = by_status.get(f.status, 0) + 1
        by_engine[f.engine] = by_engine.get(f.engine, 0) + 1
    return {"total": len(findings), "by_severity": by_sev, "by_status": by_status,
            "by_engine": by_engine}
