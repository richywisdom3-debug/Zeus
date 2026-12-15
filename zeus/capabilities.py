"""Capability mapping engine.

Maintains a validated registry of ZEUS capabilities and maps each capability
to the modules, genes and verification evidence that implement it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

__all__ = ["CapabilityMappingError", "CapabilityMappingEngine"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS capability_map(
    name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '',
    modules_json TEXT NOT NULL DEFAULT '[]', genes_json TEXT NOT NULL DEFAULT '[]',
    verification TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'partial', score REAL NOT NULL DEFAULT 0.0,
    updated TEXT NOT NULL);
"""

_DEFAULTS: tuple[dict[str, Any], ...] = (
    {"name": "cryptographic_key_intelligence",
     "description": "Key inventory, provenance, rotation and expiry policy",
     "modules": ["key_intel", "secrets"], "genes": ["keys", "inventory", "rotate"],
     "verification": "verified", "evidence": "tests/test_crypto_intel_partials.py"},
    {"name": "cryptographic_integrity_monitoring",
     "description": "Crypto artifact baseline and tamper detection",
     "modules": ["crypto_integrity", "self_protection"],
     "genes": ["baseline", "verify", "status"],
     "verification": "verified", "evidence": "tests/test_crypto_intel_partials.py"},
    {"name": "cryptographic_research",
     "description": "Evidence-backed cryptanalysis hypotheses and experiments",
     "modules": ["crypto_research", "crypto_engine", "crypto_lab", "pqc"],
     "genes": ["investigate", "analyse", "pqc_status"],
     "verification": "verified", "evidence": "tests/test_crypto_intel_partials.py"},
    {"name": "cryptographic_reporting",
     "description": "Crypto assessment artifacts in JSON, Markdown and HTML",
     "modules": ["crypto_report", "reporting", "key_intel", "crypto_integrity"],
     "genes": ["collect", "render", "generate"],
     "verification": "verified", "evidence": "tests/test_crypto_intel_partials.py"},
    {"name": "module_genome_tracking",
     "description": "Per-module genomic representation and generations",
     "modules": ["module_genome", "genome"],
     "genes": ["scan", "sync", "diff"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "capability_mapping",
     "description": "Validated capability registry mapped to modules and genes",
     "modules": ["capabilities", "module_genome"],
     "genes": ["define", "validate", "locate"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "adaptive_optimization",
     "description": "Performance analysis and recorded tuning recommendations",
     "modules": ["optimizer", "performance", "telemetry"],
     "genes": ["analyse", "apply", "history"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "regression_testing",
     "description": "Metric baselines, comparisons and regression detection",
     "modules": ["regression", "fitness_harness", "zdeg"],
     "genes": ["set_baseline", "compare", "run"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "version_genome_lineage",
     "description": "Version snapshots, diffs and rollback targets",
     "modules": ["version_genome", "module_genome", "capabilities"],
     "genes": ["snapshot", "diff", "rollback_target"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "system_health_monitoring",
     "description": "Per-module health checks, scoring and history",
     "modules": ["health", "zdeg", "self_protection"],
     "genes": ["check_module", "snapshot", "record_error"],
     "verification": "verified", "evidence": "tests/test_evolution_partials.py"},
    {"name": "specialized_agent_orchestration",
     "description": "Fourteen specialized agents, routing, chaining and approval",
     "modules": ["specialized_agents", "agents", "orchestrator"],
     "genes": ["dispatch", "route", "chain"],
     "verification": "verified", "evidence": "tests/test_specialized_agents.py"},
    {"name": "remote_kali_execution",
     "description": "Fast remote execution over SSH with LOCAL and Kali hosts",
     "modules": ["engine_service", "transport", "scope"],
     "genes": ["execute", "ssh", "scan"],
     "verification": "verified", "evidence": "tests/test_engine_service.py"},
    {"name": "evolutionary_memory",
     "description": "Genome proposal, sandbox evaluation, promotion and rollback",
     "modules": ["evolution_lab", "genome", "fitness_harness"],
     "genes": ["propose", "evaluate", "promote", "rollback"],
     "verification": "verified", "evidence": "tests/test_evolution_lab.py"},
    {"name": "knowledge_vault",
     "description": "Obsidian-compatible notes, links and search",
     "modules": ["knowledge", "reporting"],
     "genes": ["search", "create", "backlinks"],
     "verification": "verified", "evidence": "tests/test_knowledge.py"},
    {"name": "approval_gating",
     "description": "Fail-closed approval gate for dangerous actions",
     "modules": ["security", "api_boundary", "workspaces"],
     "genes": ["submit", "wait", "decide"],
     "verification": "verified", "evidence": "tests/test_security.py"},
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CapabilityMappingError(RuntimeError):
    """Raised when a capability record is invalid."""


class CapabilityMappingEngine:
    """Stores validated capabilities and maps them onto implementation modules."""

    def __init__(self, db, root: Path | str | None = None, audit=None):
        self.db = db
        self.root = Path(root) if root else Path(__file__).resolve().parents[1]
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
            self.db.audit("capabilities", event, detail)
        except Exception:
            self.audit = None

    @staticmethod
    def _clean_list(values: Iterable[str] | str | None) -> list[str]:
        if values is None:
            return []
        if isinstance(values, str):
            values = [item.strip() for item in values.split(",")]
        return sorted({str(item).strip() for item in values if str(item).strip()})

    def _module_present(self, name: str) -> bool:
        module = str(name).replace(".py", "").strip()
        if not module:
            return False
        candidates = [
            self.root / "zeus" / f"{module}.py",
            self.root / "zeus" / module,
            self.root / f"{module}.py",
            self.root / module,
        ]
        return any(candidate.is_file() or candidate.is_dir()
                   for candidate in candidates)

    def define(self, name: str, *, description: str = "",
               modules: Iterable[str] | str | None = None,
               genes: Iterable[str] | str | None = None,
               verification: str = "", evidence: str = "",
               status: str = "partial", score: float | None = None) -> dict[str, Any]:
        name = str(name or "").strip()
        if not name:
            raise CapabilityMappingError("a capability name is required")
        mods = self._clean_list(modules)
        gene_list = self._clean_list(genes)
        if score is None:
            present = sum(1 for module in mods if self._module_present(module))
            score = round(present / len(mods), 3) if mods else 0.0
            if status == "partial" and score >= 0.8:
                status = "validated" if verification == "verified" else "mapped"
        now = _now()
        self.db.execute(
            "INSERT INTO capability_map(name,description,modules_json,genes_json,"
            "verification,evidence,status,score,updated) VALUES(?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(name) DO UPDATE SET description=excluded.description,"
            " modules_json=excluded.modules_json, genes_json=excluded.genes_json,"
            " verification=excluded.verification, evidence=excluded.evidence,"
            " status=excluded.status, score=excluded.score, updated=excluded.updated",
            (name, description, json.dumps(mods), json.dumps(gene_list),
             verification, evidence, status, float(score), now))
        self._log("capability.defined", {"name": name, "status": status,
                                         "score": float(score)})
        return self.get(name) or {}

    def _decode(self, row: dict[str, Any]) -> dict[str, Any]:
        for key, name in (("modules_json", "modules"), ("genes_json", "genes")):
            try:
                row[name] = json.loads(row.get(key) or "[]")
            except ValueError:
                row[name] = []
        return row

    def get(self, name: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM capability_map WHERE name=?", (name,))
        return self._decode(row) if row else None

    def capabilities(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.db.query(
                "SELECT * FROM capability_map WHERE status=? ORDER BY name",
                (status,))
        else:
            rows = self.db.query("SELECT * FROM capability_map ORDER BY name")
        return [self._decode(row) for row in rows]

    def validate(self, name: str, *, evidence: str = "",
                 verification: str = "verified",
                 module_manager=None) -> dict[str, Any]:
        record = self.get(name)
        if not record:
            raise CapabilityMappingError(f"unknown capability: {name}")
        known: set[str] = set()
        if module_manager is not None:
            known = {row["module"] for row in module_manager.genomes()
                     if row.get("status") != "missing"}
        modules = record.get("modules") or []
        present = [module for module in modules
                   if (module in known if known else self._module_present(module))]
        score = round(len(present) / len(modules), 3) if modules else 0.0
        status = "validated" if score >= 0.8 and verification == "verified" \
            else ("mapped" if score > 0.0 else "unmapped")
        now = _now()
        evidence_text = evidence or record.get("evidence") or ""
        self.db.execute(
            "UPDATE capability_map SET verification=?, evidence=?, status=?,"
            " score=?, updated=? WHERE name=?",
            (verification, evidence_text, status, score, now, name))
        self._log("capability.validated", {"name": name, "status": status,
                                           "score": score})
        return self.get(name) or {}

    def validate_all(self, module_manager=None) -> dict[str, Any]:
        results = [self.validate(row["name"], module_manager=module_manager)
                   for row in self.capabilities()]
        return {"total": len(results),
                "validated": sum(1 for row in results
                                 if row.get("status") == "validated"),
                "results": results}

    def seed_defaults(self, module_manager=None, *, refresh: bool = False) -> dict[str, Any]:
        added = 0
        updated = 0
        for item in _DEFAULTS:
            present = self.get(item["name"]) is not None
            if present and not refresh:
                continue
            self.define(item["name"], description=item.get("description", ""),
                        modules=item.get("modules"), genes=item.get("genes"),
                        verification=item.get("verification", "verified"),
                        evidence=item.get("evidence", ""),
                        status="validated" if item.get("verification") == "verified"
                        else "partial")
            if present:
                updated += 1
            else:
                added += 1
        if module_manager is not None:
            self.validate_all(module_manager)
        return {"added": added, "updated": updated,
                "total": len(self.capabilities())}

    def locate(self, module: str) -> list[dict[str, Any]]:
        target = str(module).removesuffix(".py")
        return [row for row in self.capabilities()
                if target in (row.get("modules") or [])]

    def map(self) -> dict[str, Any]:
        rows = self.capabilities()
        module_index: dict[str, list[str]] = {}
        for row in rows:
            for module in row.get("modules") or []:
                module_index.setdefault(module, []).append(row["name"])
        return {"capabilities": rows, "count": len(rows),
                "modules": {name: sorted(values)
                            for name, values in sorted(module_index.items())}}

    def status(self) -> dict[str, Any]:
        rows = self.db.query(
            "SELECT status, COUNT(*) AS total FROM capability_map GROUP BY status")
        total = sum(int(row["total"]) for row in rows)
        validated = sum(int(row["total"]) for row in rows
                        if row["status"] == "validated")
        return {"capabilities": total, "validated": validated,
                "by_status": {row["status"]: int(row["total"]) for row in rows}}
