"""Version genome manager: lineage of architectural and capability snapshots.

Each snapshot records the module genomes and capability registry at a point in
time, together with a canonical fingerprint and the delta from its parent. The
lineage supports comparison and identifying a rollback target.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from .capabilities import CapabilityMappingEngine
from .module_genome import ModuleGenomeManager

__all__ = ["VersionGenomeError", "VersionGenomeManager"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS version_genomes(
    version TEXT PRIMARY KEY, ts TEXT NOT NULL, parent TEXT DEFAULT '',
    label TEXT DEFAULT '', note TEXT DEFAULT '', fingerprint TEXT NOT NULL,
    modules_json TEXT NOT NULL DEFAULT '{}',
    capabilities_json TEXT NOT NULL DEFAULT '{}',
    changes_json TEXT NOT NULL DEFAULT '{}');
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _number(version: str) -> int:
    text = str(version or "").strip().lower().lstrip("v")
    return int(text) if text.isdigit() else 0


class VersionGenomeError(RuntimeError):
    """Raised when a version snapshot or comparison is invalid."""


class VersionGenomeManager:
    """Persistent lineage of module and capability snapshots."""

    def __init__(self, db, root=None, *, module_manager=None,
                 capability_engine=None, audit=None):
        self.db = db
        self.root = root
        self.module_manager = module_manager or ModuleGenomeManager(db, root)
        self.capability_engine = capability_engine or CapabilityMappingEngine(db, root)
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
            self.db.audit("version_genome", event, detail)
        except Exception:
            self.audit = None

    def _current(self) -> tuple[dict[str, Any], dict[str, Any], str]:
        modules = {
            row["module"]: {"fingerprint": row.get("fingerprint", ""),
                            "generation": int(row.get("generation") or 0),
                            "status": row.get("status", "current")}
            for row in self.module_manager.genomes()}
        capabilities = {
            row["name"]: {"status": row.get("status", ""),
                          "score": float(row.get("score") or 0.0),
                          "modules": row.get("modules") or []}
            for row in self.capability_engine.capabilities()}
        canonical = json.dumps({"modules": modules, "capabilities": capabilities},
                               sort_keys=True, default=str)
        fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return modules, capabilities, fingerprint

    @staticmethod
    def _diff_payload(old_modules: dict[str, Any], old_caps: dict[str, Any],
                      new_modules: dict[str, Any],
                      new_caps: dict[str, Any]) -> dict[str, Any]:
        old_names = set(old_modules)
        new_names = set(new_modules)
        changed_modules = sorted(
            name for name in old_names & new_names
            if (old_modules[name].get("fingerprint")
                != new_modules[name].get("fingerprint")))
        old_cap_names = set(old_caps)
        new_cap_names = set(new_caps)
        changed_caps = sorted(
            name for name in old_cap_names & new_cap_names
            if (old_caps[name].get("status") != new_caps[name].get("status")
                or abs(float(old_caps[name].get("score") or 0.0)
                       - float(new_caps[name].get("score") or 0.0)) > 1e-9))
        return {
            "modules": {"added": sorted(new_names - old_names),
                        "removed": sorted(old_names - new_names),
                        "changed": changed_modules},
            "capabilities": {"added": sorted(new_cap_names - old_cap_names),
                             "removed": sorted(old_cap_names - new_cap_names),
                             "changed": changed_caps},
        }

    def snapshot(self, label: str = "", note: str = "",
                 parent: str = "") -> dict[str, Any]:
        modules, capabilities, fingerprint = self._current()
        latest = self.latest()
        if parent:
            previous = self.get(parent)
            if not previous:
                raise VersionGenomeError(f"unknown parent version: {parent}")
            parent_version = previous["version"]
        elif latest:
            previous = latest
            parent_version = latest["version"]
        else:
            previous = None
            parent_version = ""
        version = f"v{_number(parent_version) + 1}" if parent_version else "v1"
        if previous:
            old_modules = previous.get("modules") or {}
            old_caps = previous.get("capabilities") or {}
            changes = self._diff_payload(old_modules, old_caps, modules, capabilities)
        else:
            changes = {"modules": {"added": sorted(modules), "removed": [],
                                   "changed": []},
                       "capabilities": {"added": sorted(capabilities),
                                        "removed": [], "changed": []}}
        now = _now()
        self.db.execute(
            "INSERT INTO version_genomes(version,ts,parent,label,note,fingerprint,"
            "modules_json,capabilities_json,changes_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (version, now, parent_version, label, note, fingerprint,
             json.dumps(modules, sort_keys=True),
             json.dumps(capabilities, sort_keys=True),
             json.dumps(changes, sort_keys=True)))
        self._log("snapshot.created", {"version": version, "parent": parent_version,
                                       "fingerprint": fingerprint[:16],
                                       "modules": len(modules),
                                       "capabilities": len(capabilities)})
        return self.get(version) or {}

    def _decode(self, row: dict[str, Any]) -> dict[str, Any]:
        for key, name in (("modules_json", "modules"),
                          ("capabilities_json", "capabilities"),
                          ("changes_json", "changes")):
            try:
                row[name] = json.loads(row.get(key) or "null")
            except ValueError:
                row[name] = None
        return row

    def get(self, version: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM version_genomes WHERE version=?",
                                (str(version),))
        return self._decode(row) if row else None

    def versions(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(500, int(limit)))
        rows = self.db.query(
            "SELECT * FROM version_genomes ORDER BY rowid DESC LIMIT ?", (limit,))
        return [self._decode(row) for row in rows]

    def latest(self) -> dict[str, Any] | None:
        row = self.db.query_one(
            "SELECT * FROM version_genomes ORDER BY rowid DESC LIMIT 1")
        return self._decode(row) if row else None

    def diff(self, old_version: str, new_version: str | None = None) -> dict[str, Any]:
        old = self.get(old_version)
        if not old:
            raise VersionGenomeError(f"unknown version: {old_version}")
        new = self.get(new_version) if new_version else self.latest()
        if not new:
            raise VersionGenomeError(f"unknown version: {new_version}")
        changes = self._diff_payload(old.get("modules") or {},
                                     old.get("capabilities") or {},
                                     new.get("modules") or {},
                                     new.get("capabilities") or {})
        changes.update({
            "from": old["version"], "to": new["version"],
            "fingerprint_changed": old["fingerprint"] != new["fingerprint"],
            "identical": old["fingerprint"] == new["fingerprint"]})
        return changes

    def lineage(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(1000, int(limit)))
        rows = self.db.query(
            "SELECT version, ts, parent, label, note, fingerprint "
            "FROM version_genomes ORDER BY rowid ASC LIMIT ?", (limit,))
        return rows

    def rollback_target(self, version: str | None = None) -> dict[str, Any]:
        target = self.get(version) if version else self.latest()
        if not target:
            raise VersionGenomeError("no version snapshot available")
        return {"version": target["version"], "ts": target["ts"],
                "fingerprint": target["fingerprint"],
                "modules": target.get("modules") or {},
                "capabilities": target.get("capabilities") or {},
                "parent": target.get("parent", ""),
                "note": "Verify the fingerprint, then restore or promote the "
                        "matching genome from evolution rollbacks."}

    def status(self) -> dict[str, Any]:
        count = self.db.query_one("SELECT COUNT(*) AS total FROM version_genomes") or {}
        latest = self.latest()
        return {"versions": int(count.get("total") or 0),
                "latest": (latest or {}).get("version", ""),
                "latest_fingerprint": (latest or {}).get("fingerprint", ""),
                "lineage": len(self.lineage(limit=1000))}
