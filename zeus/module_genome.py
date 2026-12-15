"""Module genome manager: genomic representation of every ZEUS module.

Each module is described by structural genes (size, functions, classes,
dependencies) and a content fingerprint. Changes increment a module generation
and are persisted so architectural drift is visible and reproducible.
"""
from __future__ import annotations

import ast
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = ["ModuleGenomeError", "ModuleGenomeManager"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS module_genomes(
    module TEXT PRIMARY KEY, generation INTEGER NOT NULL DEFAULT 1,
    fingerprint TEXT NOT NULL, version TEXT DEFAULT 'v1',
    status TEXT NOT NULL DEFAULT 'current', loc INTEGER NOT NULL DEFAULT 0,
    functions INTEGER NOT NULL DEFAULT 0, classes INTEGER NOT NULL DEFAULT 0,
    imports_json TEXT NOT NULL DEFAULT '[]', genes_json TEXT NOT NULL DEFAULT '{}',
    dependencies_json TEXT NOT NULL DEFAULT '[]', updated TEXT NOT NULL);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ModuleGenomeError(RuntimeError):
    """Raised when a module genome cannot be read."""


class ModuleGenomeManager:
    """Maintains module-level genomes and generation history."""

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
            self.db.audit("module_genome", event, detail)
        except Exception:
            self.audit = None

    def _package_dir(self) -> Path:
        package = self.root / "zeus"
        if (package / "__init__.py").exists():
            return package
        return self.root

    def scan_module(self, path: Path) -> dict[str, Any] | None:
        try:
            data = path.read_bytes()
            source = data.decode("utf-8", errors="replace")
            tree = ast.parse(source)
        except (OSError, SyntaxError):
            return None
        imports: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                base = (node.module or "").split(".")[0]
                if base:
                    imports.append(base)
                for alias in node.names:
                    imports.append(alias.name)
        local = {alias.split(".")[0] for alias in imports}
        internal = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level:
                if node.module:
                    internal.add(node.module.split(".")[0])
                for alias in node.names:
                    internal.add(alias.name)
        dependencies = sorted(local | internal)
        functions = sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for node in tree.body)
        classes = sum(isinstance(node, ast.ClassDef) for node in tree.body)
        genes = {
            "loc": len(source.splitlines()),
            "functions": functions,
            "classes": classes,
            "imports": len(imports),
            "bytes": len(data),
            "public": sorted(node.name for node in tree.body
                             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                  ast.ClassDef))
                             and not node.name.startswith("_"))[:40],
        }
        return {
            "module": path.stem,
            "path": str(path.relative_to(self.root)).replace("\\", "/"),
            "fingerprint": hashlib.sha256(data).hexdigest(),
            "genes": genes, "dependencies": dependencies,
            "imports": sorted(set(imports)),
        }

    def scan(self) -> dict[str, dict[str, Any]]:
        package = self._package_dir()
        out: dict[str, dict[str, Any]] = {}
        for path in sorted(package.glob("*.py")):
            if path.name == "__init__.py":
                continue
            record = self.scan_module(path)
            if record:
                out[record["module"]] = record
        return out

    def sync(self) -> dict[str, Any]:
        scanned = self.scan()
        existing = {row["module"]: row for row in self.db.query(
            "SELECT * FROM module_genomes")}
        now = _now()
        added, changed, unchanged, removed = [], [], 0, []
        for name, record in scanned.items():
            row = existing.get(name)
            if row is None:
                self.db.execute(
                    "INSERT INTO module_genomes(module,generation,fingerprint,version,"
                    "status,loc,functions,classes,imports_json,genes_json,"
                    "dependencies_json,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, 1, record["fingerprint"], "v1", "current",
                     record["genes"]["loc"], record["genes"]["functions"],
                     record["genes"]["classes"], json.dumps(record["imports"]),
                     json.dumps(record["genes"], sort_keys=True),
                     json.dumps(record["dependencies"]), now))
                added.append(name)
            elif row["fingerprint"] != record["fingerprint"]:
                generation = int(row["generation"] or 0) + 1
                self.db.execute(
                    "UPDATE module_genomes SET generation=?, fingerprint=?, version=?,"
                    " status='current', loc=?, functions=?, classes=?, imports_json=?,"
                    " genes_json=?, dependencies_json=?, updated=? WHERE module=?",
                    (generation, record["fingerprint"], f"v{generation}",
                     record["genes"]["loc"], record["genes"]["functions"],
                     record["genes"]["classes"], json.dumps(record["imports"]),
                     json.dumps(record["genes"], sort_keys=True),
                     json.dumps(record["dependencies"]), now, name))
                changed.append({"module": name, "generation": generation})
            else:
                unchanged += 1
        for name, row in existing.items():
            if name not in scanned and row["status"] != "missing":
                generation = int(row["generation"] or 0) + 1
                self.db.execute(
                    "UPDATE module_genomes SET generation=?, version=?, "
                    "status='missing', updated=? WHERE module=?",
                    (generation, f"v{generation}", now, name))
                removed.append(name)
        self._log("genome.sync", {"added": len(added), "changed": len(changed),
                                  "removed": len(removed),
                                  "unchanged": unchanged})
        return {"scanned": len(scanned), "added": added, "changed": changed,
                "removed": removed, "unchanged": unchanged, "ts": now}

    def _decode(self, row: dict[str, Any]) -> dict[str, Any]:
        for key, name in (("imports_json", "imports"),
                          ("genes_json", "genes"),
                          ("dependencies_json", "dependencies")):
            try:
                row[name] = json.loads(row.get(key) or "null")
            except ValueError:
                row[name] = None
        return row

    def genomes(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.db.query(
                "SELECT * FROM module_genomes WHERE status=? ORDER BY module",
                (status,))
        else:
            rows = self.db.query("SELECT * FROM module_genomes ORDER BY module")
        return [self._decode(row) for row in rows]

    def genome(self, module: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM module_genomes WHERE module=?",
                                (str(module).removesuffix(".py"),))
        return self._decode(row) if row else None

    def dependencies(self, module: str, recursive: bool = False) -> list[str]:
        start = self.genome(module)
        if not start:
            raise ModuleGenomeError(f"unknown module: {module}")
        direct = [dep for dep in (start.get("dependencies") or [])
                  if self.genome(dep)]
        if not recursive:
            return direct
        seen: set[str] = set()
        queue = list(direct)
        while queue:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            record = self.genome(current)
            for dep in (record or {}).get("dependencies") or []:
                if dep not in seen and self.genome(dep):
                    queue.append(dep)
        return sorted(seen)

    def diff(self) -> dict[str, Any]:
        scanned = self.scan()
        stored = {row["module"]: row for row in self.genomes()}
        added = sorted(set(scanned) - set(stored))
        removed = sorted(name for name, row in stored.items()
                         if name not in scanned and row["status"] != "missing")
        changed = sorted(name for name in set(scanned) & set(stored)
                         if scanned[name]["fingerprint"] != stored[name]["fingerprint"])
        return {"added": added, "removed": removed, "changed": changed,
                "clean": not added and not removed and not changed}

    def status(self) -> dict[str, Any]:
        rows = self.db.query(
            "SELECT status, COUNT(*) AS total, COALESCE(SUM(generation),0) AS gens"
            " FROM module_genomes GROUP BY status")
        total = sum(int(row["total"]) for row in rows)
        return {"modules": total,
                "by_status": {row["status"]: int(row["total"]) for row in rows},
                "generations": sum(int(row["gens"]) for row in rows)}
