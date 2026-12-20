"""Language-agnostic project analysis: inventory, dependencies, call graph, ledger.

Works over any directory of source files. Solidity files are indexed with the
structural parser; every other file is a plain text file with an import-style
dependency scan. The result is a :class:`ProjectAnalysis` that the engines and
the exploit planner read.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .srcparse.solidity import ContractInfo, FunctionInfo, SourceFile, parse_source

__all__ = ["SourceUnit", "ProjectAnalysis", "analyze_project", "project_files",
           "LANGUAGE_BY_SUFFIX", "dependency_map", "call_graph"]

LANGUAGE_BY_SUFFIX = {
    ".sol": "solidity", ".vy": "vyper", ".cairo": "cairo", ".move": "move",
    ".rs": "rust", ".go": "go", ".py": "python", ".js": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript",
    ".java": "java", ".kt": "kotlin", ".c": "c", ".h": "c", ".cpp": "cpp",
    ".cc": "cpp", ".html": "html", ".json": "json", ".toml": "toml",
    ".yaml": "yaml", ".yml": "yaml", ".md": "markdown",
}
SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "out", "__pycache__",
             ".venv", "venv", ".pytest_cache", "artifacts", "cache", "coverage"}
MAX_FILE_BYTES = 2_000_000

_IMPORT_RX = {
    "python": re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.,\s]+))", re.M),
    "javascript": re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""),
    "typescript": re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)|import\s+['"]([^'"]+)['"])"""),
    "rust": re.compile(r"^\s*(?:use|extern\s+crate)\s+([\w:]+)", re.M),
    "go": re.compile(r"""^\s*(?:import\s+)?(?:\w+\s+)?"([^"]+)"\s*$|^\s*import\s+"([^"]+)" """, re.M),
}


@dataclass
class SourceUnit:
    path: str                      # relative posix path
    language: str
    text: str
    sha256: str
    lines: int
    solidity: SourceFile | None = None
    imports: list[str] = field(default_factory=list)

    @property
    def functions(self) -> list[FunctionInfo]:
        if not self.solidity:
            return []
        out: list[FunctionInfo] = []
        for c in self.solidity.contracts:
            out.extend(c.functions)
        out.extend(self.solidity.functions)
        return out


@dataclass
class ProjectAnalysis:
    root: str
    units: list[SourceUnit] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    language_counts: dict[str, int] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)

    @property
    def contracts(self) -> list[ContractInfo]:
        return [c for u in self.units if u.solidity for c in u.solidity.contracts]

    @property
    def functions(self) -> list[FunctionInfo]:
        out: list[FunctionInfo] = []
        for unit in self.units:
            out.extend(unit.functions)
        return out

    def contract(self, name: str) -> ContractInfo | None:
        for c in self.contracts:
            if c.name == name:
                return c
        return None

    def unit(self, rel: str) -> SourceUnit | None:
        for u in self.units:
            if u.path == rel or u.path.endswith("/" + rel):
                return u
        return None

    def file_of_contract(self, name: str) -> str:
        c = self.contract(name)
        return c.file if c else ""

    def functions_qualified(self) -> list[str]:
        return [f"{f.contract}.{f.name}" if f.contract else f.name for f in self.functions]

    def ancestors(self, contract_name: str) -> list[str]:
        """Base contracts resolved in the project, depth first."""
        seen: list[str] = []
        pending = list(self.contract(contract_name).bases) if self.contract(contract_name) else []
        while pending:
            name = pending.pop(0)
            if name in seen:
                continue
            info = self.contract(name)
            if info is not None:
                seen.append(name)
                pending.extend(info.bases)
        return seen

    def reachable_functions(self, contract_name: str, *, include_internal: bool = True) -> list[FunctionInfo]:
        """Functions visible in ``contract_name`` (own and inherited, overridden once)."""
        order = [contract_name, *self.ancestors(contract_name)]
        chosen: dict[str, FunctionInfo] = {}
        for name in order:
            info = self.contract(name)
            if info is None:
                continue
            for fn in info.functions:
                if not include_internal and not fn.is_external_visible:
                    continue
                key = fn.name if fn.kind == "function" else f"{fn.kind}:"
                if key not in chosen:
                    chosen[key] = fn
        return list(chosen.values())

    def reachable_state_vars(self, contract_name: str) -> list[str]:
        names: list[str] = []
        for name in [contract_name, *self.ancestors(contract_name)]:
            info = self.contract(name)
            if info:
                names.extend(v.name for v in info.state_vars)
        return names

    def all_identifiers_for_contract(self, contract_name: str) -> set[str]:
        info = self.contract(contract_name)
        if info is None:
            return set()
        return set(self.reachable_state_vars(contract_name)) | {f.name for f in info.functions}

    def summary(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files": len(self.units),
            "languages": dict(self.language_counts),
            "solidity_contracts": len(self.contracts),
            "solidity_functions": sum(len(c.functions) for c in self.contracts),
            "functions": len(self.functions),
            "skipped": len(self.skipped),
        }


def project_files(root: Path) -> tuple[list[Path], list[dict]]:
    files: list[Path] = []
    skipped: list[dict] = []
    root = Path(root)
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"stat: {exc}"})
            continue
        if size > MAX_FILE_BYTES:
            skipped.append({"path": str(path), "reason": f"too large ({size} bytes)"})
            continue
        files.append(path)
    return files, skipped


def _imports_of(language: str, text: str) -> list[str]:
    rx = _IMPORT_RX.get(language)
    if rx is None:
        return []
    found: list[str] = []
    for m in rx.finditer(text):
        for g in m.groups():
            if not g:
                continue
            if language in ("python",):
                for part in re.split(r"[,\s]+", g):
                    if part:
                        found.append(part)
            elif language == "go":
                found.append(g)
            else:
                found.append(g)
    return found


def analyze_project(root: str | Path, *, include: Iterable[str] | None = None,
                    exclude: Iterable[str] | None = None) -> ProjectAnalysis:
    """Read every text source under ``root`` and return the analysis."""
    root_path = Path(root).expanduser().resolve()
    analysis = ProjectAnalysis(root=str(root_path))
    files, skipped = project_files(root_path)
    analysis.skipped.extend(skipped)
    for path in files:
        rel = path.relative_to(root_path).as_posix()
        if exclude and any(re.search(pat, rel) for pat in exclude):
            analysis.skipped.append({"path": rel, "reason": "excluded"})
            continue
        if include and not any(re.search(pat, rel) for pat in include):
            analysis.skipped.append({"path": rel, "reason": "not in include filters"})
            continue
        language = LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        try:
            raw = path.read_bytes()
        except OSError as exc:
            analysis.skipped.append({"path": rel, "reason": f"read: {exc}"})
            continue
        if b"\x00" in raw[:4096]:
            analysis.skipped.append({"path": rel, "reason": "binary"})
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
        if language is None:
            language = "text"
        sha = hashlib.sha256(raw).hexdigest()
        unit = SourceUnit(path=rel, language=language, text=text, sha256=sha,
                          lines=text.count("\n") + 1)
        if language == "solidity":
            unit.solidity = parse_source(text, rel)
            unit.imports = list(unit.solidity.imports)
        elif language not in ("json", "toml", "yaml", "markdown", "html", "text"):
            unit.imports = _imports_of(language, text)
        analysis.units.append(unit)
        analysis.language_counts[language] = analysis.language_counts.get(language, 0) + 1
    analysis.coverage = {
        "files_scanned": len(analysis.units),
        "files_skipped": len(analysis.skipped),
        "note": "every file was either parsed or listed with a reason in skipped",
    }
    return analysis


def dependency_map(analysis: ProjectAnalysis) -> dict[str, list[str]]:
    """Map each unit's relative path to the imports it declares."""
    return {u.path: list(u.imports) for u in analysis.units}


_CALL_RX = re.compile(r"(?<![\w])([A-Za-z_]\w*)\s*\(")
_NON_CALLS = {"if", "for", "while", "require", "assert", "revert", "return", "emit", "new",
              "delete", "keccak256", "abi", "type", "super", "msg", "this", "event", "error",
              "returns", "function", "catch", "try", "unchecked", "assembly", "using", "let", "payable"}


def call_graph(analysis: ProjectAnalysis, contract_name: str) -> dict[str, list[str]]:
    """Function name -> list of functions (same contract or inherited) it calls."""
    visible = {f.name for f in analysis.reachable_functions(contract_name)}
    edges: dict[str, list[str]] = {}
    for fn in analysis.reachable_functions(contract_name):
        key = fn.name if fn.kind == "function" else f"{fn.kind}()"
        callees: list[str] = []
        for m in _CALL_RX.finditer(fn.body):
            name = m.group(1)
            if name in visible and name != fn.name and name not in _NON_CALLS:
                if name not in callees:
                    callees.append(name)
        edges[key] = callees
        fn.calls = callees
        fn.external_calls = [name for name in ("call", "delegatecall", "staticcall", "send",
                                               "transfer", "transferFrom")
                             if re.search(rf"\.{name}\s*[\(\{{]", fn.body)]
    return edges
