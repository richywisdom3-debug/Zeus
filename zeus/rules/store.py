"""YAML rule loading and matching."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

try:  # PyYAML is optional at runtime; a tiny JSON-subset reader is the fallback.
    import yaml as _yaml
except Exception:  # pragma: no cover - environment without PyYAML
    _yaml = None

__all__ = ["Rule", "RuleStore", "load_yaml", "dump_yaml", "default_rule_dirs",
           "builtin_rule_dir", "user_rule_dir", "rule_store"]

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Rule:
    id: str
    title: str
    regex: str
    severity: str = "medium"
    languages: list[str] = field(default_factory=lambda: ["any"])
    message: str = ""
    source: str = "builtin"

    def compiled(self) -> re.Pattern:
        return re.compile(self.regex, re.M)


@dataclass
class RuleMatch:
    rule: Rule
    line: int
    snippet: str


def load_yaml(text: str) -> object:
    """Parse YAML (PyYAML when present, otherwise JSON-compatible subset)."""
    if _yaml is not None:
        return _yaml.safe_load(text)
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        return json.loads(stripped)
    raise ValueError("PyYAML is not installed and the document is not JSON")


def dump_yaml(data: object) -> str:
    if _yaml is not None:
        return _yaml.safe_dump(data, sort_keys=False)
    return json.dumps(data, indent=2)


def builtin_rule_dir() -> Path:
    """``config/rules`` next to the ``zeus`` package (or the YAML shipped inside)."""
    here = Path(__file__).resolve()
    candidate = here.parents[2] / "config" / "rules"
    if candidate.is_dir():
        return candidate
    return here.parent / "catalogue"


def user_rule_dir() -> Path:
    base = os.environ.get("ZEUS_DATA_DIR")
    if base:
        return Path(base) / "rules"
    return Path.home() / ".local" / "share" / "zeus" / "rules"


def default_rule_dirs() -> list[Path]:
    dirs = [builtin_rule_dir(), user_rule_dir()]
    extra = os.environ.get("ZEUS_RULES_DIR", "")
    if extra:
        dirs.extend(Path(p) for p in extra.split(os.pathsep) if p)
    return dirs


class RuleStore:
    def __init__(self, directories: Iterable[Path] | None = None):
        self.directories = list(directories) if directories is not None else default_rule_dirs()
        self.rules: list[Rule] = []
        self.errors: list[str] = []
        self.reload()

    def reload(self) -> None:
        rules: dict[str, Rule] = {}
        self.errors = []
        for directory in self.directories:
            if not directory.is_dir():
                continue
            for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))
                               + list(directory.glob("*.json"))):
                try:
                    text = path.read_text(encoding="utf-8")
                    data = load_yaml(text) if path.suffix != ".json" else json.loads(text)
                except Exception as exc:
                    self.errors.append(f"{path}: {exc}")
                    continue
                entries = data.get("rules", []) if isinstance(data, dict) else data or []
                for entry in entries:
                    try:
                        rule = Rule(
                            id=str(entry["id"]).strip().upper(),
                            title=str(entry.get("title", entry["id"])),
                            regex=str(entry["regex"]),
                            severity=str(entry.get("severity", "medium")).lower(),
                            languages=[str(x).lower() for x in entry.get("languages", ["any"])],
                            message=str(entry.get("message", "")),
                            source=str(path),
                        )
                        if rule.severity not in SEVERITIES:
                            rule.severity = "medium"
                        rule.compiled()
                    except Exception as exc:
                        self.errors.append(f"{path}: bad rule {entry!r}: {exc}")
                        continue
                    rules[rule.id] = rule
        self.rules = list(rules.values())

    def for_language(self, language: str) -> list[Rule]:
        language = (language or "any").lower()
        out = []
        for rule in self.rules:
            if "any" in rule.languages or language in rule.languages or language == "any":
                out.append(rule)
        return out

    def scan(self, text: str, language: str = "any", *, lines: list[str] | None = None) -> list[RuleMatch]:
        """Match every applicable rule against ``text`` (raw, unstripped)."""
        matches: list[RuleMatch] = []
        source_lines = lines if lines is not None else text.splitlines()
        for rule in self.for_language(language):
            if not rule.regex:
                # empty pattern: a "missing content" rule (fires once when
                # nothing in the file mentions ``title`` key words is not
                # expressible here — the engine handles SPDX presence itself).
                continue
            compiled = rule.compiled()
            for m in compiled.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = source_lines[line_no - 1].strip() if 0 < line_no <= len(source_lines) else ""
                matches.append(RuleMatch(rule=rule, line=line_no, snippet=snippet[:200]))
        matches.sort(key=lambda x: x.line)
        return matches


_CACHE: dict[tuple[str, ...], RuleStore] = {}


def rule_store(directories: Iterable[Path] | None = None) -> RuleStore:
    dirs = tuple(sorted(str(Path(d).expanduser().resolve()) for d in
                        (directories if directories is not None else default_rule_dirs())))
    if dirs not in _CACHE:
        _CACHE[dirs] = RuleStore([Path(d) for d in dirs])
    return _CACHE[dirs]
