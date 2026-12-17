"""ZEUS self-protection: integrity baselines, tamper detection, posture scoring.

This subsystem protects ZEUS itself. It never loosens a control, never repairs
silently, and never deletes audit evidence. Findings are recorded and reported;
changing a permission or policy always requires the human approval path in
:mod:`zeus.security`.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

INTEGRITY_SCHEMA = 1

# Files whose modification changes ZEUS's security behaviour. The engine is
# included deliberately: it is read-only at runtime, so any change is meaningful.
PROTECTED_GLOBS = ("zeus/*.py", "zeus/widgets/*.py", "zeus/workspaces/*.py",
                   "ZEUS_v9.3.py", "pyproject.toml", "requirements.txt")

SECRET_KEY_NAMES = ("api_key", "apikey", "secret", "password", "token",
                     "private_key", "passphrase", "credential")
_SECRET_NAME = re.compile(
    r"^(?:api_?key|secret|token|password|passphrase|apikey|credential|"
    r"access_?key|private_?key)s?$", re.I)
_QUALIFIED_SECRET_FLAG = re.compile(
    r"(?:^|_)(?:api_?key|secret|token|password|passphrase|apikey|credential|"
    r"private_?key|access_?key)s?(?:_|$)", re.I)


def _looks_like_secret_name(name: str) -> bool:
    """A bare ``key``/``id`` is not a credential; ``api_key``/``db_password`` is."""
    if _QUALIFIED_SECRET_FLAG.search(name):
        return True
    return bool(_SECRET_NAME.search(name))


_ALLOWED_LITERAL = re.compile(
    r"^(?:changeme|placeholder|example|dummy|test|dev|local|<.*>|\{\{.*\}\}|\$\{.*\}|x+)$",
    re.I)


@dataclass(frozen=True)
class FileState:
    path: str
    digest: str
    size: int
    modified: float


@dataclass(frozen=True)
class IntegrityDiff:
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[str, ...]

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def summary(self) -> str:
        if self.clean:
            return "no protected file changed"
        parts = []
        if self.changed:
            parts.append(f"changed: {', '.join(self.changed)}")
        if self.added:
            parts.append(f"new: {', '.join(self.added)}")
        if self.removed:
            parts.append(f"missing: {', '.join(self.removed)}")
        return "; ".join(parts)


@dataclass(frozen=True)
class PostureFinding:
    area: str
    code: str
    severity: str
    detail: str
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


class IntegrityMonitor:
    """Digest baseline for protected files, stored in ZEUS's own database."""

    def __init__(self, db: sqlite3.Connection | None, root: Path | str):
        self.db = db
        self.root = Path(root)
        if db is not None:
            self._ensure_schema()

    def _ensure_schema(self) -> None:
        assert self.db is not None
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS integrity_baseline ("
            " path TEXT PRIMARY KEY, digest TEXT NOT NULL, size INTEGER NOT NULL,"
            " modified REAL NOT NULL, recorded REAL NOT NULL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS integrity_events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,"
            " path TEXT NOT NULL, detail TEXT, recorded REAL NOT NULL)")

    # ---- scanning ----
    def protected_files(self) -> list[Path]:
        found: list[Path] = []
        for pattern in PROTECTED_GLOBS:
            found.extend(sorted(self.root.glob(pattern)))
        return [path for path in found if path.is_file()]

    @staticmethod
    def digest(path: Path) -> tuple[str, int]:
        hasher = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 16), b""):
                hasher.update(block)
                size += len(block)
        return hasher.hexdigest(), size

    def scan(self) -> list[FileState]:
        states: list[FileState] = []
        for path in self.protected_files():
            digest, size = self.digest(path)
            states.append(FileState(str(path.relative_to(self.root)), digest, size,
                                    path.stat().st_mtime))
        return states

    # ---- baseline ----
    def record_baseline(self) -> list[FileState]:
        if self.db is None:
            raise RuntimeError("integrity baseline requires a database")
        states = self.scan()
        now = time.time()
        self.db.execute("DELETE FROM integrity_baseline")
        self.db.executemany(
            "INSERT INTO integrity_baseline (path, digest, size, modified, recorded)"
            " VALUES (?, ?, ?, ?, ?)",
            [(state.path, state.digest, state.size, state.modified, now)
             for state in states])
        self.db.commit()
        return states

    def baseline(self) -> dict[str, FileState]:
        if self.db is None:
            return {}
        rows = self.db.execute(
            "SELECT path, digest, size, modified FROM integrity_baseline").fetchall()
        return {row[0]: FileState(row[0], row[1], row[2], row[3]) for row in rows}

    def compare(self) -> IntegrityDiff:
        baseline = self.baseline()
        current = {state.path: state for state in self.scan()}
        added = tuple(sorted(set(current) - set(baseline)))
        removed = tuple(sorted(set(baseline) - set(current)))
        changed = tuple(sorted(path for path in set(current) & set(baseline)
                               if current[path].digest != baseline[path].digest))
        return IntegrityDiff(added, removed, changed)

    def log_event(self, kind: str, path: str, detail: str) -> None:
        if self.db is None:
            return
        self.db.execute(
            "INSERT INTO integrity_events (kind, path, detail, recorded)"
            " VALUES (?, ?, ?, ?)", (kind, path, detail, time.time()))
        self.db.commit()

    def events(self, limit: int = 50) -> list[tuple[str, str, str, float]]:
        if self.db is None:
            return []
        return [tuple(row) for row in self.db.execute(
            "SELECT kind, path, detail, recorded FROM integrity_events"
            " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]


# ---------------------------------------------------------------------------
# misconfiguration audit
# ---------------------------------------------------------------------------

def audit_configuration(values: dict[str, Any]) -> list[PostureFinding]:
    """Check the settings that change ZEUS's security posture."""
    findings: list[PostureFinding] = []

    if values.get("verify_tls") is False:
        findings.append(PostureFinding(
            "configuration", "tls-verification-disabled", "critical",
            "TLS certificate verification is disabled",
            "Re-enable ai.verify_tls; disabling it permits interception.",
            {"key": "ai.verify_tls"}))

    provider = str(values.get("ai_provider", ""))
    external = str(values.get("ai_external_base_url", "") or "")
    if provider == "openai" and external and not external.lower().startswith("https://"):
        findings.append(PostureFinding(
            "configuration", "ai-endpoint-not-https", "high",
            "external model endpoint is not HTTPS",
            "Use an https:// base URL so prompts and keys are protected in transit.",
            {"url": external}))

    for key, value in values.items():
        if not isinstance(value, str) or not value:
            continue
        lowered = key.lower()
        if any(name in lowered for name in SECRET_KEY_NAMES) and \
                not _ALLOWED_LITERAL.match(value) and not value.startswith("<"):
            findings.append(PostureFinding(
                "configuration", "secret-in-configuration", "high",
                f"configuration key {key!r} appears to contain a literal secret",
                "Store credentials in the encrypted secret store instead.",
                {"key": key}))

    if values.get("auto_approve") and values.get("auto_level") in {"PERMANENT", "PROJECT"}:
        findings.append(PostureFinding(
            "configuration", "wide-auto-approval", "medium",
            f"automatic approval is armed at {values.get('auto_level')} scope",
            "Prefer SESSION-scoped auto approval and review it regularly.",
            {"auto_level": str(values.get("auto_level"))}))

    iterations = values.get("hash_iterations")
    if isinstance(iterations, (int, float)) and 0 < iterations < 100_000:
        findings.append(PostureFinding(
            "configuration", "weak-kdf-parameters", "medium",
            f"hash iterations set to {iterations}",
            "Use at least 600000 PBKDF2-SHA256 iterations or Argon2id.",
            {"iterations": int(iterations)}))
    return findings


def audit_source_for_secrets(root: Path | str,
                              patterns: Sequence[str] | None = None,
                              ) -> list[PostureFinding]:
    """Scan Python source under ``root`` for hard-coded credential literals.

    Files are parsed with :mod:`ast` rather than pattern-matched, so a credential
    name inside a docstring or message string is never reported. Only literal
    *values* bound to credential-shaped names (defaults, module assignments) are
    flagged. Matches are reported by file and line with the value masked.
    """
    base = Path(root)
    findings: list[PostureFinding] = []
    for pattern in (patterns if patterns is not None else PROTECTED_GLOBS):
        for path in sorted(base.glob(pattern)):
            if not path.is_file() or path.suffix != ".py":
                continue
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source)
            except (OSError, SyntaxError):
                continue
            for value_node, names in _credential_literals(tree):
                for name in names:
                    if not isinstance(value_node, ast.Constant):
                        continue
                    value = value_node.value
                    if not isinstance(value, str) or len(value) < 8:
                        continue
                    if _ALLOWED_LITERAL.match(value):
                        continue
                    line = value_node.lineno
                    findings.append(PostureFinding(
                        "secrets", "hardcoded-credential", "high",
                        f"{path.name}:{line} assigns a literal to {name}",
                        "Move the value into the encrypted secret store or environment.",
                        {"file": path.name, "line": line, "name": name,
                         "masked": value[:2] + "*" * (len(value) - 2)}))
    return findings


def _credential_literals(tree: ast.AST):
    """Yield ``(value_node, credential_names)`` pairs from an AST."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            names += [t.attr for t in node.targets if isinstance(t, ast.Attribute)]
            hits = [name for name in names if _looks_like_secret_name(name)]
            if hits:
                yield node.value, hits
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if _looks_like_secret_name(node.target.id) and node.value is not None:
                yield node.value, [node.target.id]
        elif isinstance(node, ast.arguments):
            positional = list(node.args)
            if len(node.defaults) > len(positional):
                continue
            pairs = list(zip(positional[len(positional) - len(node.defaults):],
                             node.defaults))
            pairs += [(name, default) for name, default in
                      zip(node.kwonlyargs, node.kw_defaults) if default is not None]
            for argument, default in pairs:
                if _looks_like_secret_name(argument.arg):
                    yield default, [argument.arg]
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str) \
                        and _looks_like_secret_name(key.value):
                    yield value, [key.value]


def _verify_chain_rows(rows: list[dict]) -> tuple[bool, str]:
    """Recompute the hash chain exactly as ``Database.audit`` builds it."""
    import hashlib

    previous = "GENESIS"
    for row in rows:
        digest = hashlib.sha256(
            f"{previous}|{row['ts']}|{row['actor']}|{row['event']}|{row['detail']}"
            .encode("utf-8")).hexdigest()
        if row["prev_hash"] != previous or row["hash"] != digest:
            return False, f"link {row.get('id')} does not match its predecessor"
        previous = row["hash"]
    return True, f"{len(rows)} links verified"


def audit_audit_chain(db: sqlite3.Connection,
                      verifier: Callable[[sqlite3.Connection], tuple[bool, str]]
                      | None = None) -> list[PostureFinding]:
    """Confirm the hash-chained audit log is intact and non-empty.

    The table is ``audit`` - the one ``Database.audit`` writes and
    ``Database.verify_audit`` reads. An earlier version queried ``audit_log``,
    a table that has never existed, so every posture report carried a critical
    "audit log cannot be read" finding and the real chain was never checked.
    """
    try:
        row = db.execute("SELECT COUNT(*) FROM audit").fetchone()
        count = int(row[0]) if row else 0
    except sqlite3.Error as exc:
        return [PostureFinding("audit", "audit-unavailable", "critical",
                               f"audit log cannot be read: {exc}",
                               "Investigate before trusting any recorded decision.")]
    findings: list[PostureFinding] = []
    if count == 0:
        findings.append(PostureFinding(
            "audit", "audit-empty", "medium",
            "audit log is empty",
            "Every decision should be chained; an empty log on a used install "
            "suggests the log was cleared."))
    check = verifier
    if check is None:
        # No caller-supplied verifier still gets a real check, as long as the
        # table has the chained columns. An unknown schema is not guessed at.
        try:
            columns = {str(row[1]) for row in db.execute("PRAGMA table_info(audit)")}
        except sqlite3.Error:
            columns = set()
        if {"prev_hash", "hash", "ts", "actor", "event", "detail"} <= columns:
            rows = [dict(row) for row in
                    db.execute("SELECT * FROM audit ORDER BY id").fetchall()]
            check = lambda _db: _verify_chain_rows(rows)  # noqa: E731
    if check is not None:
        try:
            ok, detail = check(db)
        except Exception as exc:  # pragma: no cover - defensive
            ok, detail = False, f"verifier raised {exc}"
        if not ok:
            findings.append(PostureFinding(
                "audit", "audit-chain-broken", "critical",
                f"audit hash chain failed verification: {detail}",
                "Treat the database as tampered and preserve it as evidence."))
    return findings


def audit_database_file(path: Path | str) -> list[PostureFinding]:
    database = Path(path)
    if not database.exists():
        return [PostureFinding("storage", "database-missing", "info",
                               "database file does not exist yet")]
    findings: list[PostureFinding] = []
    mode = database.stat().st_mode & 0o777
    if os.name != "nt" and mode & 0o077:
        findings.append(PostureFinding(
            "storage", "database-permissions", "high",
            f"database mode is {oct(mode)}; other users can read it",
            "Restrict the data directory to the owner.",
            {"mode": oct(mode)}))
    return findings


# ---------------------------------------------------------------------------
# posture report
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PostureReport:
    findings: tuple[PostureFinding, ...]
    integrity: IntegrityDiff | None
    generated: float

    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return dict(sorted(counts.items()))

    def score(self) -> float:
        """0..1 posture score. Deliberately harsh: any critical floors it."""
        if any(f.severity == "critical" for f in self.findings):
            return 0.0
        weights = {"high": 0.2, "medium": 0.08, "low": 0.03, "info": 0.0}
        penalty = sum(weights.get(f.severity, 0.05) for f in self.findings)
        if self.integrity is not None and not self.integrity.clean:
            penalty += 0.25
        return round(max(0.0, 1.0 - penalty), 3)

    def verdict(self) -> str:
        score = self.score()
        if score >= 0.9:
            return "hardened"
        if score >= 0.7:
            return "acceptable with findings"
        if score > 0.0:
            return "weak"
        return "blocking defect"

    def to_json(self) -> dict[str, Any]:
        return {"generated": self.generated, "score": self.score(),
                "verdict": self.verdict(), "severity_counts": self.severity_counts(),
                "integrity": (None if self.integrity is None else {
                    "clean": self.integrity.clean,
                    "added": list(self.integrity.added),
                    "removed": list(self.integrity.removed),
                    "changed": list(self.integrity.changed)}),
                "findings": [{"area": f.area, "code": f.code, "severity": f.severity,
                              "detail": f.detail, "remediation": f.remediation}
                             for f in self.findings]}

    def render(self) -> str:
        lines = ["ZEUS SELF-PROTECTION POSTURE",
                 f"score: {self.score():.0%} ({self.verdict()})"]
        counts = self.severity_counts()
        lines.append("findings: " + (", ".join(f"{k}={v}" for k, v in counts.items())
                                     or "none"))
        if self.integrity is not None:
            lines.append(f"integrity: {self.integrity.summary()}")
        for finding in self.findings:
            lines.append(f"[{finding.severity.upper()}] {finding.code}: {finding.detail}")
            if finding.remediation:
                lines.append(f"    {finding.remediation}")
        return "\n".join(lines)


def assess(db: sqlite3.Connection | None, root: Path | str,
           values: dict[str, Any] | None = None,
           chain_verifier: Callable[[sqlite3.Connection], tuple[bool, str]]
           | None = None) -> PostureReport:
    """Run every self-protection check and combine the results."""
    findings: list[PostureFinding] = []
    integrity: IntegrityDiff | None = None
    monitor = IntegrityMonitor(db, root)
    baseline = monitor.baseline()
    current = monitor.scan()
    if baseline:
        integrity = monitor.compare()
        if not integrity.clean:
            findings.append(PostureFinding(
                "integrity", "protected-file-changed", "critical",
                f"protected source changed since the baseline: {integrity.summary()}",
                "Review the change and re-record the baseline only if it is "
                "intended and independently verified."))
    else:
        current_paths = {state.path for state in current}
        if current_paths:
            findings.append(PostureFinding(
                "integrity", "no-baseline", "medium",
                "no integrity baseline recorded",
                "Record a baseline after installing or upgrading."))
    if values:
        findings.extend(audit_configuration(values))
    findings.extend(audit_source_for_secrets(root))
    if db is not None:
        findings.extend(audit_audit_chain(db, chain_verifier))
        database_path = None
        try:
            row = db.execute("PRAGMA database_list").fetchone()
            database_path = row[2] if row and row[2] else None
        except sqlite3.Error:
            database_path = None
        if database_path:
            findings.extend(audit_database_file(database_path))
    else:
        findings.append(PostureFinding(
            "audit", "no-database", "medium",
            "self-protection ran without a database, so audit checks were skipped"))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order[f.severity], f.area, f.code))
    return PostureReport(tuple(findings), integrity, time.time())


def payload_digest(payload: Any) -> str:
    """Stable digest helper used by tests and reports."""
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str)
                          .encode()).hexdigest()
