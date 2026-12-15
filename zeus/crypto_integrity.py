"""Cryptographic integrity monitor: baseline and verify crypto artifacts.

Monitors the cryptographic source modules and any key/certificate material in
the vault. Digests are persisted in the ZEUS database so tampering, deletions
and unexpected additions are detectable across runs.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

__all__ = ["CryptoIntegrityError", "CryptoIntegrityMonitor"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS crypto_integrity(
    path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0,
    mtime REAL NOT NULL DEFAULT 0, kind TEXT DEFAULT 'file',
    baseline_ts TEXT NOT NULL, checked_ts TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'clean');
"""

_MODULE_NAMES = ("crypto_engine.py", "crypto_lab.py", "crypto_verify.py",
                 "crypto_intel.py", "crypto_integrity.py", "crypto_research.py",
                 "crypto_report.py", "ecdsa_engine.py", "lattice.py", "pqc.py",
                 "key_intel.py", "password_security.py", "hnp_verification.py")
_SUFFIXES = {".pem", ".key", ".crt", ".cer", ".pub", ".asc", ".gpg",
             ".p12", ".pfx", ".jks"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _digest(path: Path) -> tuple[str, int, float]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data), path.stat().st_mtime


class CryptoIntegrityMonitor:
    """Detects drift in cryptographic code and key material."""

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
            self.db.audit("crypto_integrity", event, detail)
        except Exception:
            self.audit = None

    def _default_targets(self) -> list[Path]:
        targets: list[Path] = []
        package = self.root / "zeus"
        for name in _MODULE_NAMES:
            candidate = package / name
            if candidate.is_file():
                targets.append(candidate)
        vault = self.root / "vault"
        if vault.is_dir():
            for path in sorted(vault.rglob("*")):
                if path.is_file() and (path.suffix.lower() in _SUFFIXES
                                       or path.name.startswith("id_")):
                    targets.append(path)
        return targets

    def _targets(self, paths: Iterable[Path | str] | None) -> list[Path]:
        if paths is None:
            return self._default_targets()
        out: list[Path] = []
        for raw in paths:
            path = Path(raw)
            if not path.is_absolute():
                path = self.root / path
            if path.is_file():
                out.append(path)
        return out

    def _key(self, path: Path) -> str:
        try:
            return str(path.resolve().relative_to(self.root.resolve())).replace("\\", "/")
        except ValueError:
            return str(path.resolve())

    def baseline(self, paths: Iterable[Path | str] | None = None) -> dict[str, Any]:
        now = _now()
        targets = self._targets(paths)
        rows: list[tuple[str, str, int, float, str, str, str]] = []
        for path in targets:
            digest, size, mtime = _digest(path)
            rows.append((self._key(path), digest, size, mtime, path.suffix or "file",
                         now, now, "clean"))
        self.db.execute("DELETE FROM crypto_integrity")
        if rows:
            self.db.executemany(
                "INSERT INTO crypto_integrity(path,sha256,size,mtime,kind,"
                "baseline_ts,checked_ts,status) VALUES(?,?,?,?,?,?,?,?)", rows)
        self._log("integrity.baseline", {"artifacts": len(rows)})
        return {"artifacts": len(rows), "baseline_ts": now,
                "paths": [row[0] for row in rows]}

    def verify(self, paths: Iterable[Path | str] | None = None,
               initialize: bool = True) -> dict[str, Any]:
        stored = self.db.query("SELECT * FROM crypto_integrity ORDER BY path")
        if not stored and initialize:
            info = self.baseline(paths)
            return {"clean": True, "initialized": True, "changed": [],
                    "missing": [], "added": [], "unchanged": info["artifacts"],
                    "artifacts": info["artifacts"], "checked": _now()}
        targets = self._targets(paths)
        if paths is None and not stored:
            targets = []
        current: dict[str, tuple[Path, str, int, float]] = {}
        for path in targets:
            key = self._key(path)
            current[key] = (path, *_digest(path))
        baseline_keys = {row["path"] for row in stored}
        changed: list[dict[str, Any]] = []
        missing: list[str] = []
        added: list[dict[str, Any]] = []
        unchanged = 0
        for row in stored:
            key = row["path"]
            if key not in current:
                if paths is not None:
                    # Explicit subset verification does not report outside files.
                    continue
                missing.append(key)
                continue
            _path, digest, size, mtime = current[key]
            if digest != row["sha256"]:
                changed.append({"path": key, "old": row["sha256"],
                                "new": digest, "size": size})
            else:
                unchanged += 1
        for key, (path, digest, size, mtime) in current.items():
            if key not in baseline_keys:
                added.append({"path": key, "sha256": digest, "size": size})
        clean = not changed and not missing and not added
        now = _now()
        if clean:
            self.db.execute("UPDATE crypto_integrity SET checked_ts=?, status='clean'",
                            (now,))
        else:
            for item in changed:
                self.db.execute(
                    "UPDATE crypto_integrity SET sha256=?, size=?, status='changed',"
                    " checked_ts=? WHERE path=?", (item["new"], item["size"], now,
                                                   item["path"]))
            self.db.execute("UPDATE crypto_integrity SET status='verified' "
                            "WHERE status='clean'")
            self._log("integrity.change", {"changed": changed, "missing": missing,
                                           "added": added})
        report = {"clean": clean, "initialized": False, "changed": changed,
                  "missing": missing, "added": added, "unchanged": unchanged,
                  "artifacts": len(current), "checked": now}
        return report

    def status(self) -> dict[str, Any]:
        rows = self.db.query("SELECT * FROM crypto_integrity")
        by_status: dict[str, int] = {}
        latest = ""
        for row in rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
            latest = max(latest, row.get("checked_ts") or "")
        return {"artifacts": len(rows), "by_status": by_status,
                "checked": latest, "root": str(self.root)}
