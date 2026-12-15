"""Cryptographic key intelligence: inventory, provenance, rotation and policy.

Every record references a key by name and stores only metadata and a digest
fingerprint — never the secret value itself. The manager can be pointed at the
existing :class:`zeus.secrets.SecretStore` to reconcile names and masks.
"""
from __future__ import annotations

import hashlib
import json
import secrets as _secrets
from datetime import datetime, timedelta, timezone
from typing import Any

__all__ = ["KeyIntelligenceError", "KeyIntelligenceManager"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS crypto_keys(
    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, algorithm TEXT DEFAULT '',
    purpose TEXT DEFAULT '', owner TEXT DEFAULT 'operator',
    provenance TEXT DEFAULT 'manual', fingerprint TEXT DEFAULT '',
    created TEXT NOT NULL, rotated TEXT DEFAULT '', expires TEXT DEFAULT '',
    status TEXT DEFAULT 'active', usage_count INTEGER NOT NULL DEFAULT 0,
    last_used TEXT DEFAULT '', policy_json TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS idx_crypto_keys_status ON crypto_keys(status);
"""

_DEFAULT_POLICY = {"rotation_days": 90, "require_rotation": True,
                   "max_uses": 0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class KeyIntelligenceError(RuntimeError):
    """Raised when a key record cannot be created or resolved."""


class KeyIntelligenceManager:
    """Tracks cryptographic key metadata, provenance, use and expiry."""

    def __init__(self, db, secret_store=None, audit=None):
        self.db = db
        self.secret_store = secret_store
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
            self.db.audit("crypto_intel", event, detail)
        except Exception:
            self.audit = None

    @staticmethod
    def _policy(policy: dict[str, Any] | None) -> dict[str, Any]:
        merged = dict(_DEFAULT_POLICY)
        if isinstance(policy, dict):
            merged.update(policy)
        return merged

    def _fingerprint(self, name: str, fingerprint: str = "") -> str:
        if fingerprint:
            return fingerprint
        if self.secret_store is not None:
            try:
                value = self.secret_store.get(name)
            except Exception:
                value = ""
            if value:
                return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]
        return hashlib.sha256(name.encode("utf-8")).hexdigest()[:32]

    def register(self, name: str, *, algorithm: str = "", purpose: str = "",
                 owner: str = "operator", expires: str = "",
                 provenance: str = "manual", fingerprint: str = "",
                 policy: dict[str, Any] | None = None,
                 usage_count: int = 0) -> dict[str, Any]:
        name = str(name or "").strip()
        if not name:
            raise KeyIntelligenceError("a key name is required")
        if self.get(name):
            raise KeyIntelligenceError(f"key already registered: {name}")
        now = _now()
        if not expires:
            days = int(self._policy(policy).get("rotation_days") or 0)
            if days > 0:
                expires = (datetime.now(timezone.utc)
                           + timedelta(days=days)).isoformat(timespec="seconds")
        key_id = f"key_{_secrets.token_hex(6)}"
        self.db.execute(
            "INSERT INTO crypto_keys(id,name,algorithm,purpose,owner,provenance,"
            "fingerprint,created,expires,status,usage_count,policy_json)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (key_id, name, algorithm, purpose, owner, provenance,
             self._fingerprint(name, fingerprint), now, expires, "active",
             max(0, int(usage_count)),
             json.dumps(self._policy(policy), sort_keys=True)))
        record = self.get(name) or {}
        self._log("key.registered", {"name": name, "id": key_id,
                                     "algorithm": algorithm,
                                     "provenance": provenance})
        return record

    def get(self, name: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM crypto_keys WHERE name=? OR id=?",
                                (name, name))
        if not row:
            return None
        try:
            row["policy"] = json.loads(row.get("policy_json") or "{}")
        except ValueError:
            row["policy"] = dict(_DEFAULT_POLICY)
        return row

    def keys(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.db.query(
                "SELECT * FROM crypto_keys WHERE status=? ORDER BY created DESC",
                (status,))
        else:
            rows = self.db.query("SELECT * FROM crypto_keys ORDER BY created DESC")
        for row in rows:
            try:
                row["policy"] = json.loads(row.get("policy_json") or "{}")
            except ValueError:
                row["policy"] = dict(_DEFAULT_POLICY)
        return rows

    def inventory(self) -> dict[str, Any]:
        rows = self.keys()
        by_status: dict[str, int] = {}
        by_algorithm: dict[str, int] = {}
        expired = 0
        now = _now()
        for row in rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
            algo = row.get("algorithm") or "unspecified"
            by_algorithm[algo] = by_algorithm.get(algo, 0) + 1
            if row.get("expires") and row["expires"] < now \
                    and row["status"] == "active":
                expired += 1
        stale = self.expire_due()
        if stale:
            expired += len(stale)
        return {"total": len(rows), "by_status": by_status,
                "by_algorithm": by_algorithm, "expired": expired,
                "keys": rows, "checked": now}

    def set_policy(self, name: str, policy: dict[str, Any]) -> dict[str, Any]:
        record = self.get(name)
        if not record:
            raise KeyIntelligenceError(f"unknown key: {name}")
        merged = self._policy({**(record.get("policy") or {}), **policy})
        self.db.execute("UPDATE crypto_keys SET policy_json=? WHERE name=?",
                        (json.dumps(merged, sort_keys=True), record["name"]))
        self._log("key.policy", {"name": record["name"], "policy": merged})
        return self.get(record["name"]) or {}

    def rotate(self, name: str, *, fingerprint: str = "",
               algorithm: str = "", expires: str = "") -> dict[str, Any]:
        record = self.get(name)
        if not record:
            raise KeyIntelligenceError(f"unknown key: {name}")
        now = _now()
        new_expires = expires
        if not new_expires:
            days = int((record.get("policy") or {}).get("rotation_days") or 0)
            if days > 0:
                new_expires = (datetime.now(timezone.utc)
                               + timedelta(days=days)).isoformat(timespec="seconds")
        self.db.execute(
            "UPDATE crypto_keys SET rotated=?, expires=?, status='active',"
            " fingerprint=?, algorithm=?, usage_count=0 WHERE name=?",
            (now, new_expires,
             self._fingerprint(record["name"], fingerprint),
             algorithm or record.get("algorithm") or "", record["name"]))
        self._log("key.rotated", {"name": record["name"], "rotated": now})
        return self.get(record["name"]) or {}

    def record_use(self, name: str, count: int = 1) -> dict[str, Any]:
        record = self.get(name)
        if not record:
            raise KeyIntelligenceError(f"unknown key: {name}")
        now = _now()
        self.db.execute(
            "UPDATE crypto_keys SET usage_count=usage_count+?, last_used=?"
            " WHERE name=?", (max(0, int(count)), now, record["name"]))
        updated = self.get(record["name"]) or {}
        limit = int((updated.get("policy") or {}).get("max_uses") or 0)
        if limit and int(updated.get("usage_count") or 0) >= limit:
            self.db.execute(
                "UPDATE crypto_keys SET status='rotation-required' WHERE name=?",
                (record["name"],))
            updated = self.get(record["name"]) or {}
            self._log("key.rotation_required",
                      {"name": record["name"], "usage_count": updated["usage_count"]})
        return updated

    def expire_due(self, now: str | None = None) -> list[str]:
        now = now or _now()
        rows = self.db.query(
            "SELECT name FROM crypto_keys WHERE status='active'"
            " AND expires != '' AND expires < ? ORDER BY name", (now,))
        names = [row["name"] for row in rows]
        if names:
            self.db.execute(
                "UPDATE crypto_keys SET status='expired' WHERE status='active'"
                " AND expires != '' AND expires < ?", (now,))
            self._log("key.expired", {"names": names, "now": now})
        return names

    def sync_from_store(self) -> dict[str, Any]:
        store = self.secret_store
        if store is None:
            raise KeyIntelligenceError("no secret store attached")
        added: list[str] = []
        for name in store.keys():
            if self.get(name) is None:
                self.register(name, provenance="secret-store")
                added.append(name)
            else:
                self.db.execute(
                    "UPDATE crypto_keys SET fingerprint=?"
                    " WHERE name=? AND fingerprint=''",
                    (self._fingerprint(name), name))
        return {"added": added, "total": len(self.keys()),
                "store_mode": getattr(store, "mode", "unknown")}

    def status(self) -> dict[str, Any]:
        rows = self.keys()
        return {"keys": len(rows), "rotation_required":
                sum(1 for row in rows if row["status"] == "rotation-required"),
                "expired": sum(1 for row in rows if row["status"] == "expired"),
                "algorithms": len({row.get("algorithm") for row in rows if row.get("algorithm")})}
