"""Bearer-token authentication for the external integration interface.

Only SHA-256 digests are persisted in ``tokens.json``. Plaintext bearer tokens
are written once to owner-readable files (``operator-token.txt`` and
``observer-token.txt``) and are never logged or returned by API responses.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path

from .errors import AuthenticationError, PermissionDenied
from .util import utcnow


def _digest(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


class IntegrationAuth:
    def __init__(self, integration_dir: Path, *, config=None):
        self.dir = Path(integration_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "tokens.json"
        self._lock = threading.RLock()
        self._tokens: list[dict] = []
        self._load()
        self.ensure_default_tokens()

    def _load(self) -> None:
        if not self.path.exists():
            self._tokens = []
            return
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            tokens = payload.get("tokens") if isinstance(payload, dict) else []
            if isinstance(tokens, list):
                self._tokens = [item for item in tokens if isinstance(item, dict)]
            else:
                self._tokens = []
        except (OSError, ValueError):
            self._tokens = []

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "tokens": self._tokens}, indent=2,
                                  sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _write_secret_file(self, name: str, token: str) -> Path:
        path = self.dir / name
        path.write_text(token + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    def ensure_default_tokens(self) -> None:
        with self._lock:
            changed = False
            for role, label in (("operator", "opencomputer-operator"),
                                ("observer", "opencomputer-observer")):
                active = [item for item in self._tokens
                          if item.get("role") == role and not item.get("revoked")]
                if active:
                    continue
                secret_file = self.dir / f"{role}-token.txt"
                token = ""
                if secret_file.is_file():
                    token = secret_file.read_text(encoding="utf-8").strip()
                if not token:
                    token = secrets.token_urlsafe(32)
                    self._write_secret_file(secret_file.name, token)
                self._tokens.append({
                    "id": secrets.token_hex(8),
                    "label": label,
                    "role": role,
                    "digest": _digest(token),
                    "created": utcnow(),
                    "revoked": False,
                })
                changed = True
            if changed or not self.path.exists():
                self._save()

    def issue_token(self, role: str = "operator", label: str = "") -> dict:
        role = str(role or "operator").lower()
        if role not in ("operator", "observer"):
            raise PermissionDenied("role must be operator or observer")
        token = secrets.token_urlsafe(32)
        record = {
            "id": secrets.token_hex(8),
            "label": str(label or f"integration-{role}"),
            "role": role,
            "digest": _digest(token),
            "created": utcnow(),
            "revoked": False,
        }
        with self._lock:
            self._tokens.append(record)
            self._save()
        filename = f"{role}-{record['id']}-token.txt"
        self._write_secret_file(filename, token)
        return {"id": record["id"], "role": role, "label": record["label"],
                "token": token, "token_file": str(self.dir / filename),
                "created": record["created"]}

    def revoke(self, token_id: str) -> bool:
        with self._lock:
            for item in self._tokens:
                if item.get("id") == token_id:
                    item["revoked"] = True
                    self._save()
                    return True
            return False

    def list_tokens(self) -> list[dict]:
        with self._lock:
            return [{
                "id": item.get("id"),
                "label": item.get("label"),
                "role": item.get("role"),
                "created": item.get("created"),
                "revoked": bool(item.get("revoked")),
            } for item in self._tokens]

    def verify(self, token: str) -> dict | None:
        if not token:
            return None
        candidate = _digest(token)
        with self._lock:
            for item in self._tokens:
                if item.get("revoked"):
                    continue
                stored = str(item.get("digest") or "")
                if stored and hmac.compare_digest(candidate, stored):
                    return {"id": item.get("id"), "role": item.get("role"),
                            "label": item.get("label")}
        return None

    def authenticate_bearer(self, header: str) -> dict:
        header = str(header or "").strip()
        if not header.lower().startswith("bearer "):
            raise AuthenticationError("missing bearer token")
        token = header[7:].strip()
        record = self.verify(token)
        if record is None:
            raise AuthenticationError("invalid or revoked bearer token")
        return record

    def token_files(self) -> dict[str, str]:
        files = {}
        for role in ("operator", "observer"):
            path = self.dir / f"{role}-token.txt"
            if path.is_file():
                files[role] = str(path)
        return files
