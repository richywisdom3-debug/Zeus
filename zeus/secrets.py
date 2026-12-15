"""Encrypted local secret storage.

Secrets are sealed with AES-256-GCM. The sealing key is derived with scrypt from
an operator passphrase (``ZEUS_SECRET_PASSPHRASE``) when one is supplied;
otherwise a random key is generated and stored beside the vault with owner-only
permissions. The weaker second mode is reported honestly in the UI: it protects
against accidental disclosure and casual file reads, not against a local
attacker who can read the operator's files.
"""
from __future__ import annotations

import base64
import json
import os
import secrets as pysecrets
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover - host dependent
    HAVE_CRYPTO = False


class SecretError(RuntimeError):
    pass


class SecretStore:
    MAGIC = b"ZSEC1"

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "secrets.enc"
        self.key_path = self.root / "secrets.key"
        self.passphrase = os.environ.get("ZEUS_SECRET_PASSPHRASE", "")
        self.mode = "unavailable"
        self._cache: dict[str, str] = {}
        if HAVE_CRYPTO:
            self.mode = "passphrase" if self.passphrase else "local-key"
            self._cache = self._read()
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    # ---- key management ----
    def _key(self, salt: bytes) -> bytes:
        if self.passphrase:
            return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(
                self.passphrase.encode("utf-8"))
        if not self.key_path.exists():
            raw = pysecrets.token_bytes(32)
            self.key_path.write_bytes(base64.b64encode(raw))
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass
            return raw
        return base64.b64decode(self.key_path.read_bytes())

    # ---- persistence ----
    def _read(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            raw = base64.b64decode(self.path.read_bytes())
            if raw[:5] != self.MAGIC:
                raise SecretError("unrecognised secret store")
            salt, nonce, payload = raw[5:21], raw[21:33], raw[33:]
            key = self._key(salt)
            plaintext = AESGCM(key).decrypt(nonce, payload, self.MAGIC)
            return json.loads(plaintext.decode("utf-8"))
        except Exception as exc:
            raise SecretError(f"secret store unreadable: {exc}") from exc

    def _write(self) -> None:
        salt = pysecrets.token_bytes(16)
        nonce = pysecrets.token_bytes(12)
        key = self._key(salt)
        payload = AESGCM(key).encrypt(nonce, json.dumps(self._cache).encode("utf-8"),
                                      self.MAGIC)
        blob = base64.b64encode(self.MAGIC + salt + nonce + payload)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(blob)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    # ---- API ----
    def available(self) -> bool:
        return HAVE_CRYPTO

    def get(self, key: str, default: str = "") -> str:
        return self._cache.get(key, default)

    def set(self, key: str, value: str) -> None:
        if not HAVE_CRYPTO:
            raise SecretError("cryptography is not installed; secrets cannot be stored")
        if not key:
            raise ValueError("secret key required")
        if value:
            self._cache[key] = value
        else:
            self._cache.pop(key, None)
        self._write()

    def delete(self, key: str) -> None:
        if key in self._cache:
            self._cache.pop(key, None)
            self._write()

    def keys(self) -> list[str]:
        return sorted(self._cache)

    def masked(self, key: str) -> str:
        value = self._cache.get(key, "")
        if not value:
            return ""
        return "•" * 8 + value[-4:] if len(value) > 12 else "•" * len(value)
