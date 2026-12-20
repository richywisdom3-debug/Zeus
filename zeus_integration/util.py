"""Small shared helpers: UTC stamps, redaction, JSON safety, target resolution."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
from datetime import datetime, timezone
from typing import Any, Iterable


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_SENSITIVE_PARTS = ("password", "passwd", "secret", "token", "api_key",
                    "apikey", "authorization", "cookie", "private_key")
_REDACTED = "[REDACTED]"


_TOKEN_COUNT_KEYS = {"max_tokens", "prompt_tokens", "completion_tokens",
                     "total_tokens", "reasoning_tokens", "cached_tokens",
                     "input_tokens", "output_tokens", "token_count", "tokens"}


def _sensitive_key(key: str) -> bool:
    lowered = str(key or "").lower()
    if lowered in _TOKEN_COUNT_KEYS or lowered.endswith("_tokens"):
        return False
    return any(part in lowered for part in _SENSITIVE_PARTS)


def redact(value: Any, *, depth: int = 0) -> Any:
    """Return a JSON-safe copy with credential-like fields masked."""
    if depth > 12:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        return {"encoding": "base64 omitted", "bytes": len(value)}
    if isinstance(value, str):
        return value if len(value) <= 200_000 else value[:200_000] + "…"
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = str(key)
            if _sensitive_key(name):
                out[name] = _REDACTED if item not in (None, "") else ""
            else:
                out[name] = redact(item, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [redact(item, depth=depth + 1) for item in list(value)[:5000]]
    if hasattr(value, "as_dict") and callable(value.as_dict):
        try:
            return redact(value.as_dict(), depth=depth + 1)
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        try:
            return redact(dict(vars(value)), depth=depth + 1)
        except Exception:
            pass
    return str(value)[:20_000]


def json_safe(value: Any) -> Any:
    """Convert arbitrary engine results to a plain JSON-serialisable value."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"encoding": "base64", "data": __import__("base64").b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    if hasattr(value, "as_dict") and callable(value.as_dict):
        try:
            return json_safe(value.as_dict())
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        try:
            return json_safe(dict(vars(value)))
        except Exception:
            pass
    return str(value)


def canonical_json(value: Any) -> str:
    return json.dumps(json_safe(value), sort_keys=True, separators=(",", ":"),
                      default=str)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def resolve_target(target: str) -> list[str]:
    """Resolve a target to addresses for scope matching, never raising."""
    host = str(target or "").strip().strip("[]")
    if not host:
        return []
    host = host.split("/")[0]
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    local = {"localhost": "127.0.0.1", "localhost.localdomain": "127.0.0.1"}
    if host.lower() in local:
        return [local[host.lower()]]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    seen: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in seen:
            seen.append(address)
    return seen


def truncate_text(value: Any, limit: int = 6000) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[:limit] + "\n…[truncated]"


def unique(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out
