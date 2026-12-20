"""Caching primitives for repeatable, non-sensitive assessment facts.

Only facts that are safe to reuse are cached: DNS normalisation, TLS
certificate metadata, model lists and identical read-only scans for a short
window. Secrets, credentials and per-target authorisation decisions never
enter these caches; ``forbidden`` rejects such keys defensively.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Hashable

from .performance import Metrics

FORBIDDEN = ("password", "passwd", "secret", "token", "api_key", "private",
             "credential", "vault", "cookie", "session_key")


def key_for(*parts: Any) -> str:
    """Stable, compact cache key for JSON-serialisable parts."""
    payload = json.dumps(parts, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def is_cacheable(key: str) -> bool:
    lowered = key.lower()
    return not any(word in lowered for word in FORBIDDEN)


class TTLCache:
    """LRU cache with per-entry expiry, single-flight computation and stats."""

    def __init__(self, maxsize: int = 512, ttl: float = 60.0,
                 metrics: Metrics | None = None, name: str = "cache"):
        self.maxsize = max(1, int(maxsize))
        self.ttl = float(ttl)
        self.metrics = metrics
        self.name = name
        self._lock = threading.Lock()
        self._data: OrderedDict[Hashable, tuple[float, Any]] = OrderedDict()
        self._inflight: dict[Hashable, tuple[threading.Event, list[Any]]] = {}
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        # How long a concurrent caller waits for a single-flight owner. Model
        # calls can legitimately outlast a short context TTL, so the AI cache
        # widens this without changing the cache entry lifetime itself.
        self.inflight_wait = None

    # ---- direct access ----
    def get(self, key: Hashable, default: Any = None) -> Any:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self._miss(key)
                return default
            expires, value = entry
            if expires <= now:
                self._data.pop(key, None)
                self._miss(key)
                return default
            self._data.move_to_end(key)
            self._hits += 1
        if self.metrics:
            self.metrics.inc("cache_hit")
        return value

    def set(self, key: Hashable, value: Any, ttl: float | None = None) -> None:
        if not is_cacheable(str(key)):
            raise ValueError("refusing to cache a sensitive key")
        expires = time.monotonic() + (self.ttl if ttl is None else float(ttl))
        with self._lock:
            self._data[key] = (expires, value)
            self._data.move_to_end(key)
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)
                self._evictions += 1

    # ---- single flight ----
    def get_or_compute(self, key: Hashable, compute: Callable[[], Any],
                       ttl: float | None = None) -> Any:
        """Return a cached value, or compute it exactly once across threads."""
        hit = self.get(key, _MISSING)
        if hit is not _MISSING:
            return hit
        with self._lock:
            entry = self._inflight.get(key)
            owner = entry is None
            if owner:
                event = threading.Event()
                outcome: list[Any] = []
                self._inflight[key] = (event, outcome)
            else:
                event, outcome = entry
        if not owner:
            # another thread is already computing this exact key: join it
            if self.metrics:
                self.metrics.inc("cache_joined")
            event.wait(float(self.inflight_wait or (self.ttl + 5.0)))
            # The owner may have succeeded (value in cache) or failed (the
            # exception is in ``outcome``). Reading the shared outcome inside a
            # lock avoids a race with ``event.set`` and list resizing.
            with self._lock:
                recorded = list(outcome)
            if recorded:
                if isinstance(recorded[0], BaseException):
                    raise recorded[0]
                return recorded[0]
            value = self.get(key, _MISSING)
            return None if value is _MISSING else value

        try:
            try:
                value = compute()
            except BaseException as exc:
                outcome.append(exc)
                raise
            outcome.append(value)
            self.set(key, value, ttl)
            return value
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            event.set()

    # ---- maintenance ----
    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def prune(self) -> int:
        now = time.monotonic()
        with self._lock:
            stale = [k for k, (expires, _v) in self._data.items() if expires <= now]
            for key in stale:
                self._data.pop(key, None)
        return len(stale)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = self._hits + self._misses
            return {
                "name": self.name,
                "entries": len(self._data),
                "maxsize": self.maxsize,
                "ttl": self.ttl,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round(self._hits / total, 4) if total else 0.0,
                "evictions": self._evictions,
                "inflight": len(self._inflight),
            }

    def _miss(self, key: Hashable) -> None:
        self._misses += 1
        if self.metrics:
            self.metrics.inc("cache_miss")


_MISSING = object()
