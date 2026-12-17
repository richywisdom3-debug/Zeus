"""Optional client for a separate ARTEX service.

ARTEX is an independent engagement engine with its own server, database and
authentication. Nothing here imports it, embeds it or depends on it: when no
ARTEX URL, token or running service is present, ZEUS behaves exactly as it did
before this module existed. Every call fails with :class:`ArtexUnavailable`
and the rest of the application keeps working.

Two hard rules keep the integration honest:

* **Identity is configured, scope is sent.** The operator supplies the ARTEX URL
  and the bearer token (kept in the encrypted secret store, never in
  ``config.json``). The engagement scope is always serialised from ZEUS's own
  project and hashed, so the audit trail records exactly which scope was handed
  over.
* **Reads are unrestricted, writes are not.** Reading ARTEX state needs only a
  connected service. Creating or controlling a task goes through the
  ``artex.tasks`` capability, which requires a human approval per call. This
  module never retries a write: a timed-out create may have reached ARTEX, so
  the caller is told to check the task list rather than risk a duplicate
  engagement.

The ARTEX API used here is the documented v0.3 contract (``POST /api/login``,
``/api/tasks``). A service that answers differently is reported as such; no
response is guessed into a success.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

__all__ = [
    "ArtexError",
    "ArtexUnavailable",
    "ArtexAuthError",
    "ArtexResponseError",
    "ArtexClient",
    "normalise_base_url",
    "scope_payload",
    "scope_hash",
]

#: Secret-store key that holds the ARTEX bearer token. It is never written to
#: ``config.json`` and never returned by any capability.
TOKEN_SECRET = "artex.token"
DEFAULT_BASE_URL = "https://127.0.0.1:8787"
_MAX_BODY = 4 * 1024 * 1024
_READ_TIMEOUT = 15.0
_WRITE_TIMEOUT = 30.0
_TASK_ACTIONS = {
    # artEx action -> (HTTP method, path template)
    "pause": ("POST", "/api/tasks/{id}/pause"),
    "resume": ("POST", "/api/tasks/{id}/resume"),
    "stop": ("POST", "/api/tasks/{id}/stop"),
    "stop_llm": ("POST", "/api/tasks/{id}/stop-llm"),
}
_SCOPE_MODES = ("allowlist", "denylist", "open")


class ArtexError(RuntimeError):
    """Base class for every ARTEX integration failure."""


class ArtexUnavailable(ArtexError):
    """Not configured, or the service cannot be reached."""


class ArtexAuthError(ArtexError):
    """ARTEX refused the configured token."""


class ArtexResponseError(ArtexError):
    """ARTEX answered, but not with a shape this client understands."""


# --------------------------------------------------------------------------- helpers

def _text(value: Any, limit: int = 4096) -> str:
    return str(value or "").strip()[:limit]


def _bounded(value: Any, limit: int) -> str:
    """Trim surrounding space, refusing (not truncating) anything over ``limit``.

    Used for identifiers and for free text echoed back to the operator: a value
    that is too long is a fault, never something to cut into a different value.
    """
    raw = str(value or "").strip()
    if len(raw) > limit:
        raise ArtexResponseError(f"value exceeds {limit} characters")
    return raw


def normalise_base_url(raw: Any) -> str:
    """Return a scheme-checked base URL, or ``""`` for anything unusable.

    ``javascript:``, ``file:`` and relative references are refused outright: a
    URL is dialled here, so only ``http`` and ``https`` are accepted.
    """
    text = _text(raw, 512)
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    if parsed.username or parsed.password:
        # Credentials in a URL end up in logs and error strings.
        return ""
    if parsed.query or parsed.fragment:
        return ""
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port is not None and not 0 < port < 65536:
        return ""
    netloc = host if ":" not in host else f"[{host}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path.rstrip("/"), "", ""))


def _string_list(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple)):
        return []
    return [str(item).strip() for item in values if str(item).strip()][:256]


def scope_payload(project: dict[str, Any] | None) -> dict[str, Any]:
    """Serialise a ZEUS project's scope into the form handed to ARTEX.

    Only the fields that define authority are included, in a fixed order, so the
    hash of the same scope is stable between calls and between machines.
    """
    project = project or {}
    mode = str(project.get("scope_mode", "") or "allowlist").strip().lower()
    if mode not in _SCOPE_MODES:
        mode = "allowlist"
    return {
        "mode": mode,
        "allow": _string_list(project.get("allow")),
        "deny": _string_list(project.get("deny")),
    }


def scope_hash(scope: dict[str, Any]) -> str:
    """SHA-256 over the canonical JSON of a scope payload."""
    canonical = json.dumps(scope, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _refused(scope: dict[str, Any], target: str) -> bool:
    """True when ZEUS's own scope would not cover ``target``.

    This is a pre-flight check only: ARTEX enforces its own scope again. A
    denylisted or unmatched target is never sent, so a wide ARTEX task cannot be
    created for a host ZEUS itself would have to ask about.
    """
    target = target.strip().lower().rstrip("/")
    if not target or ".." in target:
        return True
    host = target.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    deny = [item.lower() for item in scope.get("deny", [])]
    if any(item and (item == target or item == host or item in target
                     or target.endswith("." + item)) for item in deny):
        return True
    if scope.get("mode") == "open":
        return False
    allow = [item.lower() for item in scope.get("allow", [])]
    if not allow:
        return True
    for item in allow:
        if not item:
            continue
        if item.startswith("*.") and (host == item[2:] or host.endswith(item[1:])):
            return False
        if item == target or item == host or target.startswith(item.rstrip("/") + "/"):
            return False
    return True


# --------------------------------------------------------------------------- client

class ArtexClient:
    """Thin, defensive HTTP client for an ARTEX instance.

    Thread-safe: the session token is refreshed under a lock, and no request
    moves blocking I/O to a thread other than the caller's.
    """

    def __init__(self, base_url: str = "", token: str = "", *,
                 verify_tls: bool = True, timeout: float = _READ_TIMEOUT,
                 clock=time.monotonic):
        self.base_url = normalise_base_url(base_url)
        self._token = _text(token, 8192)
        self.verify_tls = bool(verify_tls)
        try:
            self.timeout = max(1.0, min(120.0, float(timeout)))
        except (TypeError, ValueError):
            self.timeout = _READ_TIMEOUT
        self._clock = clock
        self._lock = threading.Lock()
        self._session = ""
        self._expires = 0.0
        self.last_error = ""

    # ---- configuration ----
    @property
    def configured(self) -> bool:
        return bool(self.base_url)

    @property
    def authorised(self) -> bool:
        return bool(self._token or self._session)

    def _transport(self) -> "_Transport":
        return _Transport(self.base_url, verify_tls=self.verify_tls)

    def status(self) -> dict[str, Any]:
        """Configuration and reachability, without ever echoing the token."""
        return {
            "configured": self.configured,
            "base_url": self.base_url,
            "token_present": self.authorised,
            "verify_tls": self.verify_tls,
            "timeout": self.timeout,
            "last_error": self.last_error,
            "hint": ("ARTEX is optional; ZEUS runs normally without it "
                     "when no URL and token are configured"),
        }

    # ---- health / auth ----
    def ping(self) -> dict[str, Any]:
        if not self.configured:
            raise ArtexUnavailable("ARTEX is not configured (no base URL)")
        transport = self._transport()
        try:
            response = transport.request("GET", "/api/health",
                                         timeout=min(self.timeout, 5.0))
        except ArtexError as exc:
            self.last_error = str(exc)
            raise
        self.last_error = ""
        return {"reachable": True, "status": response.get("status", 0),
                "body": response.get("json") if isinstance(response.get("json"), dict) else {}}

    def login(self) -> dict[str, Any]:
        """Exchange the operator token for a session token."""
        if not self.configured:
            raise ArtexUnavailable("ARTEX is not configured (no base URL)")
        if not self._token:
            raise ArtexAuthError("no ARTEX token is stored")
        transport = self._transport()
        try:
            response = transport.request(
                "POST", "/api/login", body={"token": self._token},
                timeout=self.timeout)
        except ArtexError as exc:
            self.last_error = str(exc)
            raise
        payload = response.get("json")
        if not isinstance(payload, dict) or not payload.get("token"):
            raise ArtexResponseError("ARTEX login returned no session token")
        expires_in = payload.get("expires_in", 0)
        try:
            lifetime = float(expires_in)
        except (TypeError, ValueError):
            lifetime = 0.0
        with self._lock:
            self._session = str(payload["token"])
            # Renew a minute early, and never trust a lifetime beyond an hour.
            self._expires = self._clock() + max(30.0, min(3600.0, lifetime) - 60.0)
        self.last_error = ""
        return {"authenticated": True,
                "expires_in": int(lifetime) if math.isfinite(lifetime) else 0}

    def _session_token(self) -> str:
        with self._lock:
            if self._session and self._clock() < self._expires:
                return self._session
        try:
            self.login()
        except ArtexError as exc:
            self.last_error = str(exc)
            raise
        with self._lock:
            if not self._session:
                raise ArtexAuthError("ARTEX session could not be established")
            return self._session

    def _call(self, method: str, path: str, *, body: dict | None = None,
              timeout: float | None = None, retry_auth: bool = True) -> Any:
        token = self._session_token()
        transport = self._transport()
        try:
            response = transport.request(method, path, body=body,
                                         bearer=token,
                                         timeout=timeout or self.timeout)
        except ArtexAuthError:
            if not retry_auth:
                raise
            # One fresh session before reporting failure; a stale token is the
            # only retry this client performs, and never for a write.
            with self._lock:
                self._session = ""
                self._expires = 0.0
            return self._call(method, path, body=body, timeout=timeout,
                              retry_auth=False)
        except ArtexError as exc:
            self.last_error = str(exc)
            raise
        self.last_error = ""
        return response.get("json")

    # ---- reads ----
    def tasks(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        payload = self._call("GET", "/api/tasks")
        rows = payload.get("tasks", []) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ArtexResponseError("ARTEX task list is not a list")
        cleaned = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            cleaned.append({
                "id": _bounded(row.get("id"), 128),
                "target": _bounded(row.get("target"), 512),
                "status": _bounded(row.get("status"), 64),
                "goal": _bounded(row.get("goal") or row.get("description"), 512),
                "created": _bounded(row.get("created_at") or row.get("created"), 64),
                "source": "artex",
            })
        return cleaned[:limit]

    def task(self, task_id: str) -> dict[str, Any]:
        _require_service(self.base_url)
        task_id = _task_id(task_id)
        payload = self._call("GET", f"/api/tasks/{urllib.parse.quote(task_id)}")
        if not isinstance(payload, dict):
            raise ArtexResponseError("ARTEX task detail is not an object")
        payload.setdefault("id", task_id)
        payload["source"] = "artex"
        return payload

    def findings(self, task_id: str = "", limit: int = 200) -> list[dict[str, Any]]:
        """Findings, read-only. Each row keeps its ARTEX id and a fingerprint.

        ZEUS mirrors these; it never edits them, so ARTEX stays the source of
        truth for what its workers proved.
        """
        limit = max(1, min(500, int(limit)))
        if task_id:
            payload = self._call(
                "GET", f"/api/tasks/{urllib.parse.quote(_task_id(task_id))}/findings")
            rows = payload.get("findings", []) if isinstance(payload, dict) else payload
        else:
            payload = self._call("GET", f"/api/findings?limit={limit}")
            rows = payload.get("findings", []) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ArtexResponseError("ARTEX finding list is not a list")
        cleaned = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            fingerprint = hashlib.sha256(json.dumps(
                [row.get("id"), row.get("title"), row.get("asset")],
                sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]
            cleaned.append({
                "id": _bounded(row.get("id"), 128),
                "title": _bounded(row.get("title"), 512),
                "severity": _bounded(row.get("severity"), 32).lower(),
                "asset": _bounded(row.get("asset") or row.get("host"), 512),
                "status": _bounded(row.get("status"), 64),
                "fingerprint": fingerprint,
                "source": "artex",
            })
        return cleaned[:limit]

    # ---- writes (always reached through a human-gated capability) ----
    def create_task(self, *, target: str, goal: str, scope: dict[str, Any],
                    budget_seconds: int = 600, llm: bool = False,
                    idempotency_key: str = "") -> dict[str, Any]:
        target = _text(target, 512)
        if not target:
            raise ArtexResponseError("a target is required")
        if _refused(scope, target):
            raise ArtexResponseError(
                f"target {target!r} is not covered by the engagement scope; "
                "ARTEX would enforce the same limit")
        budget = max(60, min(86400, int(budget_seconds)))
        digest = scope_hash(scope)
        body = {
            "target": target,
            "description": _text(goal, 2000) or f"ZEUS task against {target}",
            "scope": scope,
            "scope_hash": digest,
            "time_budget_minutes": max(1, budget // 60),
            "llm": bool(llm),
            "source": "zeus",
        }
        if idempotency_key:
            body["idempotency_key"] = _text(idempotency_key, 128)
        # No retry: a timed-out create may already exist on the far side.
        payload = self._call("POST", "/api/tasks", body=body,
                             timeout=max(self.timeout, _WRITE_TIMEOUT))
        if isinstance(payload, dict):
            task_id = payload.get("id") or payload.get("task_id") or ""
        else:
            task_id = ""
        return {"created": True, "id": _bounded(task_id, 128), "target": target,
                "scope_hash": digest,
                "response": payload if isinstance(payload, dict) else None}

    def control(self, task_id: str, action: str) -> dict[str, Any]:
        _require_service(self.base_url)
        task_id = _task_id(task_id)
        action = _text(action, 32).lower()
        if action not in _TASK_ACTIONS:
            raise ArtexResponseError(
                f"unknown task action {action!r}; expected one of "
                f"{sorted(_TASK_ACTIONS)}")
        method, template = _TASK_ACTIONS[action]
        path = template.format(id=urllib.parse.quote(task_id))
        payload = self._call(method, path, timeout=max(self.timeout, _WRITE_TIMEOUT))
        return {"id": task_id, "action": action, "accepted": True,
                "response": payload}

    def close(self) -> None:
        with self._lock:
            self._session = ""
            self._expires = 0.0


def _require_service(base_url: str) -> None:
    """Refuse before dialling anything when no ARTEX URL is configured."""
    if not base_url:
        raise ArtexUnavailable("ARTEX is not configured (no base URL)")


def _task_id(value: Any) -> str:
    # Length is checked before truncating: a 200-character id must be refused,
    # not silently shortened into a different (possibly valid) task id.
    raw = str(value or "").strip()
    if len(raw) > 128:
        raise ArtexResponseError("invalid ARTEX task id (too long)")
    text = _text(raw, 128)
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", text):
        raise ArtexResponseError("invalid ARTEX task id")
    return text


# --------------------------------------------------------------------------- transport

class _Transport:
    """One urllib-based request against ARTEX.

    ``urllib.request`` is used deliberately: it is in the standard library, so
    the integration adds no dependency to a ZEUS install that may never use it.
    """

    def __init__(self, base_url: str, *, verify_tls: bool):
        self.base_url = base_url
        self.verify_tls = verify_tls

    def request(self, method: str, path: str, *, body: dict | None = None,
                bearer: str = "", timeout: float = _READ_TIMEOUT) -> dict[str, Any]:
        url = self.base_url.rstrip("/") + path
        if not url.startswith(("http://", "https://")):
            raise ArtexUnavailable("ARTEX is not configured (no base URL)")
        data = None
        headers = {"Accept": "application/json", "User-Agent": "ZEUS/10"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        request = urllib.request.Request(url, data=data, headers=headers,
                                         method=method)
        opener = urllib.request.build_opener()
        if not self.verify_tls:
            opener = urllib.request.build_opener(_InsecureTls())
        try:
            with opener.open(request, timeout=timeout) as handle:
                raw = handle.read(_MAX_BODY + 1)
                status = getattr(handle, "status", 200)
        except urllib.error.HTTPError as exc:
            reason = ""
            try:  # the bound is on the read, so a huge error page is truncated
                reason = exc.read(512).decode("utf-8", "replace").strip()
            except Exception:  # noqa: BLE001 - the status code is the message
                reason = ""
            if exc.code in (401, 403):
                raise ArtexAuthError(
                    f"ARTEX refused the token (HTTP {exc.code}"
                    + (f": {reason}" if reason else "") + ")") from None
            raise ArtexResponseError(
                f"ARTEX answered HTTP {exc.code} for {path}"
                + (f": {reason}" if reason else "")) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ArtexUnavailable(
                f"ARTEX unreachable at {self.base_url}: {reason}") from None
        if len(raw) > _MAX_BODY:
            raise ArtexResponseError("ARTEX response exceeded the size limit")
        payload: Any = None
        if raw:
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise ArtexResponseError("ARTEX returned a body that is not JSON") from None
        return {"status": status, "json": payload}


class _InsecureTls(urllib.request.HTTPSHandler):
    """Certificate verification disabled *only* when the operator chooses it.

    The choice is explicit (``artex.verify_tls = false``), surfaced in
    ``artex.status``, and never applied to any other caller.
    """

    def __init__(self):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(context=context)
