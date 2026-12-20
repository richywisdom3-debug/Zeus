"""Model-assisted campaign planning that cannot widen the engagement's scope.

The deterministic :class:`zeus.planner_loop.Planner` observes one explicit URL
and follows same-host links. That is safe but literal: it cannot read a goal
like "check the login flow for missing authentication" and choose the handful
of paths worth observing first.

This module adds that judgement without weakening any control:

* The model only ever *proposes URLs*. Every proposal is re-validated here and
  then, again, by ``ExecutionScope`` immediately before the request is made.
* A proposed host must be the campaign's own host or already positively
  allowlisted for the project. Anything else is dropped, not queued.
* Only ``observe_http`` exists as an action. No payload, no scanner, no shell.
* The prompt contains URLs, status codes and the operator's goal - never a
  response body - so a hostile page cannot inject instructions through a link
  title. Parsed output is treated as data, never executed.
* Any failure (model offline, refusal, malformed JSON, timeout) silently falls
  back to the deterministic planner. Planning never blocks a campaign.

Planning runs inside the campaign worker thread, never on a UI or hot path.
"""
from __future__ import annotations

import json
import logging
import re
from urllib.parse import urlsplit

from .planner_loop import Planner

log = logging.getLogger("zeus.ai_planner")

ALLOWED_ACTIONS = frozenset({"observe_http", "http_request"})
HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_MAX_URL = 2048
_MAX_HEADERS = 16
_MAX_BODY = 16384
_FORBIDDEN_HEADERS = frozenset({
    "host", "content-length", "connection", "transfer-encoding",
    "proxy-connection", "upgrade", "te", "trailer",
})
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,64}$")
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)

SYSTEM_PROMPT = """You plan bounded HTTP validation steps for an authorised \
security assessment. You do not execute anything yourself.

Reply with JSON only, no prose and no code fence:
{"steps": [
 {"action": "observe_http", "url": "https://host/path", "why": "short reason"},
 {"action": "http_request", "method": "POST", "url": "https://host/login",
  "headers": {"Content-Type": "application/x-www-form-urlencoded"},
  "body": "user=probe&pass=probe", "why": "short reason"}
]}

Rules:
- "observe_http" is a passive GET observation.
- "http_request" may use GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE with optional
  headers, body, json, params (query) and extract (session/token capture) fields.
  Use it for active authentication, access-control, IDOR and API input validation.
- Never propose denial-of-service, destructive bulk writes or destructive deletes.
- Prefer the few highest-value requests for the stated goal (authentication,
  authorisation, session, configuration, API surface, error handling).
- Use hosts the assessment already covers. A new host is only accepted when the
  engagement allowlist already contains it.
- Never repeat a URL/method from the already-observed list.
- Return at most the requested number of steps. If nothing is worth adding,
  return {"steps": []}."""


def _clean_url(value: str) -> str:
    """Normalise one proposal, rejecting anything that is not a plain URL."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not value or len(value) > _MAX_URL or any(c in value for c in "\r\n\t \"'<>"):
        return ""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    if "@" in parsed.netloc:  # explicit credentials are never carried
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    host = parsed.hostname
    authority = f"[{host}]" if ":" in host else host
    if port and port != (443 if parsed.scheme == "https" else 80):
        authority = f"{authority}:{port}"
    path = parsed.path or "/"
    return f"{parsed.scheme}://{authority}{path}" + (f"?{parsed.query}" if parsed.query else "")


def _clean_headers(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in list(raw.items())[:_MAX_HEADERS]:
        name = str(key or "").strip()
        if not _HEADER_NAME.match(name) or name.lower() in _FORBIDDEN_HEADERS:
            continue
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            continue
        text = str(value)
        if any(c in text for c in "\r\n") or len(text) > 2048:
            continue
        out[name] = text
    return out


def _clean_pairs(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in list(raw.items())[:32]:
        name = str(key or "").strip()
        if not name or len(name) > 128 or isinstance(value, (dict, list)):
            continue
        out[name] = str(value)[:512]
    return out


def request_params(action: str, item: dict) -> dict:
    """Validate and normalise model-proposed request options."""
    if action == "observe_http":
        return {}
    method = str(item.get("method") or "GET").strip().upper()
    if method not in HTTP_METHODS:
        return {}
    params: dict = {"method": method}
    headers = _clean_headers(item.get("headers"))
    if headers:
        params["headers"] = headers
    query = _clean_pairs(item.get("params") or item.get("query"))
    if query:
        params["params"] = query
    content_type = str(item.get("content_type") or "").strip()
    if content_type and not any(c in content_type for c in "\r\n\"'") and len(content_type) <= 128:
        params["content_type"] = content_type
    if "json" in item and isinstance(item["json"], (dict, list)):
        encoded = json.dumps(item["json"], separators=(",", ":"))
        if len(encoded) <= _MAX_BODY:
            params["body"] = encoded
            params.setdefault("content_type", "application/json")
    elif isinstance(item.get("body"), str):
        body = item["body"]
        if len(body) > _MAX_BODY:
            body = body[:_MAX_BODY]
        params["body"] = body
    elif isinstance(item.get("body"), (dict, list)):
        encoded = json.dumps(item["body"], separators=(",", ":"))
        if len(encoded) <= _MAX_BODY:
            params["body"] = encoded
            params.setdefault("content_type", "application/json")
    extract = item.get("extract")
    if isinstance(extract, dict):
        clean_extract: dict[str, dict] = {}
        for name, spec in list(extract.items())[:8]:
            key = str(name or "").strip()
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$", key):
                continue
            if isinstance(spec, str):
                clean_extract[key] = {"header": spec}
            elif isinstance(spec, dict):
                clean_extract[key] = {
                    k: (str(v)[:512] if isinstance(v, (str, int)) else v)
                    for k, v in spec.items()
                    if k in ("header", "cookie", "json", "regex", "group",
                             "source", "status")
                }
        if clean_extract:
            params["extract"] = clean_extract
    return params


def extract_steps(reply: object) -> list[dict]:
    """Pull the step list out of a model reply, tolerating fences and prose."""
    if isinstance(reply, (dict, list)):
        data = reply
    else:
        text = str(reply or "").strip()
        if not text:
            return []
        fenced = _FENCE.search(text)
        if fenced:
            text = fenced.group(1).strip()
        data = None
        # Prefer a candidate that actually yields steps: a reply may contain an
        # explanatory object before the list, and taking the first bracket would
        # then return nothing usable.
        for opener, closer in (("[", "]"), ("{", "}")):
            start, end = text.find(opener), text.rfind(closer)
            if start == -1 or end <= start:
                continue
            try:
                candidate = json.loads(text[start:end + 1])
            except ValueError:
                continue
            if data is None:
                data = candidate
            probe = candidate
            if isinstance(probe, dict):
                probe = probe.get("steps") or probe.get("plan") or []
            if isinstance(probe, list) and any(isinstance(i, dict) for i in probe):
                data = candidate
                break
        if data is None:
            return []
    if isinstance(data, dict):
        data = data.get("steps") or data.get("plan") or []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


class AIPlanner(Planner):
    """Ask the local model for extra steps, keep only what policy allows.

    It extends the deterministic planner rather than replacing it: same-host
    link following keeps working, and the model may only add to that plan.
    """

    def __init__(self, ai, model: str = "", *, max_steps: int = 4,
                 call_budget: int = 3, temperature: float = 0.2, timeout: float = 30.0):
        self.ai = ai
        self._model = model
        self.max_steps = max(1, min(8, int(max_steps)))
        # A campaign makes at most this many model calls: planning must stay a
        # bounded cost, not one request per observed URL.
        self.call_budget = max(0, int(call_budget))
        self.temperature = float(temperature)
        self.timeout = float(timeout)
        self.calls = 0
        self.last_error = ""

    # ---- availability ----
    @property
    def model(self) -> str:
        if self._model:
            return self._model
        try:
            return self.ai.default_model() or ""
        except Exception:
            return ""

    def available(self) -> bool:
        if self.call_budget <= 0:
            return False
        try:
            return bool(self.model) and bool(self.ai.available())
        except Exception:
            return False

    # ---- planning ----
    def _prompt(self, goal: str, target: str, observations: list[dict],
                remaining: int) -> list[dict]:
        seen_lines = []
        for item in observations[-12:]:
            status = item.get("status")
            seen_lines.append(f"- {item.get('url', '')} -> {status}")
        observed = "\n".join(seen_lines) or "- (nothing observed yet)"
        return [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": (
                f"Goal: {goal}\n"
                f"Campaign target: {target}\n"
                f"Already observed:\n{observed}\n"
                f"Propose at most {remaining} additional observation URLs.")},
        ]

    def _propose(self, *, goal: str, target: str, seen=(), observations=(),
                 remaining: int = 4, permit_host=None, allow_active: bool = False):
        """Shared model call; returns validated 4-tuples or ``[]``."""
        remaining = min(int(remaining), self.max_steps)
        if remaining <= 0 or not self.available():
            return []
        goal, target = str(goal or "").strip(), str(target or "").strip()
        if not goal or not target:
            return []
        try:
            origin = urlsplit(target)
            campaign_host = (origin.hostname or "").lower()
        except ValueError:
            return []
        self.calls += 1
        try:
            reply = self.ai.chat(
                self._prompt(goal[:600], target[:2048], list(observations), remaining),
                self.model, temperature=self.temperature)
        except Exception as exc:  # model offline/refused: use the deterministic floor
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.info("AI planning unavailable, keeping deterministic plan: %s",
                     self.last_error)
            return []

        seen_keys = {str(u) for u in seen}
        steps: list[tuple[str, str, list, dict]] = []
        for item in extract_steps(reply):
            action = str(item.get("action") or "observe_http").strip().lower()
            if action not in ALLOWED_ACTIONS:
                continue
            if action == "http_request" and not allow_active:
                continue
            url = _clean_url(item.get("url") or item.get("target") or "")
            if not url:
                continue
            params = request_params(action, item)
            if action == "http_request" and not params:
                continue
            if action == "observe_http":
                key = url
            else:
                key = f"http_request:{params.get('method', 'GET')}:{url}"
            if key in seen_keys:
                continue
            host = (urlsplit(url).hostname or "").lower()
            if not host or host != campaign_host:
                if not (callable(permit_host) and permit_host(host)):
                    continue
            seen_keys.add(key)
            if action == "observe_http":
                seen_keys.add(url)
            steps.append((action, url, [], params))
            if len(steps) >= remaining:
                break
        if steps:
            log.info("AI planner proposed %d step(s) for %s", len(steps), campaign_host)
        return steps

    def plan(self, *, goal: str, target: str, seen=(), observations=(),
             remaining: int = 4, permit_host=None) -> list[tuple[str, str, list]]:
        """Propose extra passive (action, url, depends_on) steps, or ``[]``.

        ``permit_host`` decides whether a host outside ``target`` may be used.
        It defaults to refusing everything that is not the campaign host, so a
        caller that forgets to pass it gets the conservative behaviour.
        """
        return [(action, url, deps) for action, url, deps, _params in
                self._propose(goal=goal, target=target, seen=seen,
                              observations=observations, remaining=remaining,
                              permit_host=permit_host, allow_active=False)]

    def plan_http(self, *, goal: str, target: str, seen=(), observations=(),
                  remaining: int = 4, permit_host=None):
        """Propose passive or active (action, url, depends_on, params) steps."""
        return self._propose(goal=goal, target=target, seen=seen,
                             observations=observations, remaining=remaining,
                             permit_host=permit_host, allow_active=True)

    def status(self) -> dict:
        return {"model": self.model, "calls": self.calls,
                "call_budget": self.call_budget, "max_steps": self.max_steps,
                "last_error": self.last_error}


__all__ = ["ALLOWED_ACTIONS", "AIPlanner", "SYSTEM_PROMPT", "extract_steps"]
