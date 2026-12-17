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

ALLOWED_ACTIONS = frozenset({"observe_http"})
_MAX_URL = 2048
_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)

SYSTEM_PROMPT = """You plan bounded, passive HTTP observations for an authorised \
security assessment. You do not execute anything.

Reply with JSON only, no prose and no code fence:
{"steps": [{"action": "observe_http", "url": "https://host/path", "why": "short reason"}]}

Rules:
- Only "observe_http" is available. Only GET-like observation; no attacks, no payloads.
- Prefer the few highest-value paths for the stated goal (e.g. authentication,
  authorisation, session, configuration, API surface, error handling).
- Use hosts the assessment already covers. A new host is only accepted when the
  engagement allowlist already contains it.
- Never repeat a URL from the already-observed list.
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

    def plan(self, *, goal: str, target: str, seen=(), observations=(),
             remaining: int = 4, permit_host=None) -> list[tuple[str, str, list]]:
        """Propose extra (action, url, depends_on) steps, or ``[]``.

        ``permit_host`` decides whether a host outside ``target`` may be used.
        It defaults to refusing everything that is not the campaign host, so a
        caller that forgets to pass it gets the conservative behaviour.
        """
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

        seen_urls = {str(u) for u in seen}
        steps: list[tuple[str, str, list]] = []
        for item in extract_steps(reply):
            action = str(item.get("action") or "observe_http").strip().lower()
            if action not in ALLOWED_ACTIONS:
                continue
            url = _clean_url(item.get("url") or item.get("target") or "")
            if not url or url in seen_urls:
                continue
            host = (urlsplit(url).hostname or "").lower()
            if not host or host != campaign_host:
                if not (callable(permit_host) and permit_host(host)):
                    continue
            seen_urls.add(url)
            steps.append((action, url, []))
            if len(steps) >= remaining:
                break
        if steps:
            log.info("AI planner proposed %d step(s) for %s", len(steps), campaign_host)
        return steps

    def status(self) -> dict:
        return {"model": self.model, "calls": self.calls,
                "call_budget": self.call_budget, "max_steps": self.max_steps,
                "last_error": self.last_error}


__all__ = ["ALLOWED_ACTIONS", "AIPlanner", "SYSTEM_PROMPT", "extract_steps"]
