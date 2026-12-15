"""Local and external model access over plain HTTP.

Ollama is queried directly (stdlib HTTP, no SDK). External OpenAI-compatible
providers are queried only after the approval engine has authorised the
outbound transfer. Nothing here stores a credential.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Iterable

from .cache import TTLCache, key_for


class AIError(RuntimeError):
    pass


@dataclass
class ModelInfo:
    name: str
    provider: str
    size: int | None = None
    family: str = ""
    modified: str = ""


class AIClient:
    def __init__(self, config, secrets=None, metrics=None, cache_ttl: float = 300.0):
        self.config = config
        self.secrets = secrets
        self.metrics = metrics
        self.cache = TTLCache(maxsize=64, ttl=cache_ttl, metrics=metrics, name="ai")

    # ---- configuration ----
    @property
    def provider(self) -> str:
        return self.config.get("ai.provider", "ollama")

    @property
    def ollama_url(self) -> str:
        return (self.config.get("ai.ollama_url", "http://127.0.0.1:11434") or "").rstrip("/")

    @property
    def external_url(self) -> str:
        return (self.config.get("ai.external_base_url", "") or "").rstrip("/")

    @property
    def external_key(self) -> str:
        if self.secrets is not None:
            try:
                return self.secrets.get("ai.external_api_key") or ""
            except Exception:
                return ""
        return ""

    def default_model(self) -> str:
        role = self.config.get("ai.roles.general", "")
        if role:
            return role
        if self.provider == "openai":
            return self.config.get("ai.external_model", "") or ""
        return self.config.get("ai.ollama_model", "") or ""

    # ---- discovery ----
    def list_models(self, timeout: int = 8) -> list[ModelInfo]:
        models: list[ModelInfo] = []
        errors: list[str] = []
        try:
            request = urllib.request.Request(f"{self.ollama_url}/api/tags", method="GET")
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
            for entry in payload.get("models", []):
                models.append(ModelInfo(
                    name=entry.get("name", ""), provider="ollama",
                    size=entry.get("size"), family=(entry.get("details") or {}).get("family", ""),
                    modified=entry.get("modified_at", "")))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            errors.append(f"ollama: {exc}")
        if self.external_url and self.external_key and self.provider == "openai":
            try:
                request = urllib.request.Request(
                    f"{self.external_url}/models",
                    headers={"Authorization": f"Bearer {self.external_key}"})
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                for entry in payload.get("data", []):
                    models.append(ModelInfo(name=entry.get("id", ""), provider="external"))
            except (urllib.error.URLError, OSError, ValueError) as exc:
                errors.append(f"external: {exc}")
        if not models:
            raise AIError("; ".join(errors) or "no model provider reachable")
        return sorted(models, key=lambda m: (m.provider, m.name))

    # ---- inference ----
    def chat(self, messages: list[dict], model: str,
             on_token: Callable[[str], None] | None = None,
             cancel: threading.Event | None = None,
             temperature: float = 0.3) -> str:
        if not model:
            raise AIError("no model selected")
        if self.provider == "disabled":
            raise AIError("AI provider is disabled in settings")
        # Deterministic, non-streamed requests are safe to reuse: the same
        # prompt to the same model returns the same answer, so a repeat costs
        # nothing. Streaming and sampling calls are never cached.
        if on_token is None and temperature <= 0.4:
            cache_key = key_for("ai", self.provider, model,
                                round(float(temperature), 3), messages)
            return self.cache.get_or_compute(
                cache_key,
                lambda: self._complete(messages, model, temperature))
        return self._complete(messages, model, temperature, on_token, cancel)

    def _complete(self, messages: list[dict], model: str, temperature: float,
                  on_token: Callable[[str], None] | None = None,
                  cancel: threading.Event | None = None) -> str:
        if self.provider == "openai":
            return self._chat_openai(messages, model, on_token, cancel, temperature)
        return self._chat_ollama(messages, model, on_token, cancel, temperature)

    def _chat_ollama(self, messages, model, on_token, cancel, temperature) -> str:
        body = json.dumps({
            "model": model, "messages": messages, "stream": bool(on_token),
            "options": {"temperature": temperature},
        }).encode("utf-8")
        request = urllib.request.Request(
            f"{self.ollama_url}/api/chat", data=body, method="POST",
            headers={"Content-Type": "application/json"})
        chunks: list[str] = []
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                if not on_token:
                    payload = json.loads(response.read().decode("utf-8"))
                    content = (payload.get("message") or {}).get("content", "")
                    return content
                for raw in response:
                    if cancel is not None and cancel.is_set():
                        break
                    line = raw.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    try:
                        payload = json.loads(line)
                    except ValueError:
                        continue
                    piece = (payload.get("message") or {}).get("content", "")
                    if piece:
                        chunks.append(piece)
                        on_token(piece)
                    if payload.get("done"):
                        break
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise AIError(f"ollama HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise AIError(f"ollama unreachable: {exc}") from exc
        return "".join(chunks)

    def _chat_openai(self, messages, model, on_token, cancel, temperature) -> str:
        if not self.external_url:
            raise AIError("external provider URL is not configured")
        if not self.external_key:
            raise AIError("external provider key is not configured")
        body = json.dumps({
            "model": model, "messages": messages, "temperature": temperature,
            "stream": bool(on_token),
        }).encode("utf-8")
        request = urllib.request.Request(
            f"{self.external_url}/chat/completions", data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.external_key}"})
        chunks: list[str] = []
        try:
            with urllib.request.urlopen(request, timeout=180) as response:
                if not on_token:
                    payload = json.loads(response.read().decode("utf-8"))
                    return payload["choices"][0]["message"]["content"]
                for raw in response:
                    if cancel is not None and cancel.is_set():
                        break
                    line = raw.decode("utf-8", "replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    try:
                        payload = json.loads(data)
                    except ValueError:
                        continue
                    delta = (payload.get("choices") or [{}])[0].get("delta", {})
                    piece = delta.get("content") or ""
                    if piece:
                        chunks.append(piece)
                        on_token(piece)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise AIError(f"provider HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError, KeyError, IndexError) as exc:
            raise AIError(f"provider request failed: {exc}") from exc
        return "".join(chunks)


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _trim(text: str, limit: int) -> str:
    """Keep the head and tail of a long block, marking the elision."""
    text = text or ""
    if len(text) <= limit:
        return text
    head = int(limit * 0.6)
    tail = limit - head - 40
    return f"{text[:head]}\n… {len(text) - head - tail} chars elided …\n{text[-tail:]}"


def _dedupe_lines(text: str) -> str:
    seen: set[str] = set()
    out: list[str] = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped and stripped in seen:
            continue
        seen.add(stripped)
        out.append(line)
    return "\n".join(out)


def build_context(*, project: dict, target: str, findings: Iterable[dict],
                  plan: str, execution_tail: str, model: str,
                  extra: str = "", budget: int = 12000) -> str:
    """Assemble only real state into the assistant prompt, within a budget.

    Findings are ranked by severity before truncation so the highest-value
    evidence survives; repeated execution lines collapse to one occurrence.
    """
    ranked = sorted(list(findings), key=lambda f: SEVERITY_RANK.get(
        str(f.get("severity", "info")).lower(), 9))[:25]
    lines = [
        "Operational context supplied by ZEUS. Use only this data.",
        f"Project: {project.get('name', '')} (scope mode {project.get('scope_mode', '')})",
        f"Allowlist: {', '.join(project.get('allow', [])) or 'none configured'}",
        f"Denylist: {', '.join(project.get('deny', [])) or 'none configured'}",
        f"Active target: {target or 'none'}",
        f"Selected model: {model or 'none'}",
    ]
    if ranked:
        lines.append("Recorded findings:")
        for finding in ranked:
            lines.append(f"- [{finding.get('severity', 'info')}] {finding.get('title', '')} "
                         f"on {finding.get('asset', '')} "
                         f"(confidence {finding.get('confidence', 0):.2f})")
    else:
        lines.append("Recorded findings: none in this operation.")
    if plan:
        lines.append("Plan output:")
        lines.append(_trim(plan, 3000))
    else:
        lines.append("Plan output: none generated yet.")
    tail = _dedupe_lines(execution_tail)
    if tail:
        lines.append("Execution tail:")
        lines.append(_trim(tail, 2500))
    else:
        lines.append("Execution tail: empty.")
    if extra:
        lines.append(_trim(extra, 1200))
    text = "\n".join(lines)
    return _trim(text, budget) if len(text) > budget else text
