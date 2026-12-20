"""Model-provider compatibility layer for the external integration adapter.

Providers are data, not code: any number of profiles can be defined in
``integration/config.json`` with a generic protocol type
(``openai_compatible``, ``ollama``, or generic HTTP with overridden paths).
Discovery, capability detection, selection, health and reconnection are
implemented here, independent of ZEUS's own AI provider settings.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .errors import BadRequest, NotFound, ProviderError
from .util import redact, utcnow


# ---- credential / session helpers ----------------------------------------

_ENV_REF = "${ENV:"


def _env_expand(value: Any) -> Any:
    if isinstance(value, str):
        if value.startswith(_ENV_REF) and value.endswith("}"):
            return os.getenv(value[len(_ENV_REF):-1], "")
        return value
    if isinstance(value, dict):
        return {str(k): _env_expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_env_expand(v) for v in value]
    return value


def _parse_cookie_file(path: Path) -> dict[str, str]:
    """Read a Netscape cookie jar or simple JSON session file into cookies."""
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json" or raw.lstrip().startswith("{"):
        try:
            payload = json.loads(raw)
        except ValueError:
            return {}
        cookies: dict[str, str] = {}
        if isinstance(payload, dict):
            if isinstance(payload.get("cookies"), dict):
                cookies.update({str(k): str(v) for k, v in payload["cookies"].items()})
            if isinstance(payload.get("cookies"), list):
                for item in payload["cookies"]:
                    if isinstance(item, dict) and item.get("name") is not None:
                        cookies[str(item["name"])] = str(item.get("value", ""))
            if not cookies:
                for key, value in payload.items():
                    if isinstance(value, (str, int, float)):
                        cookies[str(key)] = str(value)
        return cookies
    cookies = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            cookies[parts[5]] = parts[6]
    return cookies


def _parse_session_headers(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8", errors="replace")
    if raw.lstrip().startswith("{"):
        try:
            payload = json.loads(raw)
        except ValueError:
            return {}
        headers = payload.get("headers") if isinstance(payload, dict) else None
        if isinstance(headers, dict):
            return {str(k): str(v) for k, v in headers.items()}
    return {}


class ProviderAdapter:
    type_name = "generic"

    def __init__(self, name: str, profile: dict):
        self.name = name
        self.profile = dict(profile or {})

    @property
    def base_url(self) -> str:
        return str(self.profile.get("base_url") or "").rstrip("/")

    def _headers(self, ctx=None) -> tuple[dict[str, str], str]:
        headers = _env_expand(dict(self.profile.get("headers") or {}))
        headers.setdefault("Accept", "application/json")
        source = ""
        token = str(self.profile.get("api_key") or "")
        if token:
            source = "profile"
        if not token:
            env_name = str(self.profile.get("api_key_env") or "")
            if env_name and os.getenv(env_name):
                token = os.getenv(env_name, "")
                source = f"env:{env_name}"
        if not token and self.profile.get("api_key_file"):
            path = Path(str(self.profile["api_key_file"])).expanduser()
            if path.is_file():
                token = path.read_text(encoding="utf-8").strip()
                source = f"file:{path.name}"
        if not token:
            secret_name = str(self.profile.get("secret_name") or "")
            if secret_name and ctx is not None:
                store = getattr(ctx, "secrets", None)
                if store is not None:
                    try:
                        token = store.get(secret_name) or ""
                        if token:
                            source = f"zeus-secret:{secret_name}"
                    except Exception:
                        token = ""
        if not token:
            ename = self.name.upper().replace("-", "_").replace(".", "_")
            for candidate in (f"{ename}_API_KEY", f"{ename}_TOKEN"):
                if os.getenv(candidate):
                    token = os.getenv(candidate, "")
                    source = f"env:{candidate}"
                    break
        if token and "Authorization" not in headers:
            scheme = str(self.profile.get("auth_scheme") or "Bearer")
            headers["Authorization"] = f"{scheme} {token}"
        # Legitimate existing session reuse: an operator-supplied cookie jar
        # or session JSON file, never an automatic scrape of browser storage.
        cookies: dict[str, str] = {}
        for key in ("cookie_file", "session_file"):
            raw_path = str(self.profile.get(key) or "").strip()
            if not raw_path:
                continue
            path = Path(raw_path).expanduser()
            if key == "session_file":
                headers.update({k: v for k, v in _parse_session_headers(path).items()})
            cookies.update(_parse_cookie_file(path))
        if cookies and "Cookie" not in headers:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if source or cookies:
            source = source or "session-file"
        return headers, source

    def _request(self, method: str, path: str, *, body: dict | None = None,
                 timeout: float = 10.0, ctx=None) -> tuple[int, Any, dict]:
        url = f"{self.base_url}{path}"
        headers, _source = self._headers(ctx)
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers,
                                         method=method)
        try:
            context = None
            if url.lower().startswith("https://"):
                verify = self.profile.get("verify_tls", True)
                if verify is False:
                    context = ssl._create_unverified_context()
            with urllib.request.urlopen(request, timeout=timeout,
                                        context=context) as response:
                raw = response.read(4 * 1024 * 1024)
                status = int(getattr(response, "status", 200) or 200)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:800]
            raise ProviderError(
                f"{self.name}: HTTP {exc.code}: {detail}",
                detail={"provider": self.name, "status": exc.code}) from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise ProviderError(
                f"{self.name}: endpoint unreachable: {exc}",
                detail={"provider": self.name, "error": str(exc)}) from None
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProviderError(
                f"{self.name}: invalid JSON response: {exc}",
                detail={"provider": self.name}) from None
        return status, payload, headers

    def discover(self, *, timeout: float = 8.0, ctx=None) -> list[dict]:
        raise NotImplementedError

    def chat(self, *, model: str, messages: list[dict],
             temperature: float = 0.2, max_tokens: int | None = None,
             timeout: float = 30.0, tools: list[dict] | None = None,
             tool_choice: Any = None, extra_options: dict | None = None,
             ctx=None) -> dict:
        raise NotImplementedError


class OpenAICompatibleAdapter(ProviderAdapter):
    """OpenAI /v1/models + /v1/chat/completions wire format.

    Covers local inference servers, BitLLM-style nodes, hosted open-weight
    gateways, NanoGPT-compatible services and future OpenAI-compatible APIs.
    Paths can be overridden in a profile for non-standard providers.
    """

    type_name = "openai_compatible"

    def _model_capabilities(self, entry: dict, model_id: str) -> dict:
        metadata = entry if isinstance(entry, dict) else {}
        lower = model_id.lower()
        declared: list[str] = []
        for key in ("capabilities", "tags"):
            value = metadata.get(key)
            if isinstance(value, list):
                declared.extend(str(item).lower() for item in value)
            elif isinstance(value, dict):
                declared.extend(str(name).lower() for name, enabled
                                in value.items() if enabled)
        modalities = metadata.get("modalities") or metadata.get("modality") or []
        if isinstance(modalities, str):
            modalities = [modalities]
        modalities = [str(item).lower() for item in modalities]
        context = (metadata.get("context_length") or metadata.get("context_window")
                   or metadata.get("max_context_length") or metadata.get("ctx")
                   or metadata.get("context"))
        tools = any(item in declared for item in
                    ("tools", "tool", "function_calling", "functions", "tool_calling"))
        if not tools and isinstance(metadata.get("supports_tools"), bool):
            tools = metadata["supports_tools"]
        if not tools and isinstance(metadata.get("function_calling"), bool):
            tools = metadata["function_calling"]
        vision = any(item in declared for item in ("vision", "image", "multimodal")) \
            or any(item in modalities for item in ("image", "vision"))
        reasoning = any(item in declared for item in
                        ("reasoning", "thinking", "reasoner")) \
            or any(token in lower for token in ("reason", "thinking", "r1"))
        streaming = metadata.get("streaming")
        if streaming is None:
            streaming = True
        source = "metadata" if (declared or modalities or context or tools) else "inferred"
        return {
            "chat": True,
            "streaming": bool(streaming),
            "tools": bool(tools),
            "vision": bool(vision),
            "reasoning": bool(reasoning),
            "embeddings": any(item in declared for item in ("embedding", "embeddings")),
            "context_length": int(context) if isinstance(context, (int, float)) else None,
            "capability_source": source,
        }

    def discover(self, *, timeout: float = 8.0, ctx=None) -> list[dict]:
        path = str(self.profile.get("models_path") or "/models")
        _status, payload, _headers = self._request("GET", path, timeout=timeout, ctx=ctx)
        entries: list[Any] = []
        if isinstance(payload, list):
            entries = payload
        elif isinstance(payload, dict):
            for key in ("data", "models", "result"):
                if isinstance(payload.get(key), list):
                    entries = payload[key]
                    break
        models: list[dict] = []
        for entry in entries:
            if isinstance(entry, str):
                model_id, metadata = entry, {}
            elif isinstance(entry, dict):
                model_id = str(entry.get("id") or entry.get("name")
                               or entry.get("model") or "")
                metadata = entry
            else:
                continue
            if not model_id:
                continue
            models.append({
                "id": model_id,
                "provider": self.name,
                "display_name": str(metadata.get("display_name")
                                    or metadata.get("name") or model_id),
                "owned_by": str(metadata.get("owned_by") or ""),
                "capabilities": self._model_capabilities(metadata, model_id),
                "metadata": redact({k: v for k, v in metadata.items()
                                    if k not in ("capabilities",)}),
            })
        return sorted(models, key=lambda item: item["id"])

    def chat(self, *, model: str, messages: list[dict],
             temperature: float = 0.2, max_tokens: int | None = None,
             timeout: float = 30.0, tools: list[dict] | None = None,
             tool_choice: Any = None, extra_options: dict | None = None,
             ctx=None) -> dict:
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": float(temperature),
            "stream": False,
        }
        if max_tokens is not None:
            body["max_tokens"] = int(max_tokens)
        if tools:
            body["tools"] = tools
            if tool_choice is not None:
                body["tool_choice"] = tool_choice
        extra = self.profile.get("chat_options")
        if isinstance(extra, dict):
            body.update(extra)
        if isinstance(extra_options, dict):
            for key, value in extra_options.items():
                if key not in ("messages", "stream", "model"):
                    body[key] = value
        path = str(self.profile.get("chat_path") or "/chat/completions")
        _status, payload, _headers = self._request(
            "POST", path, body=body, timeout=timeout, ctx=ctx)
        if not isinstance(payload, dict):
            raise ProviderError(f"{self.name}: chat response must be an object")
        choices = payload.get("choices") or []
        content = ""
        finish_reason = ""
        tool_calls: list[dict] = []
        if choices and isinstance(choices[0], dict):
            choice = choices[0]
            finish_reason = str(choice.get("finish_reason") or "")
            message = choice.get("message") or {}
            if isinstance(message, dict):
                raw_content = message.get("content")
                if isinstance(raw_content, list):
                    parts = []
                    for part in raw_content:
                        if isinstance(part, dict) and part.get("type") == "text":
                            parts.append(str(part.get("text") or ""))
                        elif isinstance(part, str):
                            parts.append(part)
                    content = "".join(parts)
                elif raw_content is not None:
                    content = str(raw_content)
                if not content and message.get("reasoning_content"):
                    content = str(message.get("reasoning_content"))
                raw_calls = message.get("tool_calls")
                if isinstance(raw_calls, list):
                    for index, call in enumerate(raw_calls):
                        if not isinstance(call, dict):
                            continue
                        function = call.get("function") or {}
                        if not isinstance(function, dict):
                            continue
                        arguments = function.get("arguments")
                        if not isinstance(arguments, str):
                            arguments = json.dumps(arguments or {})
                        tool_calls.append({
                            "id": str(call.get("id") or f"call_{index}_{self.name}"),
                            "type": "function",
                            "function": {
                                "name": str(function.get("name") or ""),
                                "arguments": arguments,
                            },
                        })
            elif isinstance(choice.get("text"), str):
                content = choice["text"]
        if not content and isinstance(payload.get("content"), str):
            content = payload["content"]
        if tool_calls and not finish_reason:
            finish_reason = "tool_calls"
        return {
            "provider": self.name,
            "model": str(payload.get("model") or model),
            "content": content,
            "tool_calls": tool_calls,
            "finish_reason": finish_reason,
            "usage": payload.get("usage") or {},
            "raw_meta": {"id": payload.get("id", ""),
                         "object": payload.get("object", "")},
        }


def _ollama_native_messages(messages: list[dict]) -> list[dict]:
    """Convert OpenAI-style multipart content to Ollama native messages.

    Ollama's /api/chat expects string content plus base64 `images`;
    OpenAI clients (e.g. OpenComputer screenshots) send content parts
    with text / image_url entries, which Ollama rejects outright.
    Tool-result messages keep their string content untouched.
    """
    normalized: list[dict] = []
    for message in messages:
        if not isinstance(message, dict) or not isinstance(message.get("content"), list):
            normalized.append(message)
            continue
        entry: dict[str, Any] = {k: v for k, v in message.items() if k != "content"}
        texts: list[str] = []
        images: list[str] = []
        for part in message["content"]:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "image_url":
                url = str((part.get("image_url") or {}).get("url") or "")
                if "," in url and url.startswith("data:"):
                    images.append(url.split(",", 1)[1])
                elif url:
                    images.append(url)
            elif part.get("text"):
                texts.append(str(part["text"]))
        entry["content"] = "\n".join(texts)
        if images:
            entry["images"] = images
        normalized.append(entry)
    return normalized


class OllamaAdapter(ProviderAdapter):
    type_name = "ollama"

    def discover(self, *, timeout: float = 8.0, ctx=None) -> list[dict]:
        path = str(self.profile.get("models_path") or "/api/tags")
        _status, payload, _headers = self._request("GET", path, timeout=timeout, ctx=ctx)
        entries = payload.get("models") if isinstance(payload, dict) else payload
        models: list[dict] = []
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            model_id = str(entry.get("name") or entry.get("model") or "")
            if not model_id:
                continue
            details = entry.get("details") or {}
            family = str(details.get("family") or "")
            parameter_size = str(details.get("parameter_size") or "")
            lower = model_id.lower()
            capabilities = {
                "chat": True,
                "streaming": True,
                "tools": "tools" in lower or bool(details.get("tool_support")),
                "vision": any(token in lower for token in ("llava", "vision", "qwen2-vl",
                                                           "minicpm-v", "gemma3")),
                "reasoning": any(token in lower for token in ("deepseek-r1", "qwen3",
                                                              "reason", "thinking")),
                "embeddings": any(token in lower for token in ("nomic-embed", "embed")),
                "context_length": None,
                "capability_source": "metadata",
                "family": family,
                "parameter_size": parameter_size,
            }
            declared = entry.get("capabilities")
            if isinstance(declared, list):
                declared_lower = [str(item).lower() for item in declared]
                if "tools" in declared_lower:
                    capabilities["tools"] = True
                if "vision" in declared_lower:
                    capabilities["vision"] = True
                if "embedding" in declared_lower:
                    capabilities["embeddings"] = True
                capabilities["capability_source"] = "metadata"
            models.append({
                "id": model_id,
                "provider": self.name,
                "display_name": model_id,
                "owned_by": "ollama",
                "capabilities": capabilities,
                "metadata": redact({
                    "size": entry.get("size"),
                    "modified_at": entry.get("modified_at", ""),
                    "details": details,
                }),
            })
        return sorted(models, key=lambda item: item["id"])

    def chat(self, *, model: str, messages: list[dict],
             temperature: float = 0.2, max_tokens: int | None = None,
             timeout: float = 30.0, tools: list[dict] | None = None,
             tool_choice: Any = None, extra_options: dict | None = None,
             ctx=None) -> dict:
        options: dict[str, Any] = {"temperature": float(temperature)}
        if max_tokens is not None:
            options["num_predict"] = int(max_tokens)
        options.update(self.profile.get("chat_options") or {})
        body: dict[str, Any] = {"model": model,
                                "messages": _ollama_native_messages(messages),
                                "stream": False, "options": options}
        if tools:
            body["tools"] = tools
        path = str(self.profile.get("chat_path") or "/api/chat")
        _status, payload, _headers = self._request(
            "POST", path, body=body, timeout=timeout, ctx=ctx)
        if not isinstance(payload, dict):
            raise ProviderError(f"{self.name}: chat response must be an object")
        message = payload.get("message") or {}
        content = ""
        tool_calls: list[dict] = []
        if isinstance(message, dict):
            content = str(message.get("content") or "")
            raw_calls = message.get("tool_calls")
            if isinstance(raw_calls, list):
                for index, call in enumerate(raw_calls):
                    if not isinstance(call, dict):
                        continue
                    function = call.get("function") or {}
                    if not isinstance(function, dict):
                        continue
                    arguments = function.get("arguments")
                    if not isinstance(arguments, str):
                        arguments = json.dumps(arguments or {})
                    tool_calls.append({
                        "id": str(call.get("id") or f"call_{index}_{self.name}"),
                        "type": "function",
                        "function": {
                            "name": str(function.get("name") or ""),
                            "arguments": arguments,
                        },
                    })
        if not content and isinstance(payload.get("response"), str):
            content = payload["response"]
        return {
            "provider": self.name,
            "model": str(payload.get("model") or model),
            "content": content,
            "tool_calls": tool_calls,
            "finish_reason": ("tool_calls" if tool_calls else
                              ("stop" if payload.get("done") else "")),
            "usage": {
                "prompt_tokens": payload.get("prompt_eval_count"),
                "completion_tokens": payload.get("eval_count"),
            },
            "raw_meta": {"done_reason": payload.get("done_reason", "")},
        }


ADAPTERS: dict[str, type[ProviderAdapter]] = {
    "openai_compatible": OpenAICompatibleAdapter,
    "openai": OpenAICompatibleAdapter,
    "ollama": OllamaAdapter,
}


def register_provider_adapter(type_name: str, adapter_cls: type[ProviderAdapter]) -> None:
    """Public plugin hook for future providers without modifying ZEUS."""
    ADAPTERS[str(type_name)] = adapter_cls


class ProviderManager:
    """Profiles, model discovery, selection, health and reconnection."""

    def __init__(self, config, *, secrets=None, audit=None):
        self.config = config
        self.secrets = secrets
        self.audit = audit
        self._lock = threading.RLock()
        self._models: dict[str, list[dict]] = {}
        self._health: dict[str, dict] = {}
        self._last_error: dict[str, str] = {}

    # ---- configuration ------------------------------------------------
    def profiles(self) -> dict[str, dict]:
        return dict(self.config.get("providers", {}) or {})

    def profile(self, name: str) -> dict:
        profiles = self.profiles()
        if name not in profiles:
            raise NotFound(f"unknown provider profile: {name}")
        return dict(profiles[name] or {})

    def _adapter(self, name: str) -> ProviderAdapter:
        profile = self.profile(name)
        type_name = str(profile.get("type") or "openai_compatible").lower()
        adapter_cls = ADAPTERS.get(type_name)
        if adapter_cls is None:
            raise BadRequest(
                f"provider {name!r} has unsupported protocol {type_name!r}; "
                f"known: {sorted(ADAPTERS)}")
        adapter = adapter_cls(name, profile)
        if not adapter.base_url:
            raise BadRequest(f"provider {name!r} has no base_url")
        return adapter

    def _model_settings(self) -> dict:
        return dict(self.config.get("model", {}) or {})

    def _timeout(self) -> float:
        try:
            return max(1.0, min(180.0, float(
                self._model_settings().get("timeout_seconds", 30) or 30)))
        except (TypeError, ValueError):
            return 30.0

    def _attempts(self) -> int:
        try:
            return max(1, min(10, int(
                self._model_settings().get("reconnect_attempts", 2) or 2)))
        except (TypeError, ValueError):
            return 2

    def _record(self, event: str, detail: dict) -> None:
        if callable(self.audit):
            try:
                self.audit(event, detail)
            except Exception:
                pass

    # ---- provider inventory / selection ------------------------------
    def list_providers(self) -> list[dict]:
        out = []
        profiles = self.profiles()
        with self._lock:
            for name in sorted(profiles):
                profile = profiles[name] or {}
                try:
                    adapter = self._adapter(name)
                    _headers, source = adapter._headers(
                        type("Ctx", (), {"secrets": self.secrets})())
                    auth_configured = bool(source)
                except Exception:
                    auth_configured = False
                    source = ""
                health = self._health.get(name) or {}
                out.append({
                    "name": name,
                    "type": str(profile.get("type") or "openai_compatible"),
                    "base_url": str(profile.get("base_url") or ""),
                    "enabled": bool(profile.get("enabled", True)),
                    "default_model": str(profile.get("default_model") or ""),
                    "source": str(profile.get("source") or "config"),
                    "auth_configured": auth_configured,
                    "auth_source": source,
                    "session_configured": bool(
                        profile.get("session_file") or profile.get("cookie_file")),
                    "discovered_models": len(self._models.get(name, [])),
                    "health": dict(health),
                })
        return out

    def status(self, name: str | None = None) -> dict:
        model_cfg = self._model_settings()
        selection = {
            "provider": model_cfg.get("default_provider", ""),
            "model": model_cfg.get("default_model", ""),
            "auto_discover": bool(model_cfg.get("auto_discover", True)),
            "auto_fallback": bool(model_cfg.get("auto_fallback", False)),
            "fallback_chain": list(model_cfg.get("fallback_chain") or []),
        }
        return {
            "selection": selection,
            "providers": self.list_providers(),
            "active": (self._health.get(selection["provider"], {})
                       if selection.get("provider") else {}),
        }

    def select(self, provider: str, model: str = "") -> dict:
        provider = str(provider or "").strip()
        if not provider:
            raise BadRequest("provider is required")
        profile = self.profile(provider)
        if not profile.get("enabled", True):
            raise BadRequest(f"provider {provider!r} is disabled")
        self.config.update({"model": {
            "default_provider": provider,
            "default_model": str(model or profile.get("default_model") or ""),
        }})
        self._record("integration.provider.selected", {
            "provider": provider, "model": str(model or "")})
        return self.status()

    # ---- discovery / capability detection ----------------------------
    def _infer_health(self, name: str, status: str, error: str = "",
                      latency_ms: float = 0.0) -> None:
        with self._lock:
            previous = self._health.get(name) or {}
            self._health[name] = {
                "status": status,
                "last_error": error,
                "last_checked": utcnow(),
                "last_latency_ms": round(latency_ms, 2),
                "failures": int(previous.get("failures", 0)) + (1 if error else 0),
                "reconnects": int(previous.get("reconnects", 0)),
            }

    def discover(self, name: str | None = None, *, timeout: float | None = None,
                 ctx=None) -> dict:
        timeout = float(timeout or self._timeout())
        profiles = self.profiles()
        names = [name] if name else sorted(profiles)
        results: dict[str, dict] = {}
        for provider_name in names:
            if provider_name is None:
                continue
            profile = profiles.get(provider_name)
            if profile is None:
                raise NotFound(f"unknown provider profile: {provider_name}")
            if not profile.get("enabled", True):
                results[provider_name] = {"ok": False, "error": "disabled",
                                          "models": []}
                continue
            started = time.perf_counter()
            try:
                adapter = self._adapter(provider_name)
                models = adapter.discover(timeout=timeout, ctx=ctx)
                elapsed = (time.perf_counter() - started) * 1000
                with self._lock:
                    self._models[provider_name] = models
                self._infer_health(provider_name, "online", "", elapsed)
                self._last_error.pop(provider_name, None)
                results[provider_name] = {
                    "ok": True, "models": models, "count": len(models),
                    "latency_ms": round(elapsed, 2),
                }
                self._record("integration.provider.discovered", {
                    "provider": provider_name, "models": len(models),
                    "type": adapter.type_name})
            except Exception as exc:
                elapsed = (time.perf_counter() - started) * 1000
                message = f"{type(exc).__name__}: {exc}"
                self._last_error[provider_name] = message
                self._infer_health(provider_name, "offline", message, elapsed)
                results[provider_name] = {
                    "ok": False, "error": message, "models": [],
                    "latency_ms": round(elapsed, 2),
                }
        return {"discovered": results,
                "checked": len(results),
                "online": sum(1 for item in results.values() if item.get("ok"))}

    def list_models(self, provider: str | None = None, *, refresh: bool = False,
                    ctx=None) -> dict:
        if provider:
            profiles = self.profiles()
            if provider not in profiles:
                raise NotFound(f"unknown provider profile: {provider}")
            with self._lock:
                cached = self._models.get(provider)
            if refresh or cached is None:
                result = self.discover(provider, ctx=ctx)
                entry = result["discovered"].get(provider, {})
                if not entry.get("ok"):
                    raise ProviderError(
                        f"provider {provider} discovery failed: {entry.get('error')}",
                        detail=entry)
                cached = entry.get("models", [])
            return {"provider": provider, "models": cached, "count": len(cached)}
        auto = bool(self._model_settings().get("auto_discover", True))
        if refresh or auto:
            # Refresh enabled providers for a complete dynamic catalogue.
            self.discover(ctx=ctx)
        with self._lock:
            models = [item for provider_models in self._models.values()
                      for item in provider_models]
        return {"provider": None, "models": models, "count": len(models)}

    def reconnect(self, provider: str | None = None, *, ctx=None) -> dict:
        names = [provider] if provider else sorted(self.profiles())
        out: dict[str, dict] = {}
        for name in names:
            if name is None:
                continue
            if name not in self.profiles():
                raise NotFound(f"unknown provider profile: {name}")
            with self._lock:
                health = self._health.setdefault(name, {})
                health["reconnects"] = int(health.get("reconnects", 0)) + 1
            last: dict = {}
            for attempt in range(1, self._attempts() + 1):
                result = self.discover(name, ctx=ctx)
                entry = result["discovered"].get(name, {})
                last = {"attempt": attempt, **entry}
                if entry.get("ok"):
                    break
                time.sleep(min(0.25, 0.05 * attempt))
            out[name] = last
        return {"reconnected": out,
                "online": sum(1 for item in out.values() if item.get("ok"))}

    # ---- inference ----------------------------------------------------
    def _resolve_selection(self, provider: str | None, model: str | None, *, ctx=None) -> tuple[str, str]:
        settings = self._model_settings()
        selected_provider = str(provider or settings.get("default_provider") or "").strip()
        profiles = self.profiles()
        if not selected_provider:
            enabled = [name for name, p in profiles.items()
                       if (p or {}).get("enabled", True)]
            if len(enabled) == 1:
                selected_provider = enabled[0]
            else:
                raise BadRequest(
                    "no provider selected; call zeus.providers.select or specify provider")
        if selected_provider not in profiles:
            raise NotFound(f"unknown provider profile: {selected_provider}")
        profile = profiles[selected_provider] or {}
        selected_model = str(model or profile.get("default_model") or "").strip()
        if not selected_model and selected_provider == settings.get("default_provider"):
            selected_model = str(settings.get("default_model") or "").strip()
        if not selected_model:
            with self._lock:
                cached = self._models.get(selected_provider, [])
            if cached:
                selected_model = str(cached[0]["id"])
        if not selected_model:
            # Automatic discovery: resolve the provider's first advertised model
            # so switching provider does not require a separate list call.
            try:
                discovery = self.discover(selected_provider, ctx=ctx)
                models = discovery["discovered"].get(selected_provider, {}).get("models", [])
                if models:
                    selected_model = str(models[0]["id"])
            except Exception:
                selected_model = ""
        if not selected_model:
            raise BadRequest(
                "no model selected and no default_model configured; call "
                "zeus.models.list first or pass model")
        return selected_provider, selected_model

    def chat(self, *, messages: list[dict], provider: str | None = None,
             model: str | None = None, temperature: float = 0.2,
             max_tokens: int | None = None, timeout: float | None = None,
             tools: list[dict] | None = None, tool_choice: Any = None,
             extra_options: dict | None = None, ctx=None) -> dict:
        if not isinstance(messages, list) or not messages:
            raise BadRequest("messages must be a non-empty list")
        for message in messages:
            if not isinstance(message, dict) or not message.get("role"):
                raise BadRequest("every message needs a role and content")
        provider_name, model_name = self._resolve_selection(provider, model, ctx=ctx)
        attempts = self._attempts()
        last_error: Exception | None = None
        started = time.perf_counter()
        for attempt in range(1, attempts + 1):
            try:
                adapter = self._adapter(provider_name)
                if not adapter.profile.get("enabled", True):
                    raise BadRequest(f"provider {provider_name!r} is disabled")
                result = adapter.chat(
                    model=model_name, messages=messages,
                    temperature=float(temperature), max_tokens=max_tokens,
                    timeout=float(timeout or self._timeout()), tools=tools,
                    tool_choice=tool_choice, extra_options=extra_options, ctx=ctx)
                elapsed = (time.perf_counter() - started) * 1000
                result["latency_ms"] = round(elapsed, 2)
                result["attempts"] = attempt
                self._infer_health(provider_name, "online", "", elapsed)
                self._last_error.pop(provider_name, None)
                self._record("integration.provider.chat", {
                    "provider": provider_name, "model": result.get("model", model_name),
                    "attempts": attempt, "latency_ms": round(elapsed, 2)})
                return result
            except Exception as exc:
                last_error = exc
                self._last_error[provider_name] = f"{type(exc).__name__}: {exc}"
                if attempt < attempts:
                    time.sleep(min(0.25, 0.05 * attempt))
        elapsed = (time.perf_counter() - started) * 1000
        self._infer_health(provider_name, "offline",
                           str(last_error), elapsed)
        settings = self._model_settings()
        if settings.get("auto_fallback"):
            for fallback in settings.get("fallback_chain") or []:
                if not isinstance(fallback, dict):
                    continue
                fp = str(fallback.get("provider") or "")
                fm = str(fallback.get("model") or "")
                if not fp or fp == provider_name or fp not in self.profiles():
                    continue
                try:
                    return self.chat(messages=messages, provider=fp, model=fm,
                                     temperature=temperature,
                                     max_tokens=max_tokens, timeout=timeout,
                                     tools=tools, tool_choice=tool_choice,
                                     extra_options=extra_options, ctx=ctx)
                except Exception:
                    continue
        raise ProviderError(
            f"model request failed after {attempts} attempt(s): {last_error}",
            detail={"provider": provider_name, "model": model_name,
                    "attempts": attempts}) from last_error

    # ---- OpenAI-compatible gateway helpers (for OpenComputer etc.) ----
    def openai_models(self, *, ctx=None) -> dict:
        """Expose discovered provider models as an OpenAI /v1/models list."""
        profiles = self.profiles()
        data: list[dict] = []
        errors: dict[str, str] = {}
        for name in sorted(profiles):
            profile = profiles[name] or {}
            if not profile.get("enabled", True):
                continue
            try:
                result = self.discover(name, ctx=ctx)
                entry = result["discovered"].get(name, {})
                if not entry.get("ok"):
                    errors[name] = str(entry.get("error") or "discovery failed")
                    continue
                for model in entry.get("models", []):
                    data.append({
                        "id": f"{name}:{model['id']}",
                        "object": "model",
                        "created": 0,
                        "owned_by": model.get("owned_by") or name,
                        "provider": name,
                        "model": model["id"],
                        "capabilities": model.get("capabilities", {}),
                    })
            except Exception as exc:
                errors[name] = f"{type(exc).__name__}: {exc}"
        return {"object": "list", "data": data, "errors": errors,
                "selected": self._model_settings().get("default_provider", "")}

    def openai_gateway_chat(self, payload: dict, *, ctx=None) -> dict:
        """Route an OpenAI Chat Completions payload to any provider profile."""
        if not isinstance(payload, dict):
            raise BadRequest("request body must be an object")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise BadRequest("messages must be a non-empty list")
        model_field = str(payload.get("model") or "").strip()
        provider = None
        model = model_field
        if ":" in model_field:
            prefix, rest = model_field.split(":", 1)
            if prefix in self.profiles() and rest:
                provider, model = prefix, rest
        if provider is None and model:
            # Route unqualified model ids to the profile advertising them.
            for candidate in sorted(self.profiles()):
                profile = self.profiles().get(candidate) or {}
                if not profile.get("enabled", True):
                    continue
                if str(profile.get("default_model") or "") == model:
                    provider = candidate
                    break
                with self._lock:
                    cached = [item.get("id") for item in self._models.get(candidate, [])]
                if model in cached:
                    provider = candidate
                    break
        if provider is None:
            selected_model = str(self._model_settings().get("default_model") or "")
            if selected_model and not model:
                model = selected_model
            elif not model:
                model = None
        standard = {"model", "messages", "temperature", "max_tokens",
                    "tools", "tool_choice", "stream"}
        extra = {key: value for key, value in payload.items() if key not in standard}
        result = self.chat(
            messages=messages,
            provider=provider,
            model=model,
            temperature=float(payload.get("temperature", 0.2) or 0.2),
            max_tokens=(int(payload["max_tokens"])
                        if payload.get("max_tokens") is not None else None),
            tools=payload.get("tools") if isinstance(payload.get("tools"), list) else None,
            tool_choice=payload.get("tool_choice"),
            extra_options=extra or None,
            ctx=ctx)
        tool_calls = result.get("tool_calls") or []
        message: dict[str, Any] = {
            "role": "assistant",
            "content": result.get("content") or (None if tool_calls else ""),
        }
        if tool_calls:
            message["tool_calls"] = tool_calls
        return {
            "id": "chatcmpl-" + __import__("secrets").token_hex(8),
            "object": "chat.completion",
            "created": int(time.time()),
            "model": result.get("model") or model_field,
            "choices": [{
                "index": 0,
                "message": message,
                "finish_reason": result.get("finish_reason")
                or ("tool_calls" if tool_calls else "stop"),
            }],
            "usage": result.get("usage") or {},
            "zeus_provider": result.get("provider", provider or ""),
        }
