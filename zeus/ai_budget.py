"""Token, spending and usage governance for model calls.

This module is deliberately independent of any provider SDK. It gives ZEUS one
place to answer four questions before and after a model request:

* how many tokens will this request probably use (input plus reserved output);
* how many tokens and dollars has each provider used today / this month;
* does the request fit inside the operator's configured limits;
* what should be recorded once the provider reports (or ZEUS estimates) usage.

Local providers are priced at zero by default, so tracking still works without
inventing a bill. External providers can be given per-million rates in
``ai.pricing``; once a daily or monthly spending limit is configured, requests
that would cross it are refused before any socket is opened.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

#: Conservative allowance for one inline image (the provider reports the real
#: number when it returns usage; this is only for preflight reservation).
IMAGE_TOKEN_ESTIMATE = 512
#: Keep enough history for a monthly window plus a small audit margin.
KEEP_DAYS = 70

DEFAULT_LIMITS: dict[str, Any] = {
    "daily_tokens": 0,
    "monthly_tokens": 0,
    "daily_cost_usd": 0.0,
    "monthly_cost_usd": 0.0,
    "default_output_tokens": 1024,
    # Optional per-provider overrides, e.g. {"openai": {"daily_cost_usd": 2}}.
    "providers": {},
}

DEFAULT_PRICING: dict[str, dict[str, float]] = {
    "bitllm": {"input_per_million": 0.0, "output_per_million": 0.0},
    "ollama": {"input_per_million": 0.0, "output_per_million": 0.0},
    "openai": {"input_per_million": 0.0, "output_per_million": 0.0},
}


def _utc(now: datetime | None = None) -> datetime:
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _non_negative_int(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return max(0, int(default))


def _non_negative_float(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return max(0.0, float(default))
    if number != number or number in (float("inf"), float("-inf")):
        return max(0.0, float(default))
    return max(0.0, number)


def estimate_text_tokens(text: Any) -> int:
    """Cheap, deterministic token estimate (about four characters per token)."""
    if text is None:
        return 0
    value = str(text)
    if not value:
        return 0
    return max(1, (len(value) + 3) // 4)


def estimate_content_tokens(content: Any) -> int:
    """Estimate text and multimodal content-part tokens."""
    if content is None:
        return 0
    if isinstance(content, str):
        return estimate_text_tokens(content)
    if isinstance(content, (list, tuple)):
        total = 0
        for part in content:
            if isinstance(part, str):
                total += estimate_text_tokens(part)
            elif isinstance(part, Mapping):
                kind = str(part.get("type", "")).lower()
                if kind in {"image_url", "image", "input_image"}:
                    total += IMAGE_TOKEN_ESTIMATE
                elif kind in {"text", "input_text"}:
                    total += estimate_text_tokens(part.get("text", ""))
                else:
                    total += estimate_text_tokens(part.get("text", "") or part)
        return total
    if isinstance(content, Mapping):
        return estimate_text_tokens(json.dumps(content, default=str))
    return estimate_text_tokens(content)


def estimate_message_tokens(message: Mapping[str, Any]) -> int:
    """Estimate one chat message, including tool-call arguments."""
    total = 4  # role / framing overhead
    total += estimate_content_tokens(message.get("content"))
    if message.get("tool_calls"):
        total += estimate_text_tokens(json.dumps(message.get("tool_calls"), default=str))
    if message.get("name"):
        total += estimate_text_tokens(message.get("name"))
    if message.get("tool_call_id"):
        total += estimate_text_tokens(message.get("tool_call_id"))
    return max(1, total)


def estimate_messages_tokens(messages: Iterable[Mapping[str, Any]]) -> int:
    """Estimate the prompt size of a full chat request."""
    return sum(estimate_message_tokens(message) for message in (messages or [])) + 2


def normalise_openai_usage(usage: Mapping[str, Any] | None, *,
                           messages: Iterable[Mapping[str, Any]] | None = None,
                           output_text: str = "") -> dict[str, int]:
    """Normalise OpenAI-compatible ``usage``; estimate only what is missing."""
    usage = usage if isinstance(usage, Mapping) else {}
    input_tokens = _non_negative_int(
        usage.get("prompt_tokens", usage.get("input_tokens", 0)))
    output_tokens = _non_negative_int(
        usage.get("completion_tokens", usage.get("output_tokens", 0)))
    details = usage.get("prompt_tokens_details")
    cached_tokens = 0
    if isinstance(details, Mapping):
        cached_tokens = _non_negative_int(details.get("cached_tokens", 0))
    if not cached_tokens:
        cached_tokens = _non_negative_int(usage.get("cached_tokens", 0))
    if input_tokens <= 0 and messages is not None:
        input_tokens = estimate_messages_tokens(messages)
    if output_tokens <= 0 and output_text:
        output_tokens = estimate_text_tokens(output_text)
    return {
        "input_tokens": max(0, input_tokens),
        "output_tokens": max(0, output_tokens),
        "cached_tokens": min(max(0, cached_tokens), max(0, input_tokens)),
    }


def normalise_ollama_usage(payload: Mapping[str, Any] | None, *,
                           messages: Iterable[Mapping[str, Any]] | None = None,
                           output_text: str = "") -> dict[str, int]:
    """Normalise Ollama's ``prompt_eval_count`` / ``eval_count`` fields."""
    payload = payload if isinstance(payload, Mapping) else {}
    input_tokens = _non_negative_int(payload.get("prompt_eval_count", 0))
    output_tokens = _non_negative_int(payload.get("eval_count", 0))
    if input_tokens <= 0 and messages is not None:
        input_tokens = estimate_messages_tokens(messages)
    if output_tokens <= 0 and output_text:
        output_tokens = estimate_text_tokens(output_text)
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cached_tokens": 0,
    }


def resolve_pricing(pricing: Mapping[str, Any] | None, provider: str,
                    model: str = "") -> dict[str, float]:
    """Resolve rates for ``provider/model`` with provider/default fallbacks."""
    result = {"input_per_million": 0.0, "output_per_million": 0.0}
    if not isinstance(pricing, Mapping):
        return result
    # Apply general → provider → exact-model, so a model-specific override
    # only replaces the fields it actually defines.
    for key in ("default", provider, f"{provider}/{model}" if model else ""):
        entry = pricing.get(key) if key else None
        if isinstance(entry, Mapping):
            for field in ("input_per_million", "output_per_million"):
                if field in entry:
                    result[field] = _non_negative_float(entry.get(field), result[field])
    return result


def cost_for(input_tokens: int, output_tokens: int,
             pricing: Mapping[str, Any] | None, provider: str,
             model: str = "") -> float:
    """Return the estimated dollar cost for one request."""
    rates = resolve_pricing(pricing, provider, model)
    return round(
        (max(0, int(input_tokens)) * rates["input_per_million"] +
         max(0, int(output_tokens)) * rates["output_per_million"]) / 1_000_000.0,
        8,
    )


@dataclass(frozen=True)
class BudgetPlan:
    """Result of a preflight budget decision."""

    allowed: bool
    reason: str = ""
    input_tokens: int = 0
    max_output_tokens: int = 0
    projected_tokens: int = 0
    projected_cost_usd: float = 0.0
    daily_tokens: int = 0
    monthly_tokens: int = 0
    daily_cost_usd: float = 0.0
    monthly_cost_usd: float = 0.0
    blocked_by: str = ""


def _limit_value(limits: Mapping[str, Any], provider: str, key: str) -> float:
    """Provider-specific limits replace the global value when present.

    A present override of 0 deliberately makes that provider unlimited for
    this limit; omitting the key inherits the global value.
    """
    overrides = limits.get("providers") if isinstance(limits, Mapping) else None
    if isinstance(overrides, Mapping):
        entry = overrides.get(provider)
        if isinstance(entry, Mapping) and key in entry:
            value = entry.get(key)
            if key.endswith("_usd"):
                number = _non_negative_float(value, 0.0)
            elif key == "default_output_tokens":
                number = _non_negative_int(value, 0)
            else:
                number = _non_negative_int(value, 0)
            if key == "default_output_tokens":
                if number > 0:
                    return number
            else:
                return number
    value = limits.get(key, 0) if isinstance(limits, Mapping) else 0
    if key.endswith("_usd"):
        return _non_negative_float(value, 0.0)
    if key == "default_output_tokens":
        return _non_negative_int(value, int(DEFAULT_LIMITS[key]) or 1024)
    return _non_negative_int(value, 0)


def _empty_totals() -> dict[str, Any]:
    return {
        "requests": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "tokens": 0,
        "cached_tokens": 0,
        "cost_usd": 0.0,
        "failures": 0,
        "cache_hits": 0,
        "cache_saved_tokens": 0,
    }


def _add_totals(target: dict[str, Any], source: Mapping[str, Any]) -> None:
    for key in ("requests", "input_tokens", "output_tokens", "tokens",
                "cached_tokens", "failures", "cache_hits", "cache_saved_tokens"):
        target[key] = int(target.get(key, 0)) + int(source.get(key, 0) or 0)
    target["cost_usd"] = round(float(target.get("cost_usd", 0.0)) +
                               float(source.get("cost_usd", 0.0) or 0.0), 8)


def _normalise_provider_entry(value: Any) -> dict[str, Any]:
    entry = _empty_totals()
    if isinstance(value, Mapping):
        for key in list(entry):
            if key == "cost_usd":
                entry[key] = _non_negative_float(value.get(key), 0.0)
            else:
                entry[key] = _non_negative_int(value.get(key), 0)
        models = value.get("models")
        if isinstance(models, Mapping):
            cleaned: dict[str, Any] = {}
            for name, model in models.items():
                if not isinstance(model, Mapping):
                    continue
                model_entry = _empty_totals()
                for key in list(model_entry):
                    if key == "cost_usd":
                        model_entry[key] = _non_negative_float(model.get(key), 0.0)
                    else:
                        model_entry[key] = _non_negative_int(model.get(key), 0)
                cleaned[str(name)] = model_entry
            entry["models"] = cleaned
    entry["tokens"] = entry["input_tokens"] + entry["output_tokens"]
    return entry


class UsageLedger:
    """Thread-safe, atomically persisted token/cost ledger.

    ``root`` is the ZEUS data directory. When omitted the ledger is in-memory
    only, which keeps unit tests and embedded clients from writing files.
    """

    def __init__(self, root: Path | str | None = None, *,
                 clock=lambda: datetime.now(timezone.utc)):
        self.root = Path(root) if root else None
        self.path = (self.root / "ai_usage.json") if self.root else None
        self._clock = clock
        self._lock = threading.RLock()
        self._data: dict[str, Any] = {"version": 1, "providers": {}, "days": {}}
        self.load_error = ""
        self._load()

    # ---- persistence ----
    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            incoming = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(incoming, Mapping):
                raise ValueError("usage ledger root must be an object")
            providers = incoming.get("providers")
            days = incoming.get("days")
            data: dict[str, Any] = {"version": 1, "providers": {}, "days": {}}
            if isinstance(providers, Mapping):
                for name, entry in providers.items():
                    if isinstance(entry, Mapping):
                        data["providers"][str(name)] = _normalise_provider_entry(entry)
            if isinstance(days, Mapping):
                for day, entry in days.items():
                    if not isinstance(entry, Mapping):
                        continue
                    day_entry = _empty_totals()
                    _add_totals(day_entry, entry)
                    day_providers: dict[str, Any] = {}
                    raw_providers = entry.get("providers")
                    if isinstance(raw_providers, Mapping):
                        for name, value in raw_providers.items():
                            if isinstance(value, Mapping):
                                day_providers[str(name)] = _normalise_provider_entry(value)
                    day_entry["providers"] = day_providers
                    data["days"][str(day)] = day_entry
            self._data = data
        except Exception as exc:  # corrupt ledger: start clean, never block startup
            self.load_error = f"{type(exc).__name__}: {exc}"
            self._data = {"version": 1, "providers": {}, "days": {}}

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, indent=2, sort_keys=True)
        fd, tmp = tempfile.mkstemp(prefix=".ai-usage-", suffix=".json",
                                   dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---- recording ----
    def record(self, provider: str, model: str = "", *,
               input_tokens: int = 0, output_tokens: int = 0,
               cached_tokens: int = 0, cost_usd: float | None = None,
               pricing: Mapping[str, Any] | None = None,
               success: bool = True, now: datetime | None = None) -> dict[str, Any]:
        """Record one billable provider request (or a failed attempt)."""
        provider = str(provider or "unknown")
        model = str(model or "")
        input_tokens = _non_negative_int(input_tokens)
        output_tokens = _non_negative_int(output_tokens)
        cached_tokens = min(_non_negative_int(cached_tokens), input_tokens)
        if cost_usd is None:
            cost = cost_for(input_tokens, output_tokens, pricing, provider, model)
        else:
            cost = round(_non_negative_float(cost_usd), 8)
        stamp = _utc(now)
        day = stamp.date().isoformat()
        with self._lock:
            provider_entry = self._data["providers"].setdefault(
                provider, _normalise_provider_entry({}))
            delta = {
                "requests": 1, "input_tokens": input_tokens,
                "output_tokens": output_tokens, "tokens": input_tokens + output_tokens,
                "cached_tokens": cached_tokens, "cost_usd": cost,
                "failures": 0 if success else 1,
            }
            _add_totals(provider_entry, delta)
            if model:
                models = provider_entry.setdefault("models", {})
                model_entry = models.setdefault(model, _normalise_provider_entry({}))
                _add_totals(model_entry, delta)

            day_entry = self._data["days"].setdefault(day, _empty_totals())
            _add_totals(day_entry, delta)
            day_provider = day_entry.setdefault("providers", {}).setdefault(
                provider, _normalise_provider_entry({}))
            _add_totals(day_provider, delta)
            self._prune(day)
            self._save()
            return delta

    def record_cache_hit(self, provider: str, model: str = "", *,
                         saved_input_tokens: int = 0, saved_output_tokens: int = 0,
                         now: datetime | None = None) -> dict[str, Any]:
        """Record that a reusable answer avoided a provider request."""
        provider = str(provider or "unknown")
        saved = _non_negative_int(saved_input_tokens) + _non_negative_int(saved_output_tokens)
        with self._lock:
            provider_entry = self._data["providers"].setdefault(
                provider, _normalise_provider_entry({}))
            delta = {"cache_hits": 1, "cache_saved_tokens": saved}
            _add_totals(provider_entry, delta)
            if model:
                models = provider_entry.setdefault("models", {})
                model_entry = models.setdefault(model, _normalise_provider_entry({}))
                _add_totals(model_entry, delta)
            self._save()
            return delta

    def _prune(self, today: str) -> None:
        try:
            current = datetime.fromisoformat(today).date()
        except ValueError:
            return
        cutoff = (current - timedelta(days=KEEP_DAYS)).isoformat()
        for day in [key for key in self._data["days"] if key < cutoff]:
            self._data["days"].pop(day, None)

    # ---- queries ----
    def _provider_totals_locked(self, provider: str | None = None) -> dict[str, Any]:
        totals = _empty_totals()
        providers = self._data.get("providers", {})
        if provider is None:
            for entry in providers.values():
                _add_totals(totals, entry)
        elif isinstance(providers.get(provider), Mapping):
            _add_totals(totals, providers[provider])
        totals.pop("models", None)
        totals["cost_usd"] = round(float(totals.get("cost_usd", 0.0)), 8)
        return totals

    def _window_totals_locked(self, prefix: str | None, start: str | None = None,
                              end: str | None = None,
                              provider: str | None = None) -> dict[str, Any]:
        totals = _empty_totals()
        for day, entry in self._data.get("days", {}).items():
            if prefix and not day.startswith(prefix):
                continue
            if start and day < start:
                continue
            if end and day > end:
                continue
            if provider is None:
                _add_totals(totals, entry)
            else:
                day_provider = (entry.get("providers") or {}).get(provider)
                if isinstance(day_provider, Mapping):
                    _add_totals(totals, day_provider)
        totals["cost_usd"] = round(float(totals.get("cost_usd", 0.0)), 8)
        return totals

    def totals(self, *, period: str = "today",
               provider: str | None = None,
               now: datetime | None = None) -> dict[str, Any]:
        """Return aggregated totals for today, this month or all time."""
        stamp = _utc(now)
        day = stamp.date().isoformat()
        with self._lock:
            if period == "today":
                return self._window_totals_locked(None, day, day, provider)
            if period == "month":
                return self._window_totals_locked(day[:7], provider=provider)
            if period == "all":
                return self._provider_totals_locked(provider)
            raise ValueError(f"unknown period {period!r}")

    def summary(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Readable per-provider and daily/monthly consumption snapshot."""
        stamp = _utc(now)
        with self._lock:
            providers: dict[str, Any] = {}
            for name, entry in self._data.get("providers", {}).items():
                cleaned = _normalise_provider_entry(entry)
                providers[name] = cleaned
            today = self.totals(period="today", now=stamp)
            month = self.totals(period="month", now=stamp)
            return {
                "date": stamp.date().isoformat(),
                "today": today,
                "month": month,
                "providers": providers,
                "load_error": self.load_error,
            }

    # ---- preflight ----
    def plan(self, provider: str, model: str, input_tokens: int,
             requested_output_tokens: int, *,
             pricing: Mapping[str, Any] | None = None,
             limits: Mapping[str, Any] | None = None,
             now: datetime | None = None) -> BudgetPlan:
        """Decide whether a request fits and how many output tokens it may use.

        The check covers tokens and spending for today and this month. When a
        request would fit only with a smaller completion, the returned plan
        carries that smaller ceiling instead of refusing outright. When even
        one output token cannot fit, the request is refused before any provider
        call is made.
        """
        limits = limits if isinstance(limits, Mapping) else {}
        stamp = _utc(now)
        day = stamp.date().isoformat()
        month = day[:7]
        input_tokens = _non_negative_int(input_tokens)
        default_out = int(_limit_value(limits, provider, "default_output_tokens") or 1024)
        requested = _non_negative_int(requested_output_tokens) or default_out
        requested = max(1, requested)

        rates = resolve_pricing(pricing, provider, model)
        in_rate = rates["input_per_million"]
        out_rate = rates["output_per_million"]

        with self._lock:
            day_all = self._window_totals_locked(None, day, day)
            month_all = self._window_totals_locked(day[:7])
            day_prov = self._window_totals_locked(None, day, day, provider)
            month_prov = self._window_totals_locked(day[:7], provider=provider)
            all_prov = self._provider_totals_locked(provider)

        daily_tokens = day_all["tokens"]
        monthly_tokens = month_all["tokens"]
        daily_cost = day_all["cost_usd"]
        monthly_cost = month_all["cost_usd"]

        # Each limit is checked against the appropriate scope: a provider
        # override against that provider's totals, a global value against all
        # providers combined.
        scopes: list[tuple[str, Mapping[str, Any], Mapping[str, Any], dict[str, Any], dict[str, Any]]] = [
            ("", day_all, month_all, day_prov, month_prov),
        ]
        overrides = limits.get("providers")
        if isinstance(overrides, Mapping) and isinstance(overrides.get(provider), Mapping):
            scopes.append((provider, day_prov, month_prov, day_prov, month_prov))

        def limit(key: str, provider_scoped: bool) -> float:
            if provider_scoped:
                entry = (overrides or {}).get(provider)
                if isinstance(entry, Mapping):
                    return _limit_value({"providers": {provider: {key: entry.get(key, 0)}},
                                         key: 0}, provider, key)
            return _limit_value(limits, provider, key)

        today_entry, month_entry = day_all, month_all
        effective_output = requested
        blocking_reason = ""
        blocked_by = ""

        for scope_name, day_scope, month_scope, day_p_scope, month_p_scope in scopes:
            provider_scoped = bool(scope_name)
            # --- token limits ---
            for key, used, window_label in (
                ("daily_tokens", day_scope["tokens"], "daily"),
                ("monthly_tokens", month_scope["tokens"], "monthly"),
            ):
                cap = limit(key, provider_scoped)
                if cap <= 0:
                    continue
                remaining = cap - used
                if remaining <= 0:
                    blocking_reason = (
                        f"{window_label} token limit reached for {provider} "
                        f"({used}/{int(cap)} tokens)")
                    blocked_by = key
                    break
                if remaining <= input_tokens:
                    blocking_reason = (
                        f"{window_label} token limit leaves no room for this prompt "
                        f"({used} used, {int(cap)} limit, ~{input_tokens} input tokens)")
                    blocked_by = key
                    break
                effective_output = min(effective_output, int(remaining - input_tokens))
            if blocking_reason:
                break

            # --- spending limits ---
            input_cost = (input_tokens * in_rate) / 1_000_000.0
            for key, used_cost, window_label in (
                ("daily_cost_usd", day_scope["cost_usd"], "daily"),
                ("monthly_cost_usd", month_scope["cost_usd"], "monthly"),
            ):
                cap = limit(key, provider_scoped)
                if cap <= 0:
                    continue
                remaining_cost = cap - used_cost
                if remaining_cost <= 0:
                    blocking_reason = (
                        f"{window_label} spending limit reached for {provider} "
                        f"(${used_cost:.4f}/${cap:.4f})")
                    blocked_by = key
                    break
                if input_cost > remaining_cost:
                    blocking_reason = (
                        f"{window_label} spending limit cannot cover this prompt "
                        f"(${used_cost:.4f} used, ${cap:.4f} limit, "
                        f"~${input_cost:.4f} input cost)")
                    blocked_by = key
                    break
                if out_rate > 0:
                    affordable = int(max(0.0, (remaining_cost - input_cost) *
                                         1_000_000.0 / out_rate))
                    if affordable < 1:
                        blocking_reason = (
                            f"{window_label} spending limit leaves no room for a reply "
                            f"(${used_cost:.4f} used, ${cap:.4f} limit)")
                        blocked_by = key
                        break
                    effective_output = min(effective_output, affordable)
                elif input_cost > remaining_cost:
                    blocking_reason = (
                        f"{window_label} spending limit reached for {provider}")
                    blocked_by = key
                    break
            if blocking_reason:
                break

        effective_output = max(1, min(requested, effective_output))
        projected_tokens = input_tokens + effective_output
        projected_cost = round(
            (input_tokens * in_rate + effective_output * out_rate) / 1_000_000.0, 8)
        if blocking_reason:
            return BudgetPlan(
                allowed=False, reason=blocking_reason,
                input_tokens=input_tokens, max_output_tokens=0,
                projected_tokens=0, projected_cost_usd=0.0,
                daily_tokens=daily_tokens, monthly_tokens=monthly_tokens,
                daily_cost_usd=daily_cost, monthly_cost_usd=monthly_cost,
                blocked_by=blocked_by,
            )
        return BudgetPlan(
            allowed=True, input_tokens=input_tokens,
            max_output_tokens=effective_output,
            projected_tokens=projected_tokens,
            projected_cost_usd=projected_cost,
            daily_tokens=daily_tokens, monthly_tokens=monthly_tokens,
            daily_cost_usd=daily_cost, monthly_cost_usd=monthly_cost,
        )


__all__ = [
    "BudgetPlan", "DEFAULT_LIMITS", "DEFAULT_PRICING", "IMAGE_TOKEN_ESTIMATE",
    "UsageLedger", "cost_for", "estimate_content_tokens",
    "estimate_message_tokens", "estimate_messages_tokens", "estimate_text_tokens",
    "normalise_ollama_usage", "normalise_openai_usage", "resolve_pricing",
]
