"""Validated, atomic, JSON-backed application configuration."""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .constants import AUTO_LEVELS, TIERS, data_dir

DEFAULT_CONFIG: dict[str, Any] = {
    "api": {
        # The network API comes up with the window so one launch starts
        # everything; `--no-api` or auto_start=false keeps it desktop-only.
        "auto_start": True,
        "host": "127.0.0.1",
        "port": 8765,
    },
    "app": {
        "version": "10.0",
        "first_run": True,
        "startup_intro": True,
        "reduced_motion": False,
        "fullscreen": False,
        "geometry": "",
    },
    "ui": {
        "theme": "matrix",
        "accent": "#41CD91",
        "font_family": "",
        "font_size": 10,
        "density": "comfortable",
        "animations": True,
    },
    "audio": {
        "muted": False,
        "master": 0.55,
        "interface": 0.55,
        "ambience": 0.20,
        "notifications": 0.70,
        "voice": 0.80,
        "categories": {
            "startup": True, "navigation": True, "terminal": True, "task": True,
            "approval": True, "warning": True, "critical": True, "ai": True,
        },
    },
    "security": {
        "auto_approve_level": "OFF",
        "auto_approve_tiers": ["T0", "T1"],
        "auto_approve_classifications": ["UNLISTED"],
        "dangerous_auto_confirmed": False,
        "approval_timeout_seconds": 0,
        # Human-equivalent machine control. Off unless the operator turns it on,
        # and even then every single action still needs its own approval.
        "desktop_control": False,
        # Operator-configured autonomy for machine control only: when true, a
        # desktop.control/system/command call from the loopback operator API
        # runs without a human approval, is audited as approval.autonomous, and
        # keeps every target, denylist and rate-limit rule.
        "autonomous_control": False,
        # Screenshot capture. Off unless the operator explicitly turns it on;
        # when off, desktop.control.screenshot refuses before touching the screen.
        "desktop_screenshots": False,
    },
    "project": {
        "name": "Default Engagement",
        "scope_mode": "allowlist",
    },
    "paths": {
        "wordlist": "",
        "obsidian_vault": "",
        "wordlists_dir": "",
    },
    "ai": {
        "provider": "bitllm",
        "bitllm_url": os.getenv("BITLLM_BASE_URL", "http://127.0.0.1:7778/v1"),
        "bitllm_model": "deepseek-v4.1-flash-1214-uncensored",
        "ollama_url": "http://127.0.0.1:11434",
        "ollama_model": "",
        "external_base_url": "",
        "external_model": "",
        "roles": {
            "general": "", "reasoning": "", "python": "",
            "lightweight": "", "fallback": "",
        },
        "personality": "ZEUS",
        # Streaming shows the first words in a fraction of a second and does
        # not let the provider's hidden reasoning pad the wait. The answer
        # cache still serves repeats of deterministic prompts instantly.
        "stream": True,
        # Optional token cap for completions: a smaller ceiling cuts latency a
        # lot. 0 means "no cap" (the provider default).
        "max_tokens": 0,
        # How long to wait for the first byte from a provider before treating it
        # as unavailable. A refused connection fails immediately; a blackholed
        # peer would otherwise hold the request for minutes, which is exactly
        # what "works when providers are down" must not do.
        "connect_timeout_s": 5,
        "read_timeout_s": 180,
        # When the first attempt fails without producing a token, ZEUS answers
        # from its local deterministic floor instead of retrying every fallback
        # model and multiplying the outage wait.
        "fallback_on_outage": False,
        # External-model cost controls. 0 means unlimited. Limits are checked
        # before a request leaves ZEUS; an empty provider map inherits the
        # global values. Token counts are ledger totals for the day/month.
        "limits": {
            "daily_tokens": 0,
            "monthly_tokens": 0,
            "daily_cost_usd": 0.0,
            "monthly_cost_usd": 0.0,
            "default_output_tokens": 1024,
            "providers": {},
        },
        # Dollar rates per million tokens. Local providers default to zero;
        # an operator sets rates for an external endpoint they pay for.
        "pricing": {
            "bitllm": {"input_per_million": 0.0, "output_per_million": 0.0},
            "ollama": {"input_per_million": 0.0, "output_per_million": 0.0},
            "openai": {"input_per_million": 0.0, "output_per_million": 0.0},
            "default": {"input_per_million": 0.0, "output_per_million": 0.0},
        },
        # Seconds a deterministic model answer or assembled context is reused.
        "cache_ttl_s": 300,
        # Character budget for assembled operational context sent with a prompt.
        "context_budget": 12000,
    },
    "terminal": {
        "shell": "",
        "scrollback": 5000,
    },
    "monitoring": {
        "interval_ms": 2000,
        "process_limit": 50,
    },
    "network": {
        "request_timeout": 20,
        "verify_tls": True,
    },
    "knowledge": {
        "auto_backup": True,
        "exclude_dirs": [".obsidian", ".git", ".trash"],
    },
}

_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")


def _merge(base: dict, incoming: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, float(value)))


def _expand_dotted(values: dict) -> dict:
    """Turn ``{"a.b": 1}`` into ``{"a": {"b": 1}}`` without mutating the input."""
    out: dict[str, Any] = {}
    for key, value in values.items():
        node = out
        parts = str(key).split(".")
        for part in parts[:-1]:
            existing = node.get(part)
            if not isinstance(existing, dict):
                existing = {}
                node[part] = existing
            node = existing
        leaf = parts[-1]
        value = _expand_dotted(value) if isinstance(value, dict) else value
        if isinstance(node.get(leaf), dict) and isinstance(value, dict):
            node[leaf] = _merge(node[leaf], value)
        else:
            node[leaf] = value
    return out


class Config:
    """Thread-safe configuration with validation, backups and recovery."""

    def __init__(self, root: Path | None = None):
        self.root = (root or data_dir()).resolve()
        self.path = self.root / "config.json"
        self.backup_dir = self.root / "backups"
        self._lock = threading.RLock()
        self.data = copy.deepcopy(DEFAULT_CONFIG)
        self.last_error = ""
        self.root.mkdir(parents=True, exist_ok=True)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.load()

    def load(self) -> dict:
        with self._lock:
            if not self.path.exists():
                self.save()
                return copy.deepcopy(self.data)
            try:
                # Operators routinely edit this file with Windows editors that
                # prefix a UTF-8 BOM. Accept it instead of discarding every
                # setting and falling back to defaults on each launch.
                incoming = json.loads(self.path.read_text(encoding="utf-8-sig"))
                if not isinstance(incoming, dict):
                    raise ValueError("configuration root must be an object")
                self.data = _merge(DEFAULT_CONFIG, incoming)
            except Exception as exc:
                self.last_error = str(exc)
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                try:
                    shutil.copy2(self.path, self.root / f"config.invalid.{stamp}.json")
                except OSError:
                    pass
                self.data = copy.deepcopy(DEFAULT_CONFIG)
            self.validate()
            return copy.deepcopy(self.data)

    def validate(self) -> list[str]:
        """Repair invalid typed values and return a human-readable issue list."""
        issues: list[str] = []
        sec = self.data.setdefault("security", {})
        level = str(sec.get("auto_approve_level", "OFF")).upper()
        if level not in AUTO_LEVELS:
            issues.append(f"invalid auto-approve level {level!r}; reset to OFF")
            level = "OFF"
        sec["auto_approve_level"] = level
        tiers = sec.get("auto_approve_tiers", [])
        if not isinstance(tiers, list) or any(t not in TIERS for t in tiers):
            issues.append("invalid auto-approve tiers; reset to T0/T1")
            tiers = ["T0", "T1"]
        sec["auto_approve_tiers"] = tiers
        classes = sec.get("auto_approve_classifications", ["UNLISTED"])
        valid_classes = {"UNLISTED", "ALLOWLISTED"}
        classes = [c for c in classes if c in valid_classes] if isinstance(classes, list) else ["UNLISTED"]
        sec["auto_approve_classifications"] = classes or ["UNLISTED"]
        # Fail closed: a truthy non-boolean (e.g. the string "false") must not
        # switch the approved command shell on. Only a literal boolean is kept.
        if "operator_shell" in sec and not isinstance(sec["operator_shell"], bool):
            issues.append("invalid operator_shell flag; reset to False")
            sec["operator_shell"] = False
        if not isinstance(sec.get("desktop_control", False), bool):
            issues.append("invalid desktop_control flag; reset to False")
            sec["desktop_control"] = False
        if not isinstance(sec.get("autonomous_control", False), bool):
            issues.append("invalid autonomous_control flag; reset to False")
            sec["autonomous_control"] = False
        if not isinstance(sec.get("desktop_screenshots", False), bool):
            issues.append("invalid desktop_screenshots flag; reset to False")
            sec["desktop_screenshots"] = False
        if "autonomous_capabilities" in sec:
            allowed = {"desktop.control", "desktop.system", "desktop.command"}
            value = sec["autonomous_capabilities"]
            if not isinstance(value, list) or any(str(v) not in allowed for v in value):
                issues.append("invalid autonomous_capabilities; reset to machine control only")
                sec["autonomous_capabilities"] = ["desktop.control", "desktop.system",
                                                  "desktop.command"]

        ui = self.data.setdefault("ui", {})
        if not _HEX.match(str(ui.get("accent", ""))):
            issues.append("invalid accent colour; reset to #41CD91")
            ui["accent"] = "#41CD91"
        try:
            ui["font_size"] = max(8, min(22, int(ui.get("font_size", 10))))
        except (TypeError, ValueError):
            ui["font_size"] = 10
        if ui.get("density") not in {"compact", "comfortable", "spacious"}:
            ui["density"] = "comfortable"

        audio = self.data.setdefault("audio", {})
        for key in ("master", "interface", "ambience", "notifications", "voice"):
            try:
                audio[key] = _clamp(audio.get(key, 0.5))
            except (TypeError, ValueError):
                audio[key] = 0.5

        app = self.data.setdefault("app", {})
        app["reduced_motion"] = bool(app.get("reduced_motion", False))
        app["version"] = DEFAULT_CONFIG["app"]["version"]

        ai = self.data.setdefault("ai", {})
        if ai.get("provider") not in {"bitllm", "ollama", "openai", "disabled"}:
            issues.append("invalid AI provider; reset to bitllm")
            ai["provider"] = "bitllm"
        if not str(ai.get("bitllm_model", "") or "").strip():
            from .ai_client import DEFAULT_BITLLM_MODEL
            ai["bitllm_model"] = DEFAULT_BITLLM_MODEL
        if ai.get("personality") not in {"ZEUS", "JARVIS", "NEUTRAL"}:
            ai["personality"] = "ZEUS"
        self._validate_ai_budget(ai, issues)
        timeout = self.data.setdefault("network", {}).get("request_timeout", 20)
        try:
            self.data["network"]["request_timeout"] = max(3, min(180, int(timeout)))
        except (TypeError, ValueError):
            self.data["network"]["request_timeout"] = 20

        if issues:
            self.save()
        return issues

    @staticmethod
    def _budget_number(value: Any, *, kind: str, maximum: float) -> float | int | None:
        if value is None or value == "":
            return 0
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if number != number or number in (float("inf"), float("-inf")):
            return None
        number = max(0.0, min(float(maximum), number))
        if kind == "int":
            return int(number)
        return round(number, 6)

    def _validate_ai_budget(self, ai: dict, issues: list[str]) -> None:
        """Clamp token/cost limits and pricing to finite, non-negative values."""
        defaults = DEFAULT_CONFIG["ai"]
        limits = ai.get("limits")
        if not isinstance(limits, dict):
            limits = copy.deepcopy(defaults["limits"])
            ai["limits"] = limits
            issues.append("invalid AI limits; reset to defaults")
        cleaned_limits: dict[str, Any] = {}
        for key in ("daily_tokens", "monthly_tokens"):
            value = self._budget_number(limits.get(key, 0), kind="int", maximum=10**12)
            if value is None:
                issues.append(f"invalid ai.limits.{key}; reset to 0")
                value = 0
            cleaned_limits[key] = value
        for key in ("daily_cost_usd", "monthly_cost_usd"):
            value = self._budget_number(limits.get(key, 0), kind="float", maximum=10**9)
            if value is None:
                issues.append(f"invalid ai.limits.{key}; reset to 0")
                value = 0.0
            cleaned_limits[key] = value
        output = self._budget_number(
            limits.get("default_output_tokens", 1024), kind="int", maximum=10**7)
        if output is None:
            output = 1024
        if not output:
            output = 1024
        cleaned_limits["default_output_tokens"] = int(output)
        providers = limits.get("providers", {})
        if not isinstance(providers, dict):
            issues.append("invalid ai.limits.providers; reset to empty")
            providers = {}
        cleaned_providers: dict[str, Any] = {}
        for name, entry in providers.items():
            provider = str(name).strip().lower()
            if provider not in {"bitllm", "ollama", "openai"} or not isinstance(entry, dict):
                issues.append(f"invalid ai.limits.providers.{name}; reset")
                continue
            clean: dict[str, Any] = {}
            for key, kind, maximum in (
                ("daily_tokens", "int", 10**12), ("monthly_tokens", "int", 10**12),
                ("daily_cost_usd", "float", 10**9), ("monthly_cost_usd", "float", 10**9),
                ("default_output_tokens", "int", 10**7),
            ):
                if key not in entry:
                    continue
                value = self._budget_number(entry.get(key), kind=kind, maximum=maximum)
                if value is None:
                    issues.append(f"invalid ai.limits.providers.{name}.{key}; reset")
                    value = 0 if kind == "int" else 0.0
                clean[key] = value
            cleaned_providers[provider] = clean
        cleaned_limits["providers"] = cleaned_providers
        ai["limits"] = cleaned_limits

        pricing = ai.get("pricing")
        if not isinstance(pricing, dict):
            pricing = copy.deepcopy(defaults["pricing"])
            issues.append("invalid AI pricing; reset to defaults")
        cleaned_pricing: dict[str, Any] = {}
        for key, entry in pricing.items():
            name = str(key).strip()
            if not isinstance(entry, dict):
                issues.append(f"invalid ai.pricing.{name}; reset")
                continue
            rates = {}
            for field in ("input_per_million", "output_per_million"):
                value = self._budget_number(entry.get(field, 0), kind="float",
                                            maximum=10**6)
                if value is None:
                    issues.append(f"invalid ai.pricing.{name}.{field}; reset")
                    value = 0.0
                rates[field] = float(value or 0.0)
            cleaned_pricing[name] = rates
        ai["pricing"] = cleaned_pricing

        try:
            ttl = float(ai.get("cache_ttl_s", 300))
            if ttl <= 0:
                ttl = float(defaults["cache_ttl_s"])
        except (TypeError, ValueError):
            ttl = float(defaults["cache_ttl_s"])
        ai["cache_ttl_s"] = round(max(1.0, min(3600.0, ttl)), 3)

        try:
            budget = int(ai.get("context_budget", 12000))
        except (TypeError, ValueError):
            budget = 12000
        ai["context_budget"] = max(1000, min(32000, budget))

    def save(self) -> None:
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self.data, indent=2, sort_keys=True)
            if self.path.exists():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                try:
                    shutil.copy2(self.path, self.backup_dir / f"config_{stamp}.json")
                except OSError:
                    pass
            fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".json", dir=self.root)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self.path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)

    def get(self, dotted: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self.data
            for part in dotted.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return copy.deepcopy(node)

    def set(self, dotted: str, value: Any, save: bool = True) -> None:
        with self._lock:
            parts = dotted.split(".")
            node = self.data
            for part in parts[:-1]:
                nxt = node.get(part)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[part] = nxt
                node = nxt
            node[parts[-1]] = value
            self.validate()
            if save:
                self.save()

    def update(self, values: dict, save: bool = True) -> None:
        """Merge ``values`` into the config.

        Keys may be nested dicts (``{"ui": {"theme": "blade"}}``) or dotted
        paths (``{"ui.theme": "blade"}``); dotted paths are expanded first so a
        caller can never create a literal ``"ui.theme"`` key that nothing reads.
        """
        with self._lock:
            self.data = _merge(self.data, _expand_dotted(values))
            self.validate()
            if save:
                self.save()

    def reset(self) -> None:
        with self._lock:
            self.data = copy.deepcopy(DEFAULT_CONFIG)
            self.save()

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self.data)
