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
        "bitllm_model": "junmo-k/GLM-5.3-Flash-FP4-Local-Piecrust-Abliterated-MLX",
        "freepi_url": os.getenv("FREEPI_BASE_URL", "https://inference.freepi.ai/v1"),
        "freepi_model": "deepseek-v4.1-flash-1214-uncensored",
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
    "artex": {
        # Optional second service: an ARTEX engagement engine. ZEUS runs
        # exactly as before while this is off or no token is stored. The token
        # lives in the encrypted secret store, never in this file.
        "enabled": False,
        "base_url": "",
        "verify_tls": True,
        "timeout_s": 15,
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
                incoming = json.loads(self.path.read_text(encoding="utf-8"))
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
        if ai.get("provider") not in {"bitllm", "freepi", "ollama", "openai", "disabled"}:
            issues.append("invalid AI provider; reset to bitllm")
            ai["provider"] = "bitllm"
        if not str(ai.get("bitllm_model", "") or "").strip():
            from .ai_client import DEFAULT_BITLLM_MODEL
            ai["bitllm_model"] = DEFAULT_BITLLM_MODEL
        if ai.get("personality") not in {"ZEUS", "JARVIS", "NEUTRAL"}:
            ai["personality"] = "ZEUS"
        timeout = self.data.setdefault("network", {}).get("request_timeout", 20)
        try:
            self.data["network"]["request_timeout"] = max(3, min(180, int(timeout)))
        except (TypeError, ValueError):
            self.data["network"]["request_timeout"] = 20

        # ARTEX is optional. An invalid value must not stop ZEUS starting: a bad
        # flag is coerced, a bad URL is blanked, and the integration then simply
        # reports itself as unconfigured.
        artex = self.data.setdefault("artex", {})
        if not isinstance(artex, dict):
            self.data["artex"] = artex = copy.deepcopy(DEFAULT_CONFIG["artex"])
            issues.append("invalid artex section; reset to defaults")
        if "enabled" in artex and not isinstance(artex["enabled"], bool):
            issues.append("invalid artex.enabled flag; reset to False")
            artex["enabled"] = False
        if not isinstance(artex.get("verify_tls", True), bool):
            issues.append("invalid artex.verify_tls flag; reset to True")
            artex["verify_tls"] = True
        from .artex import normalise_base_url
        raw_url = artex.get("base_url", "")
        if not isinstance(raw_url, str):
            issues.append("invalid artex.base_url; reset to empty")
            artex["base_url"] = ""
        elif raw_url.strip():
            cleaned = normalise_base_url(raw_url)
            if not cleaned:
                issues.append("invalid artex.base_url (http/https required); reset to empty")
            artex["base_url"] = cleaned
        try:
            artex["timeout_s"] = max(3, min(120, int(artex.get("timeout_s", 15))))
        except (TypeError, ValueError):
            artex["timeout_s"] = 15
        if issues:
            self.save()
        return issues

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
