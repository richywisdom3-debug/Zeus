"""Independent configuration for the OpenComputer integration adapter.

Nothing here changes ZEUS's own ``config.json``. Integration settings live in
``<ZEUS_DATA_DIR>/integration/config.json``; every rewrite backs up the previous
file first. Provider profiles are generic and environment-driven so no model
vendor is hardcoded into ZEUS itself.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from .util import utcnow

DATA_KEYS = ("config_version", "server", "policy", "model", "tasks", "providers")

DEFAULT_CONFIG: dict[str, Any] = {
    "config_version": 1,
    "server": {
        "host": "127.0.0.1",
        "port": 8770,
        "allow_remote": False,
        "max_body_bytes": 2 * 1024 * 1024,
    },
    "policy": {
        # The integration layer is the external operator's authorization layer.
        # Authorized boundary/agent operations execute without a second internal
        # prompt; scope, denylist and credential protections in ZEUS stay active.
        "mode": "policy",
        "operator_identity": "opencomputer-operator",
        "observer_identity": "opencomputer-observer",
        "auto_approve_requires_human": True,
        "allowed_boundary_capabilities": [
            "campaign.intents",
            "traffic.control",
            "desktop.command",
            "desktop.control",
            "desktop.system",
        ],
        "denied_boundary_capabilities": [
            "gating.review",
            "secrets.reveal",
        ],
        "allowed_agent_actions": ["*"],
        "denied_agent_actions": [],
        "allowed_native_tools": ["*"],
        "denied_native_tools": [],
        "require_allowlist": True,
        "preserve_command_denylist": True,
        "verification_rules": {},
    },
    "model": {
        "default_provider": "",
        "default_model": "",
        "auto_discover": True,
        "reconnect_attempts": 2,
        "timeout_seconds": 30,
        "auto_fallback": False,
        "fallback_chain": [],
    },
    "tasks": {
        "max_workers": 8,
        "max_tasks": 2000,
        "default_timeout_seconds": 300,
        "max_task_steps": 128,
        "reassess_rounds": 1,
    },
    "providers": {},
}


def _merge(base: dict, incoming: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def provider_profiles_from_environment(zeus_config: dict | None = None) -> dict[str, dict]:
    """Build generic provider profiles from environment and existing ZEUS config.

    These profiles are only detection hints for the adapter. Any profile can be
    edited or replaced in integration/config.json; arbitrary provider names,
    base URLs, protocols and auth sources are accepted.
    """
    zeus_config = zeus_config or {}
    ai = (zeus_config.get("ai") or {}) if isinstance(zeus_config, dict) else {}
    profiles: dict[str, dict] = {}

    def add(name: str, kind: str, base_url: str, *, api_key_env: str = "",
            api_key: str = "", default_model: str = "",
            session_file: str = "", headers: dict | None = None,
            source: str = "detected") -> None:
        if not base_url:
            return
        profiles[name] = {
            "type": kind,
            "base_url": base_url.rstrip("/"),
            "api_key_env": api_key_env,
            "api_key": api_key,
            "default_model": default_model,
            "session_file": session_file,
            "cookie_file": "",
            "headers": dict(headers or {}),
            "enabled": True,
            "source": source,
        }

    bitllm_url = (os.getenv("BITLLM_BASE_URL") or ai.get("bitllm_url") or "").strip()
    if bitllm_url or os.getenv("BITLLM_API_KEY") or os.getenv("T3_PI_ENDPOINT_KEY"):
        add("bitllm", "openai_compatible",
            bitllm_url or "http://127.0.0.1:7778/v1",
            api_key_env="BITLLM_API_KEY", api_key="local",
            default_model=str(ai.get("bitllm_model") or ""),
            source="bitllm-config" if ai.get("bitllm_url") else "environment")

    ollama_host = (os.getenv("OLLAMA_HOST") or ai.get("ollama_url") or "").strip()
    if ollama_host:
        if not ollama_host.startswith(("http://", "https://")):
            ollama_host = "http://" + ollama_host
        add("ollama", "ollama", ollama_host,
            default_model=str(ai.get("ollama_model") or ""),
            source="ollama-config")

    if os.getenv("NANOGPT_API_KEY") or os.getenv("NANOGPT_BASE_URL"):
        add("nanogpt", "openai_compatible",
            os.getenv("NANOGPT_BASE_URL", "https://nano-gpt.com/api/v1"),
            api_key_env="NANOGPT_API_KEY", source="environment")

    if os.getenv("OPENAI_API_KEY") or os.getenv("OPENAI_BASE_URL") or os.getenv("OPENAI_API_BASE"):
        add("openai", "openai_compatible",
            os.getenv("OPENAI_BASE_URL") or os.getenv("OPENAI_API_BASE")
            or "https://api.openai.com/v1",
            api_key_env="OPENAI_API_KEY", source="environment")

    external_url = str(ai.get("external_base_url") or "").strip()
    if external_url:
        add("external", "openai_compatible", external_url,
            api_key_env="OPENAI_API_KEY",
            default_model=str(ai.get("external_model") or ""),
            source="zeus-config")

    local_url = (os.getenv("LOCAL_MODEL_BASE_URL") or os.getenv("ZEUS_LOCAL_MODEL_URL")
                 or os.getenv("FREEPI_BASE_URL") or "").strip()
    if local_url or os.getenv("FREEPI_API_KEY"):
        add("local-openai", "openai_compatible",
            local_url or os.getenv("FREEPI_BASE_URL", ""),
            api_key_env="FREEPI_API_KEY", source="environment")

    return profiles


class IntegrationConfig:
    """Thread-safe JSON config for the integration layer with backups."""

    def __init__(self, integration_dir: Path, *, zeus_config: dict | None = None):
        self.dir = Path(integration_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "config.json"
        self.backup_dir = self.dir / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._zeus_config = zeus_config
        self.data = copy.deepcopy(DEFAULT_CONFIG)
        self.created = False
        self.last_error = ""
        self.load()

    def load(self) -> dict:
        with self._lock:
            if not self.path.exists():
                self._seed_providers()
                self.created = True
                self.save()
                return copy.deepcopy(self.data)
            try:
                incoming = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(incoming, dict):
                    raise ValueError("integration config root must be an object")
                self.data = _merge(DEFAULT_CONFIG, incoming)
            except Exception as exc:
                self.last_error = str(exc)
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                try:
                    shutil.copy2(self.path, self.dir / f"config.invalid.{stamp}.json")
                except OSError:
                    pass
                self.data = copy.deepcopy(DEFAULT_CONFIG)
                self._seed_providers()
                self.save()
            if not self.data.get("providers"):
                self._seed_providers()
            return copy.deepcopy(self.data)

    def _seed_providers(self) -> None:
        profiles = provider_profiles_from_environment(self._zeus_config)
        if profiles:
            self.data["providers"] = profiles
            model = self.data.setdefault("model", {})
            if not model.get("default_provider"):
                model["default_provider"] = next(iter(profiles))

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self.data
            for part in str(key).split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return copy.deepcopy(node)

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self.data)

    def update(self, values: dict) -> dict:
        with self._lock:
            self.data = _merge(self.data, values)
            self.save()
            return copy.deepcopy(self.data)

    def save(self) -> None:
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                try:
                    shutil.copy2(self.path, self.backup_dir / f"config_{stamp}.json")
                except OSError:
                    pass
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def backup_now(self) -> str:
        with self._lock:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            target = self.backup_dir / f"config_{stamp}.json"
            if self.path.exists():
                shutil.copy2(self.path, target)
                return str(target)
            return ""

    def touch_updated(self) -> None:
        self.data["updated"] = utcnow()
