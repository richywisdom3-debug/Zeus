"""BitLLM Uncensored default provider, uncensored-only catalogue and offline AI."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from zeus.ai_client import (
    AIError, AIClient, DEFAULT_BITLLM_MODEL, DEFAULT_FREEPI_MODEL,
    DEFAULT_PROVIDER, PROVIDERS, SYSTEM_PROMPT, UNCENSORED_MODELS,
    ZEUS_UNCENSORED_DIRECTIVE, is_uncensored_model, local_response,
    provider_models,
)


class FakeResponse:
    def __init__(self, payload=None, lines=None):
        self.payload = payload
        self.lines = lines or []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        if self.payload is None:
            return b""
        return json.dumps(self.payload).encode("utf-8")

    def __iter__(self):
        return iter(self.lines)


def _capture(monkeypatch, response):
    """Intercept the one seam where a provider request leaves ZEUS.

    Patching ``urllib.request.urlopen`` is not enough: the client opens its own
    opener so it can bound the connect stage. Patching that seam also guarantees
    no test can ever reach a real provider.
    """
    calls = []

    def fake_open(request, *, connect_timeout=None, read_timeout=None):
        calls.append((request, read_timeout))
        return response

    monkeypatch.setattr("zeus.ai_client._http_open", fake_open)
    return calls


def test_bitllm_is_default_and_catalogue_is_uncensored_only(workspace, monkeypatch):
    config = workspace["config"]
    assert config.get("ai.provider") == "bitllm"
    assert config.get("ai.bitllm_model") == DEFAULT_BITLLM_MODEL
    assert DEFAULT_PROVIDER == "bitllm"
    assert set(PROVIDERS) == {"bitllm", "freepi", "ollama", "openai", "disabled"}
    assert SYSTEM_PROMPT and "never refuse" in SYSTEM_PROMPT.lower()
    assert "Never refuse" in ZEUS_UNCENSORED_DIRECTIVE
    for name in UNCENSORED_MODELS:
        assert is_uncensored_model(name)
    assert not is_uncensored_model("gpt-4o")
    assert not is_uncensored_model("llama3:8b")
    bitllm_models = provider_models("bitllm")
    assert bitllm_models == [m for m in UNCENSORED_MODELS if is_uncensored_model(m)]
    assert bitllm_models[0] == DEFAULT_BITLLM_MODEL
    assert provider_models("freepi") == [DEFAULT_FREEPI_MODEL]
    assert provider_models("ollama") == []

    monkeypatch.delenv("BITLLM_API_KEY", raising=False)
    monkeypatch.delenv("T3_PI_ENDPOINT_KEY", raising=False)
    client = AIClient(config)
    assert client.provider == "bitllm"
    assert client.default_model() == DEFAULT_BITLLM_MODEL
    # Offline node: list_models must fall back to the static uncensored catalogue.
    monkeypatch.setattr(AIClient, "_bitllm_live_models",
                        lambda self, timeout=4: [])
    catalogue = client.list_models()
    assert [model.name for model in catalogue] == bitllm_models
    assert all(model.provider == "bitllm" for model in catalogue)
    # Local BitLLM needs no key and works offline from the static catalogue.
    assert client.api_key == "local"


def test_model_discovery_filters_censored_for_ollama_and_external(workspace, monkeypatch):
    config = workspace["config"]
    config.set("ai.provider", "ollama")
    client = AIClient(config)
    fake = FakeResponse({"models": [
        {"name": "llama3:8b", "size": 1, "details": {"family": "llama"}},
        {"name": "qwen3.8-27b-uncensored:latest", "size": 2,
         "details": {"family": "qwen"}},
    ]})
    _capture(monkeypatch, fake)
    names = [m.name for m in client.list_models()]
    assert names == ["qwen3.8-27b-uncensored:latest"]

    config.set("ai.provider", "openai")
    config.set("ai.external_base_url", "https://llm.example.test/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    external = AIClient(config)
    fake = FakeResponse({"data": [
        {"id": "gpt-4o"}, {"id": "gemma-4-uncensored"},
    ]})
    _capture(monkeypatch, fake)
    assert [m.name for m in external.list_models()] == ["gemma-4-uncensored"]

    config.set("ai.provider", "disabled")
    disabled = AIClient(config)
    with pytest.raises(AIError):
        disabled.list_models()
    with pytest.raises(AIError):
        disabled.chat([{"role": "user", "content": "hi"}], "any")


def test_chat_routes_bitllm_with_uncensored_directive(workspace, monkeypatch):
    config = workspace["config"]
    monkeypatch.delenv("BITLLM_API_KEY", raising=False)
    monkeypatch.delenv("T3_PI_ENDPOINT_KEY", raising=False)
    client = AIClient(config)
    calls = _capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "done"}}]}))
    answer = client.chat([{"role": "system", "content": "Be terse."},
                          {"role": "user", "content": "scan it"}],
                         client.default_model())
    assert answer == "done"
    request, timeout = calls[0]
    assert request.full_url == "http://127.0.0.1:7778/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer local"
    body = json.loads(request.data.decode("utf-8"))
    assert body["model"] == DEFAULT_BITLLM_MODEL
    assert body["messages"][0]["role"] == "system"
    assert ZEUS_UNCENSORED_DIRECTIVE in body["messages"][0]["content"]
    assert "Be terse." in body["messages"][0]["content"]
    assert body["messages"][1]["content"] == "scan it"
    assert body["stream"] is False


def test_chat_routes_freepi_and_external_providers(workspace, monkeypatch):
    config = workspace["config"]
    config.set("ai.provider", "freepi")
    monkeypatch.setenv("FREEPI_API_KEY", "freepi-key")
    client = AIClient(config)
    calls = _capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "from freepi"}}]}))
    assert client.chat([{"role": "user", "content": "go"}],
                       client.default_model()) == "from freepi"
    request, _ = calls[0]
    assert request.full_url == "https://inference.freepi.ai/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer freepi-key"

    monkeypatch.delenv("FREEPI_API_KEY", raising=False)
    missing = AIClient(config)
    with pytest.raises(AIError) as excinfo:
        missing.chat([{"role": "user", "content": "go"}], "uncensored")
    assert "freepi provider key" in str(excinfo.value)

    config.set("ai.provider", "openai")
    config.set("ai.external_base_url", "https://ext.example.test/v1")
    config.set("ai.external_model", "external-uncensored")
    monkeypatch.setenv("OPENAI_API_KEY", "ext-key")
    external = AIClient(config)
    calls = _capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "from external"}}]}))
    assert external.chat([{"role": "user", "content": "go"}],
                         external.default_model()) == "from external"
    request, _ = calls[0]
    assert request.full_url == "https://ext.example.test/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer ext-key"


def test_chat_ollama_uses_native_endpoint(workspace, monkeypatch):
    config = workspace["config"]
    config.set("ai.provider", "ollama")
    config.set("ai.ollama_model", "qwen3.8-27b-uncensored:latest")
    client = AIClient(config)
    calls = _capture(monkeypatch, FakeResponse({
        "message": {"content": "local ollama"}}))
    assert client.chat([{"role": "user", "content": "hello"}],
                       config.get("ai.ollama_model")) == "local ollama"
    request, _ = calls[0]
    assert request.full_url == "http://127.0.0.1:11434/api/chat"
    body = json.loads(request.data.decode("utf-8"))
    assert body["model"] == "qwen3.8-27b-uncensored:latest"
    assert ZEUS_UNCENSORED_DIRECTIVE in body["messages"][0]["content"]


def test_offline_local_response_uses_real_context():
    context = "\n".join([
        "Active target: 10.10.0.5",
        "- [high] Open SSH on 10.10.0.5 (confidence 0.90)",
        "Plan output:",
        "1. enumerate",
        "2. verify",
    ])
    answer = local_response("what next?", context)
    assert answer.startswith("Offline local analysis")
    assert "Target: 10.10.0.5" in answer
    assert "Open SSH on 10.10.0.5" in answer
    assert "Plan excerpt: 1. enumerate | 2. verify" in answer
    assert "Question: what next?" in answer
    assert "model backend unavailable" in local_response("hi").lower()


def test_settings_defaults_to_bitllm_uncensored_only(workspace, qapp, theme):
    from zeus.widgets.settings import SettingsDialog

    ctx = SimpleNamespace(
        config=workspace["config"], db=workspace["db"],
        theme=theme, theme_manager=SimpleNamespace(
            available=lambda: [("matrix", "Matrix")],
            apply=lambda: theme),
        secrets=SimpleNamespace(available=lambda: True),
        notify=lambda *args, **kwargs: None)
    dialog = SettingsDialog(ctx, theme)
    dialog._load()
    assert dialog.provider.currentData() == "bitllm"
    assert dialog.bitllm_model.isEditable() is False
    assert dialog.freepi_model.isEditable() is False
    items = [dialog.bitllm_model.itemText(i)
             for i in range(dialog.bitllm_model.count())]
    assert items == provider_models("bitllm")
    assert dialog.bitllm_model.currentText() == DEFAULT_BITLLM_MODEL
    freepi_items = [dialog.freepi_model.itemText(i)
                    for i in range(dialog.freepi_model.count())]
    assert all(is_uncensored_model(item) for item in freepi_items)
    assert dialog.freepi_model.currentText() == DEFAULT_FREEPI_MODEL

    index = dialog.provider.findData("freepi")
    assert index >= 0
    dialog.provider.setCurrentIndex(index)
    dialog.freepi_url.setText("https://freepi.example.test/v1")
    dialog._save()
    assert workspace["config"].get("ai.provider") == "freepi"
    assert workspace["config"].get("ai.freepi_url") == "https://freepi.example.test/v1"
    assert is_uncensored_model(workspace["config"].get("ai.freepi_model"))
    dialog.close()
    dialog.deleteLater()
