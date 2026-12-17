"""The Assistant must answer, and say why, when no model is reachable."""
from __future__ import annotations

import socket
import time
from types import SimpleNamespace

import pytest

from zeus import ai_client


def _closed_url() -> str:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


def _assistant(workspace, qapp, theme, monkeypatch, provider="bitllm", no_model=False):
    from PySide6.QtCore import QObject, Signal
    from zeus.workspaces.assistant import AssistantWorkspace

    class _Context(QObject):
        """Only what the widget touches, but with a real signal."""

        theme_changed = Signal(object)

    config = workspace["config"]
    config.set("ai.provider", provider)
    config.set("ai.bitllm_url", _closed_url())
    config.set("ai.fallback_models", "")
    played = []
    ctx = _Context()
    ctx.config = config
    ctx.db = workspace["db"]
    ctx.project_id = workspace["project_id"]
    ctx.api = None
    ctx.approvals = workspace["approvals"]
    ctx.theme = theme
    ctx.play = lambda name: played.append(name)
    ctx.notify = lambda *a, **k: None
    ctx.project = lambda: workspace["db"].project(workspace["project_id"])
    ctx.findings = lambda limit=20: []
    ctx.ai = ai_client.AIClient(config)
    if no_model:
        ctx.ai = SimpleNamespace(default_model=lambda: "")
    view = AssistantWorkspace(ctx)
    view._workspaces = {}          # no dashboard when standalone
    return view, played


def test_a_dead_provider_still_produces_an_offline_answer(workspace, qapp, theme, monkeypatch):
    """Ask a question with every provider refused; the reply must arrive."""
    
    seen = {}

    def fake_chat(self, messages, model, on_token=None, cancel=None, temperature=0.3):
        seen["model"] = model
        raise ai_client.AIError("bitllm request failed: connection refused")

    monkeypatch.setattr(ai_client.AIClient, "chat", fake_chat)
    view, _played = _assistant(workspace, qapp, theme, monkeypatch)

    lines = []
    monkeypatch.setattr(view.view, "append_line",
                        lambda text, kind="text", timestamp=True: lines.append((kind, text)))
    monkeypatch.setattr(view.view, "finish_stream",
                        lambda text, kind="text": lines.append((kind, text)))
    monkeypatch.setattr("zeus.widgets.tasks.run_async",          # run inline
                        lambda owner, work, done, failed, name="": _drive(work, done, failed))

    # A model is selected so the reply path is exercised, not the "no model" one.
    view.model_box.clear()
    view.model_box.addItem("zeus-uncensored", "zeus-uncensored")
    view.input.setPlainText("summarise the lab scope")
    view.send()

    text = "\n".join(part for _kind, part in lines)
    assert seen.get("model"), "the model should have been tried"
    assert "model unavailable" in text, text
    assert "Offline local analysis" in text, text
    assert "connection refused" in text, text


def _drive(work, done, failed):
    try:
        result = work()
    except Exception as exc:                      # noqa: BLE001 - mirrors run_async
        failed(str(exc))
        return
    done(result)


def test_no_configured_model_answers_from_local_context(workspace, qapp, theme, monkeypatch):
    
    view, _played = _assistant(workspace, qapp, theme, monkeypatch, no_model=True)
    lines = []
    monkeypatch.setattr(view.view, "append_line",
                        lambda text, kind="text", timestamp=True: lines.append((kind, text)))
    monkeypatch.setattr(view.view, "finish_stream",
                        lambda text, kind="text": lines.append((kind, text)))
    monkeypatch.setattr("zeus.widgets.tasks.run_async",
                        lambda owner, work, done, failed, name="": _drive(work, done, failed))

    view.model_box.clear()
    view.model_box.addItem("model — (offline fallback)", "")
    view.input.setPlainText("what next?")
    start = time.monotonic()
    view.send()
    took = time.monotonic() - start

    text = "\n".join(part for _kind, part in lines)
    assert "no model configured" in text, text
    assert "Offline local analysis" in text, text
    assert took < 2.0, "an offline answer must be immediate, not a timeout"
