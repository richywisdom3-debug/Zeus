"""ZEUS keeps running when its models do not.

Availability only: these tests assert that a dead or hanging model endpoint
fails fast, is visible as a degraded status, fails over, and recovers. They do
not touch, and must not be satisfied by changing, any response policy.
"""
from __future__ import annotations

import socket
import threading
import time

import pytest

from zeus.ai_client import AIClient, AIError, DEFAULT_BITLLM_MODEL
from zeus.config import Config

PRIMARY = DEFAULT_BITLLM_MODEL
FALLBACK = "qwen3.8-27b-uncensored"
QUESTION = [{"role": "user", "content": "summarise the lab scope"}]


def client(tmp_path, **overrides):
    config = Config(tmp_path / "data")
    config.set("ai.provider", "bitllm", save=False)
    config.set("ai.failure_threshold", 2, save=False)
    config.set("ai.cool_down_seconds", 1, save=False)
    config.set("ai.fallback_models", "", save=False)
    for key, value in overrides.items():
        config.set(f"ai.{key}", value, save=False)
    return AIClient(config)


def failing(model_calls):
    def complete(messages, model, temperature, on_token=None, cancel=None):
        model_calls.append(model)
        raise AIError("ConnectionRefusedError: [Errno 61] connection refused")
    return complete


def test_repeated_failures_degrade_and_then_fail_fast(tmp_path, monkeypatch):
    service = client(tmp_path)
    calls = []
    monkeypatch.setattr(service, "_complete", failing(calls))

    with pytest.raises(AIError):
        service.chat(QUESTION, PRIMARY, temperature=0.9)
    assert service.status()["available"] is True
    assert service.status()["failures"] == 1

    with pytest.raises(AIError):
        service.chat(QUESTION, PRIMARY, temperature=0.9)
    status = service.status()
    assert status["available"] is False
    assert status["degraded"] is True
    assert status["failures"] == 2
    assert status["cool_down_remaining"] > 0
    assert "connection refused" in status["last_error"]
    assert status["degraded_since"]

    # Degraded calls refuse immediately instead of hammering a dead endpoint.
    attempts = len(calls)
    started = time.monotonic()
    with pytest.raises(AIError) as excinfo:
        service.chat(QUESTION, PRIMARY, temperature=0.9)
    assert time.monotonic() - started < 1.0
    assert "unavailable" in str(excinfo.value)
    assert len(calls) == attempts


def test_a_dead_endpoint_fails_fast_over_real_sockets(tmp_path):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # nothing is listening on that port now

    service = client(tmp_path, bitllm_url=f"http://127.0.0.1:{port}/v1")
    started = time.monotonic()
    with pytest.raises(AIError):
        service.chat(QUESTION, PRIMARY, temperature=0.9)
    assert time.monotonic() - started < 10
    assert service.status()["failures"] == 1


def test_failover_uses_a_configured_second_model(tmp_path, monkeypatch):
    service = client(tmp_path, fallback_models=FALLBACK)
    tried = []

    def complete(messages, model, temperature, on_token=None, cancel=None):
        tried.append(model)
        if model != FALLBACK:
            raise AIError("primary model refused the connection")
        return "answer from the fallback model"

    monkeypatch.setattr(service, "_complete", complete)
    assert service.chat(QUESTION, PRIMARY, temperature=0.9) == "answer from the fallback model"
    assert tried == [PRIMARY, FALLBACK]
    # A successful fallback keeps the client healthy.
    assert service.status()["available"] is True
    assert service.status()["failures"] == 0


def test_failover_never_replays_a_partial_stream(tmp_path, monkeypatch):
    service = client(tmp_path, fallback_models=FALLBACK)
    tokens = []

    def complete(messages, model, temperature, on_token=None, cancel=None):
        if on_token is not None:
            on_token("partial")
        raise AIError("stream dropped after the first chunk")

    monkeypatch.setattr(service, "_complete", complete)
    with pytest.raises(AIError):
        service.chat(QUESTION, PRIMARY, on_token=tokens.append, temperature=0.9)
    assert tokens == ["partial"]


def test_recovers_automatically_after_the_cool_down(tmp_path, monkeypatch):
    service = client(tmp_path, cool_down_seconds=1)
    monkeypatch.setattr(service, "_complete", failing([]))
    for _ in range(2):
        with pytest.raises(AIError):
            service.chat(QUESTION, PRIMARY, temperature=0.9)
    assert service.available() is False

    monkeypatch.setattr(service, "_complete",
                        lambda messages, model, temperature, on_token=None, cancel=None:
                        "back online")
    time.sleep(1.05)
    assert service.available() is True
    assert service.chat(QUESTION, PRIMARY, temperature=0.9) == "back online"
    status = service.status()
    assert status["failures"] == 0
    assert status["degraded"] is False
    assert status["recovered_at"]


def test_operator_can_reset_health_immediately(tmp_path, monkeypatch):
    service = client(tmp_path)
    monkeypatch.setattr(service, "_complete", failing([]))
    for _ in range(2):
        with pytest.raises(AIError):
            service.chat(QUESTION, PRIMARY, temperature=0.9)
    assert service.available() is False
    cleared = service.reset_health()
    assert cleared["available"] is True
    assert cleared["failures"] == 0
    monkeypatch.setattr(service, "_complete",
                        lambda messages, model, temperature, on_token=None, cancel=None: "ok")
    assert service.chat(QUESTION, PRIMARY, temperature=0.9) == "ok"


def test_degraded_calls_are_thread_safe(tmp_path, monkeypatch):
    service = client(tmp_path)
    monkeypatch.setattr(service, "_complete", failing([]))
    for _ in range(2):
        with pytest.raises(AIError):
            service.chat(QUESTION, PRIMARY, temperature=0.9)

    outcomes, errors = [], []

    def worker():
        try:
            service.chat(QUESTION, PRIMARY, temperature=0.9)
            outcomes.append("answered")
        except AIError as error:
            outcomes.append("unavailable" if "unavailable" in str(error) else "failed")
        except Exception as error:  # pragma: no cover - would be a real bug
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert not errors
    assert outcomes == ["unavailable"] * 6
    assert service.status()["available"] is False


def test_status_is_readable_by_the_ui(tmp_path):
    service = client(tmp_path)
    status = service.status()
    assert set(status) >= {"provider", "available", "degraded", "failures", "last_error",
                           "cool_down_remaining", "degraded_since", "recovered_at"}
    assert status["provider"] == "bitllm"
    assert status["available"] is True
    assert status["degraded"] is False
    assert status["failures"] == 0
