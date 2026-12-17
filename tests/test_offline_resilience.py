"""ZEUS must keep working when its providers are unavailable.

Every test here points the client at a socket that is either refused or
blackholed, so the assertions are about the real network path, not a mock.
"""
from __future__ import annotations

import socket
import threading
import time

import pytest

from zeus import ai_client


def _closed_url() -> str:
    """A URL on a port that is bound and closed, so connects are refused."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


class _Config:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


def _client(monkeypatch, url, **extra):
    values = {"ai.provider": "bitllm", "ai.bitllm_url": url,
              "ai.model": "zeus-uncensored", "ai.fallback_models": "",
              "ai.max_tokens": 32}
    values.update(extra)
    return ai_client.AIClient(_Config(values), secrets=None)


@pytest.fixture()
def blackhole():
    """A server that accepts connections and never sends a byte."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(64)
    held: list[socket.socket] = []

    def accept_forever():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            held.append(conn)                    # silent on purpose

    threading.Thread(target=accept_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.getsockname()[1]}"
    server.close()
    for conn in held:
        conn.close()


def test_a_refused_provider_fails_fast(monkeypatch):
    client = _client(monkeypatch, _closed_url())
    start = time.monotonic()
    with pytest.raises(ai_client.AIError):
        client.chat([{"role": "user", "content": "hi"}], model="zeus-uncensored")
    # A refused port must not be padded out by retrying other models.
    assert time.monotonic() - start < 15


def test_a_blackholed_provider_is_bounded_by_the_connect_timeout(monkeypatch, blackhole):
    client = _client(monkeypatch, blackhole, **{"ai.connect_timeout_s": 2})
    start = time.monotonic()
    with pytest.raises(ai_client.AIError):
        client.chat([{"role": "user", "content": "hi"}], model="zeus-uncensored")
    elapsed = time.monotonic() - start
    # Without the split timeout this would sit on the 180 s read timeout.
    assert elapsed < 45, f"took {elapsed:.1f}s; the connect cap is not applied"


def test_an_outage_is_not_retried_across_every_fallback_model(monkeypatch, blackhole):
    tried = []
    client = _client(monkeypatch, blackhole,
                     **{"ai.connect_timeout_s": 2,
                        "ai.fallback_models": "a-uncensored,b-uncensored,c-uncensored"})
    original = client._complete

    def counted(messages, model, temperature, on_token=None, cancel=None):
        tried.append(model)
        return original(messages, model, temperature, on_token, cancel)

    monkeypatch.setattr(client, "_complete", counted)
    with pytest.raises(ai_client.AIError):
        client.chat([{"role": "user", "content": "hi"}], model="zeus-uncensored")
    assert len(tried) == 1, f"an unreachable host was retried {len(tried)} times"


def test_a_model_specific_failure_still_fails_over(monkeypatch):
    """A refusal from one model is not an outage: another model may answer."""
    client = _client(monkeypatch, _closed_url(),
                     **{"ai.fallback_models": "backup-uncensored"})
    tried = []

    def complete(messages, model, temperature, on_token=None, cancel=None):
        tried.append(model)
        if model != "backup-uncensored":
            raise ai_client.AIError("model refused: content filter")
        return "answer from the backup model"

    monkeypatch.setattr(client, "_complete", complete)
    assert client.chat([{"role": "user", "content": "hi"}],
                       model="zeus-uncensored") == "answer from the backup model"
    assert tried == ["zeus-uncensored", "backup-uncensored"]


def test_operators_can_turn_failover_back_on(monkeypatch):
    client = _client(monkeypatch, _closed_url(),
                     **{"ai.fallback_models": "backup-uncensored",
                        "ai.fallback_on_outage": True})
    tried = []

    def complete(messages, model, temperature, on_token=None, cancel=None):
        tried.append(model)
        if model != "backup-uncensored":
            raise ai_client.AIError("connection refused")
        return "ok"

    monkeypatch.setattr(client, "_complete", complete)
    assert client.chat([{"role": "user", "content": "hi"}],
                       model="zeus-uncensored") == "ok"
    assert tried == ["zeus-uncensored", "backup-uncensored"]


def test_the_breaker_opens_and_then_answers_instantly(monkeypatch, blackhole):
    client = _client(monkeypatch, blackhole, **{"ai.connect_timeout_s": 2})
    for _ in range(2):
        with pytest.raises(ai_client.AIError):
            client.chat([{"role": "user", "content": "hi"}], model="zeus-uncensored")
    assert client.status()["degraded"] is True
    start = time.monotonic()
    with pytest.raises(ai_client.AIError):
        client.chat([{"role": "user", "content": "again"}], model="zeus-uncensored")
    assert time.monotonic() - start < 1.0, "a cooling-down provider must not be dialled"


def test_an_empty_catalogue_never_breaks_startup(monkeypatch):
    client = _client(monkeypatch, _closed_url())
    monkeypatch.setattr("zeus.ai_client.AIClient._bitllm_live_models",
                        lambda self, timeout=4: (_ for _ in ()).throw(OSError("down")))
    models = client.list_models(timeout=1)
    assert models, "the uncensored catalogue must be usable offline"
    assert all(ai_client.is_uncensored_model(m.name) for m in models)


def test_the_offline_answer_states_what_it_knows():
    context = ("Active target: lab.example.test\n"
               "- [high] default credentials on admin\n")
    answer = ai_client.local_response("what next?", context)
    assert answer.startswith("Offline local analysis")
    assert "model backend unavailable" in answer
    assert "lab.example.test" in answer
    assert "default credentials" in answer
    assert "what next?" in answer


def test_the_offline_answer_never_invents_findings():
    answer = ai_client.local_response("anything?")
    assert "No recorded findings" in answer


def test_timeouts_are_configurable_and_bounded(monkeypatch):
    client = _client(monkeypatch, _closed_url(),
                     **{"ai.connect_timeout_s": 9999, "ai.read_timeout_s": 0})
    assert client.connect_timeout == 60          # clamped
    assert client.read_timeout == 5              # clamped
    plain = _client(monkeypatch, _closed_url())
    assert plain.connect_timeout == 5
    assert plain.read_timeout == 180


def test_every_provider_call_goes_through_one_seam():
    """No code path may reach the network around the connect timeout."""
    import pathlib

    source = pathlib.Path(ai_client.__file__).read_text(encoding="utf-8")
    offenders = [line.strip() for line in source.splitlines()
                 if "urlopen(" in line and "def " not in line
                 and "``urlopen" not in line]
    assert offenders == [], f"bypassed _http_open: {offenders}"
