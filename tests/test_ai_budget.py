"""Token, spending and usage governance for ZEUS model calls."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from zeus.ai_budget import (
    UsageLedger, cost_for, estimate_messages_tokens, estimate_text_tokens,
    normalise_openai_usage, resolve_pricing,
)
from zeus.ai_client import AIBudgetError, AIClient, AIError, DEFAULT_BITLLM_MODEL, build_context
from zeus.config import Config

PRIMARY = DEFAULT_BITLLM_MODEL
QUESTION = [{"role": "user", "content": "summarise the lab scope"}]


class FakeResponse:
    def __init__(self, payload=None, lines=None):
        self.payload = payload
        self.lines = lines or []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return json.dumps(self.payload or {}).encode("utf-8")

    def __iter__(self):
        return iter(self.lines)


def capture(monkeypatch, *responses):
    calls = []
    queue = list(responses)

    def fake_open(request, *, connect_timeout=None, read_timeout=None):
        calls.append(request)
        if not queue:
            raise AssertionError("unexpected provider request")
        return queue.pop(0)

    monkeypatch.setattr("zeus.ai_client._http_open", fake_open)
    return calls


def make_client(tmp_path, **ai):
    config = Config(tmp_path / "data")
    for key, value in ai.items():
        config.set(f"ai.{key}", value, save=False)
    return AIClient(config), config


# ---- estimator / pricing ----
def test_token_estimator_is_conservative_and_handles_multimodal_parts():
    assert estimate_text_tokens("") == 0
    assert estimate_text_tokens("abcd") == 1
    assert estimate_text_tokens("a" * 401) == 101
    messages = [
        {"role": "system", "content": "Be terse."},
        {"role": "user", "content": [
            {"type": "text", "text": "inspect this"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
        ]},
        {"role": "assistant", "content": None,
         "tool_calls": [{"id": "1", "function": {"name": "click", "arguments": "{\"x\":500}"}}]},
    ]
    estimated = estimate_messages_tokens(messages)
    assert estimated > 512  # image allowance dominates
    assert estimated >= 550


def test_openai_usage_normalisation_uses_estimates_only_when_missing():
    reported = normalise_openai_usage({
        "prompt_tokens": 120, "completion_tokens": 30,
        "prompt_tokens_details": {"cached_tokens": 100},
    })
    assert reported == {"input_tokens": 120, "output_tokens": 30, "cached_tokens": 100}
    fallback = normalise_openai_usage(None, messages=QUESTION, output_text="answer")
    assert fallback["input_tokens"] > 0
    assert fallback["output_tokens"] > 0
    assert fallback["cached_tokens"] == 0


def test_pricing_resolution_and_cost_use_model_override_then_provider():
    pricing = {
        "default": {"input_per_million": 1.0, "output_per_million": 2.0},
        "openai": {"input_per_million": 3.0, "output_per_million": 6.0},
        "openai/special": {"output_per_million": 10.0},
    }
    assert resolve_pricing(pricing, "openai") == {
        "input_per_million": 3.0, "output_per_million": 6.0}
    assert resolve_pricing(pricing, "openai", "special") == {
        "input_per_million": 3.0, "output_per_million": 10.0}
    assert cost_for(1_000_000, 100_000, pricing, "openai") == pytest.approx(3.6)
    assert cost_for(1_000_000, 1_000_000, {}, "bitllm") == 0.0


# ---- ledger ----
def test_ledger_tracks_per_provider_tokens_cost_and_windows():
    now = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
    ledger = UsageLedger(clock=lambda: now)
    ledger.record("openai", "model-a", input_tokens=100, output_tokens=50,
                  pricing={"openai": {"input_per_million": 2.0,
                                      "output_per_million": 4.0}}, now=now)
    ledger.record("openai", "model-a", input_tokens=10, output_tokens=5,
                  cost_usd=0.001, success=False,
                  now=now + timedelta(days=1))
    ledger.record("ollama", "local-uncensored", input_tokens=40, output_tokens=10,
                  now=now + timedelta(days=2))
    ledger.record_cache_hit("openai", "model-a", saved_input_tokens=20,
                            saved_output_tokens=8, now=now)

    today = ledger.totals(period="today", now=now)
    assert today["tokens"] == 150
    assert today["requests"] == 1
    assert today["cost_usd"] == pytest.approx(0.0004)

    # By the 3rd, the month includes all three providers: 150 + 15 + 50 tokens.
    month = ledger.totals(period="month", now=now + timedelta(days=2))
    assert month["tokens"] == 215
    assert month["requests"] == 3
    assert month["failures"] == 1
    assert month["cost_usd"] == pytest.approx(0.0014)

    summary = ledger.summary(now=now)
    assert summary["providers"]["openai"]["tokens"] == 165
    assert summary["providers"]["openai"]["cost_usd"] == pytest.approx(0.0014)
    assert summary["providers"]["openai"]["models"]["model-a"]["requests"] == 2
    assert summary["providers"]["ollama"]["cost_usd"] == 0.0
    assert summary["providers"]["openai"]["cache_hits"] == 1
    assert summary["providers"]["openai"]["cache_saved_tokens"] == 28

    # A new month starts from zero.
    next_month = now + timedelta(days=40)
    assert ledger.totals(period="month", now=next_month)["tokens"] == 0


def test_ledger_persists_atomically_and_prunes_old_days(tmp_path):
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger = UsageLedger(tmp_path, clock=lambda: now)
    ledger.record("openai", "model-a", input_tokens=100, output_tokens=25)
    reloaded = UsageLedger(tmp_path)
    assert reloaded.totals(period="all")["tokens"] == 125
    assert reloaded.totals(period="month", now=now)["tokens"] == 125

    # A corrupt ledger starts clean rather than blocking ZEUS startup.
    (tmp_path / "ai_usage.json").write_text("{broken", encoding="utf-8")
    corrupt = UsageLedger(tmp_path)
    assert corrupt.load_error
    assert corrupt.totals(period="all")["tokens"] == 0


def test_ledger_prunes_days_older_than_retention():
    base = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger = UsageLedger()
    ledger.record("openai", "m", input_tokens=10, now=base - timedelta(days=80))
    ledger.record("openai", "m", input_tokens=20, now=base)
    assert ledger.totals(period="all")["tokens"] == 30  # lifetime totals survive
    assert len(ledger._data["days"]) == 1  # old daily rows are pruned


# ---- preflight plans ----
def test_plan_refuses_when_daily_token_limit_is_reached():
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger = UsageLedger()
    ledger.record("openai", "m", input_tokens=400, output_tokens=100, now=now)
    limits = {"daily_tokens": 500, "default_output_tokens": 50}
    plan = ledger.plan("openai", "m", 20, 50, limits=limits, pricing={}, now=now)
    assert not plan.allowed
    assert plan.blocked_by == "daily_tokens"
    assert "daily token limit reached" in plan.reason


def test_plan_lowers_max_output_to_fit_remaining_tokens():
    ledger = UsageLedger()
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger.record("openai", "m", input_tokens=300, output_tokens=100, now=now)
    plan = ledger.plan("openai", "m", 50, 200,
                       limits={"daily_tokens": 500}, pricing={}, now=now)
    assert plan.allowed
    assert plan.max_output_tokens == 50  # 500 - 400 used - 50 input
    assert plan.projected_tokens == 100


def test_plan_refuses_when_prompt_alone_cannot_fit_or_spending_is_reached():
    ledger = UsageLedger()
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger.record("openai", "m", input_tokens=1000, output_tokens=1000,
                  pricing={"openai": {"input_per_million": 10.0,
                                      "output_per_million": 10.0}}, now=now)
    # Used so far: ~$0.02. A $0.05 daily cap leaves $0.03.
    limits = {"daily_cost_usd": 0.05, "default_output_tokens": 1000}
    capped = ledger.plan("openai", "m", 2_000, 1000, limits=limits,
                         pricing={"openai": {"input_per_million": 10.0,
                                             "output_per_million": 10.0}}, now=now)
    assert capped.allowed
    assert capped.max_output_tokens == 1000  # $0.02 in + $0.01 out fits under $0.03
    too_big = ledger.plan("openai", "m", 5_000, 1000, limits=limits,
                          pricing={"openai": {"input_per_million": 10.0,
                                              "output_per_million": 10.0}}, now=now)
    assert not too_big.allowed
    assert too_big.blocked_by == "daily_cost_usd"

    ledger.record("openai", "m", input_tokens=5000, output_tokens=1000,
                  pricing={"openai": {"input_per_million": 10.0,
                                      "output_per_million": 10.0}}, now=now)
    blocked = ledger.plan("openai", "m", 10, 10, limits=limits,
                          pricing={"openai": {"input_per_million": 10.0,
                                              "output_per_million": 10.0}}, now=now)
    assert not blocked.allowed
    assert "spending limit reached" in blocked.reason


def test_plan_provider_override_applies_only_to_that_provider():
    ledger = UsageLedger()
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    ledger.record("openai", "m", input_tokens=900, output_tokens=100, now=now)
    limits = {"daily_tokens": 5000,
              "providers": {"openai": {"daily_tokens": 1000}}}
    openai = ledger.plan("openai", "m", 10, 20, limits=limits, pricing={}, now=now)
    assert not openai.allowed
    ollama = ledger.plan("ollama", "m", 10, 20, limits=limits, pricing={}, now=now)
    assert ollama.allowed
    assert ollama.max_output_tokens == 20


# ---- AIClient integration ----
def test_budget_refusal_happens_before_any_provider_request(tmp_path, monkeypatch):
    client, _config = make_client(
        tmp_path,
        limits={"daily_tokens": 100, "default_output_tokens": 100})
    client.ledger.record("bitllm", PRIMARY, input_tokens=60, output_tokens=40)
    calls = capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "should not be called"}}]}))
    with pytest.raises(AIBudgetError) as excinfo:
        client.chat(QUESTION, PRIMARY)
    assert "daily token limit reached" in str(excinfo.value)
    assert calls == []
    # A budget stop is an operator limit, not an endpoint outage.
    assert client.status()["failures"] == 0
    assert client.status()["available"] is True


def test_limited_remaining_budget_lowers_request_max_tokens(tmp_path, monkeypatch):
    client, _config = make_client(
        tmp_path,
        limits={"daily_tokens": 400, "default_output_tokens": 200})
    input_estimate = estimate_messages_tokens(
        client._with_directive(QUESTION))
    client.ledger.record("bitllm", PRIMARY, input_tokens=150, output_tokens=50)
    calls = capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "ok"}}],
        "usage": {"prompt_tokens": input_estimate, "completion_tokens": 100}}))
    assert client.chat(QUESTION, PRIMARY) == "ok"
    body = json.loads(calls[0].data.decode("utf-8"))
    assert body["max_tokens"] == 400 - 200 - input_estimate
    # The provider-reported usage is what gets recorded.
    consumed = client.ledger.totals(period="today")
    assert consumed["input_tokens"] == 150 + input_estimate
    assert consumed["output_tokens"] == 50 + 100


def test_usage_is_recorded_per_provider_and_model_from_provider_response(tmp_path, monkeypatch):
    client, _config = make_client(tmp_path)
    capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "answer"}}],
        "usage": {"prompt_tokens": 321, "completion_tokens": 45},
    }), FakeResponse({
        "choices": [{"message": {"content": "other"}}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 5},
    }))
    assert client.chat([{"role": "user", "content": "first"}], PRIMARY) == "answer"
    assert client.chat([{"role": "user", "content": "second"}], PRIMARY) == "other"
    summary = client.usage_summary()
    assert summary["providers"]["bitllm"]["input_tokens"] == 371
    assert summary["providers"]["bitllm"]["output_tokens"] == 50
    assert summary["today"]["tokens"] == 421
    assert summary["today"]["cost_usd"] == 0.0
    assert summary["limits"]["daily_tokens"] == 0


def test_failed_and_streamed_requests_are_still_recorded(tmp_path, monkeypatch):
    client, _config = make_client(tmp_path)
    lines = [
        b'data: {"choices":[{"delta":{"content":"par"}}]}\n',
        b'data: {"choices":[{"delta":{"content":"tial"}}]}\n',
        b'data: [DONE]\n',
    ]
    capture(monkeypatch, FakeResponse(lines=lines))
    pieces = []
    # temperature above the cache threshold so a repeat really streams.
    assert client.chat([{"role": "user", "content": "stream"}], PRIMARY,
                       on_token=pieces.append, temperature=0.7) == "partial"
    assert pieces == ["par", "tial"]
    summary = client.usage_summary()["providers"]["bitllm"]
    assert summary["requests"] == 1
    assert summary["input_tokens"] > 0
    assert summary["output_tokens"] == estimate_text_tokens("partial")


def test_deterministic_streamed_answer_is_reused_without_another_request(tmp_path, monkeypatch):
    client, _config = make_client(tmp_path)
    lines = [
        b'data: {"choices":[{"delta":{"content":"cached"}}]}\n',
        b'data: [DONE]\n',
    ]
    calls = capture(monkeypatch, FakeResponse(lines=lines))
    pieces = []
    assert client.chat([{"role": "user", "content": "repeat me"}], PRIMARY,
                       on_token=pieces.append) == "cached"
    assert "".join(pieces) == "cached"
    assert len(calls) == 1
    pieces.clear()
    # A second identical deterministic query replays from cache: no request.
    assert client.chat([{"role": "user", "content": "repeat me"}], PRIMARY,
                       on_token=pieces.append) == "cached"
    assert "".join(pieces) == "cached"
    assert len(calls) == 1
    summary = client.usage_summary()["providers"]["bitllm"]
    assert summary["requests"] == 1
    assert summary["cache_hits"] == 1
    assert summary["cache_saved_tokens"] > 0


def test_cache_reuses_answer_after_spending_limit_is_reached(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    _unused, config = make_client(tmp_path)
    config.set("ai.provider", "openai", save=False)
    config.set("ai.external_base_url", "https://ext.example.test/v1", save=False)
    config.set("ai.external_model", "external-uncensored", save=False)
    config.set("ai.limits.daily_cost_usd", 1.0, save=False)
    config.set("ai.limits.default_output_tokens", 100, save=False)
    config.set("ai.pricing.openai", {"input_per_million": 1.0,
                                     "output_per_million": 1.0}, save=False)
    client = AIClient(config)
    calls = capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "saved answer"}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 10},
    }))
    messages = [{"role": "user", "content": "same question"}]
    assert client.chat(messages, "external-uncensored") == "saved answer"
    assert len(calls) == 1
    # Simulate the daily cap being reached after the first answer
    # (record() prices from the client's configured pricing table).
    client.ledger.record("openai", "external-uncensored", input_tokens=2_000_000,
                         pricing={"openai": {"input_per_million": 1.0,
                                             "output_per_million": 1.0}})
    with pytest.raises(AIBudgetError):
        client.chat([{"role": "user", "content": "new question"}], "external-uncensored")
    assert len(calls) == 1
    # The previously cached deterministic answer is still served, at no cost.
    assert client.chat(messages, "external-uncensored") == "saved answer"
    assert len(calls) == 1
    assert client.usage_summary()["providers"]["openai"]["cache_hits"] == 1


def test_fallback_model_is_budget_checked_before_being_tried(tmp_path, monkeypatch):
    client, _config = make_client(
        tmp_path,
        fallback_models="qwen3.8-27b-uncensored",
        limits={"daily_tokens": 320, "default_output_tokens": 200})
    tried = []

    def complete(messages, model, temperature, on_token=None, cancel=None):
        tried.append(model)
        if model == PRIMARY:
            raise AIError("model refused: content filter")
        return "never"

    # Only the fallback gets a smaller carve-out; the fallback plan must be
    # consulted after the first model fails.
    plans = []
    original_plan = client._budget_plan

    def recording_plan(messages, model):
        plan = original_plan(messages, model)
        plans.append((model, plan.allowed, plan.max_output_tokens))
        return plan

    monkeypatch.setattr(client, "_budget_plan", recording_plan)
    client.ledger.record("bitllm", PRIMARY, input_tokens=100, output_tokens=0)
    monkeypatch.setattr(client, "_complete", complete)
    # With the global 1000 token cap and ~50 input tokens, fallback still fits;
    # verify it received a smaller ceiling based on remaining budget.
    assert client.chat(QUESTION, PRIMARY, temperature=0.9) == "never"
    assert [p[0] for p in plans[:2]] == [PRIMARY, "qwen3.8-27b-uncensored"]
    assert plans[1][2] < 200


def test_budget_stop_after_one_request_leaves_client_healthy(tmp_path, monkeypatch):
    client, _config = make_client(
        tmp_path,
        limits={"daily_tokens": 500, "default_output_tokens": 100})
    calls = capture(monkeypatch, FakeResponse({
        "choices": [{"message": {"content": "first"}}],
        "usage": {"prompt_tokens": 300, "completion_tokens": 300},
    }))
    assert client.chat([{"role": "user", "content": "one"}], PRIMARY) == "first"
    assert len(calls) == 1
    with pytest.raises(AIBudgetError):
        client.chat([{"role": "user", "content": "two"}], PRIMARY)
    assert len(calls) == 1
    assert client.status()["failures"] == 0


def test_budget_gate_is_thread_safe(tmp_path, monkeypatch):
    client, _config = make_client(
        tmp_path,
        limits={"daily_tokens": 300, "default_output_tokens": 50})
    client.ledger.record("bitllm", PRIMARY, input_tokens=300)
    calls = capture(monkeypatch)
    outcomes = []

    def worker():
        try:
            client.chat([{"role": "user", "content": f"q{threading.get_ident()}"}],
                        PRIMARY, temperature=0.8)
            outcomes.append("answered")
        except AIBudgetError:
            outcomes.append("budget")

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert outcomes == ["budget"] * 6
    assert calls == []


def test_config_validation_clamps_limits_pricing_and_cache_ttl(tmp_path):
    config = Config(tmp_path / "data")
    config.data["ai"].update({
        "limits": {"daily_tokens": -5, "monthly_cost_usd": "NaN",
                   "default_output_tokens": 0,
                   "providers": {"openai": {"daily_tokens": "bad"},
                                 "not-a-provider": {"daily_tokens": 1}}},
        "pricing": {"openai": {"input_per_million": -2, "output_per_million": "x"},
                    "default": {"input_per_million": 1}},
        "cache_ttl_s": 99999,
        "context_budget": 10,
    })
    config.validate()
    assert config.get("ai.limits.daily_tokens") == 0
    assert config.get("ai.limits.monthly_cost_usd") == 0.0
    assert config.get("ai.limits.default_output_tokens") == 1024
    assert config.get("ai.limits.providers.openai.daily_tokens") == 0
    assert "not-a-provider" not in config.get("ai.limits.providers")
    assert config.get("ai.pricing.openai") == {
        "input_per_million": 0.0, "output_per_million": 0.0}
    assert config.get("ai.cache_ttl_s") == 3600.0
    assert config.get("ai.context_budget") == 1000


def test_build_context_omits_model_metadata_and_keeps_budget():
    context = build_context(
        project={"name": "Test", "scope_mode": "allowlist", "allow": ["a.test"],
                 "deny": []},
        target="a.test",
        findings=[{"severity": "high", "title": "SQLi", "asset": "a.test",
                   "confidence": 0.9}],
        plan="step 1\nstep 1\nstep 2", execution_tail="line\nline",
        model="secret-model-name", budget=2000, mission_text="MISSION · active")
    assert "secret-model-name" not in context
    assert "Selected model" not in context
    assert "MISSION · active" in context
    assert context.count("step 1") == 1
    assert len(context) <= 2000
