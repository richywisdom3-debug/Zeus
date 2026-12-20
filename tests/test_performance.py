"""Performance layer: cache semantics, scheduling, metrics, concurrency bounds."""
from __future__ import annotations

import threading
import time

import pytest

from zeus.cache import TTLCache, is_cacheable, key_for
from zeus.performance import (
    AdaptiveConcurrency, Metrics, TaskScheduler, Timer,
)


def test_ttl_cache_hits_and_expiry():
    cache = TTLCache(maxsize=4, ttl=0.05)
    cache.set("a", 1)
    assert cache.get("a") == 1
    assert cache.get("missing") is None
    time.sleep(0.08)
    assert cache.get("a") is None
    stats = cache.stats()
    assert stats["entries"] == 0
    assert stats["hits"] == 1


def test_ttl_cache_refuses_sensitive_keys():
    cache = TTLCache()
    assert is_cacheable("normalize:10.0.0.1")
    assert not is_cacheable("api_key:abc")
    with pytest.raises(ValueError):
        cache.set("password:hunter2", "x")


def test_single_flight_computes_once():
    cache = TTLCache(maxsize=8, ttl=5)
    calls = {"n": 0}

    def compute():
        calls["n"] += 1
        time.sleep(0.15)
        return "value"

    results: list[str] = []
    threads = [threading.Thread(target=lambda: results.append(
        cache.get_or_compute("k", compute))) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert calls["n"] == 1
    assert results == ["value"] * 6


def test_single_flight_propagates_failure_to_joiners():
    cache = TTLCache(maxsize=8, ttl=5)
    cache.inflight_wait = 5
    started = threading.Event()

    def failing():
        started.set()
        time.sleep(0.1)
        raise RuntimeError("provider down")

    first: list[BaseException] = []

    def owner():
        try:
            cache.get_or_compute("k", failing)
        except BaseException as exc:
            first.append(exc)

    thread = threading.Thread(target=owner)
    thread.start()
    assert started.wait(2)
    with pytest.raises(RuntimeError, match="provider down"):
        cache.get_or_compute("k", lambda: "should not run")
    thread.join()
    assert len(first) == 1
    assert cache.stats()["inflight"] == 0


def test_lru_eviction_is_bounded():
    cache = TTLCache(maxsize=2, ttl=5)
    for index in range(4):
        cache.set(f"k{index}", index)
    assert cache.stats()["entries"] == 2
    assert cache.get("k0") is None
    assert cache.get("k3") == 3


def test_scheduler_runs_parallel_and_reports_metrics():
    metrics = Metrics()
    scheduler = TaskScheduler(
        AdaptiveConcurrency(minimum=4, maximum=4, metrics=metrics), metrics)
    start = time.perf_counter()
    for index in range(8):
        scheduler.submit(f"job-{index}", lambda: time.sleep(0.1), priority=index)
    assert scheduler.wait(5.0)
    elapsed = time.perf_counter() - start
    scheduler.stop()
    assert elapsed < 0.6, elapsed
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["task_completed"] == 8.0
    assert snapshot["tasks_per_second"] > 0


def test_scheduler_refuses_duplicate_keys():
    metrics = Metrics()
    scheduler = TaskScheduler(
        AdaptiveConcurrency(minimum=2, maximum=2, metrics=metrics), metrics)
    calls: list[int] = []
    assert scheduler.submit("same", lambda: calls.append(1)) is True
    assert scheduler.submit("same", lambda: calls.append(2)) is False
    scheduler.wait(5.0)
    scheduler.stop()
    assert calls == [1]
    assert metrics.counter("task_deduplicated") == 1.0


def test_scheduler_skips_when_dependency_fails():
    results: dict[str, tuple[str, str]] = {}
    scheduler = TaskScheduler(
        AdaptiveConcurrency(minimum=2, maximum=2),
        on_result=lambda key, status, _result, error: results.update(
            {key: (status, error)}))

    def boom():
        raise RuntimeError("no")

    scheduler.submit("a", boom, priority=0)
    scheduler.submit("b", lambda: "unused", priority=1, deps=("a",))
    assert scheduler.wait(5.0)
    scheduler.stop()
    assert results["a"][0] == "failed"
    assert results["b"][0] == "skipped"


def test_scheduler_respects_priority_order():
    order: list[str] = []
    scheduler = TaskScheduler(
        AdaptiveConcurrency(minimum=1, maximum=1),
        on_result=lambda key, *_rest: order.append(key))
    for key, priority in (("low", 9), ("high", 1), ("mid", 5)):
        scheduler.submit(key, lambda k=key: k, priority=priority)
    assert scheduler.wait(5.0)
    scheduler.stop()
    assert order == ["high", "mid", "low"]


def test_adaptive_concurrency_stays_between_bounds():
    class Sample:
        cpu_percent = 99.0
        mem_fraction = 0.99

    limiter = AdaptiveConcurrency(minimum=2, maximum=16)
    for _ in range(6):
        value = limiter.capacity(Sample())
        assert 2 <= value <= 16
    assert limiter.current >= 2

    class Idle:
        cpu_percent = 1.0
        mem_fraction = 0.1

    for _ in range(30):
        limiter.capacity(Idle())
    assert limiter.current <= 16


def test_timer_records_latency():
    metrics = Metrics()
    with Timer(metrics, "work"):
        time.sleep(0.02)
    timings = metrics.snapshot()["timings"]["work"]
    assert timings["count"] == 1
    assert timings["avg"] >= 0.015


def test_key_for_is_stable_and_order_independent():
    assert key_for("a", 1) == key_for("a", 1)
    assert key_for("a", 1) != key_for("a", 2)
