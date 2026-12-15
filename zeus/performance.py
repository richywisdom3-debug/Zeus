"""Execution performance layer.

Everything here is measurable: bounded worker pools, adaptive concurrency,
dependency-aware scheduling, streaming completion callbacks and a metrics
registry that the UI and the benchmark harness both read.

Design constraints:
* no unbounded thread creation - every pool has a hard ceiling;
* concurrency adapts to measured CPU / memory pressure, never to hope;
* duplicate work is refused by key, so a repeated request joins the in-flight
  task instead of launching a second one;
* gating stays outside this module: the scheduler executes work that has
  already been authorised.
"""
from __future__ import annotations

import heapq
import itertools
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

# ---------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------


class Metrics:
    """Thread-safe counters and latency samples with derived rates."""

    def __init__(self, window: int = 512):
        self._lock = threading.Lock()
        self._counters: dict[str, float] = {}
        self._latencies: dict[str, deque[float]] = {}
        self._window = window
        self._started = time.monotonic()

    def inc(self, name: str, amount: float = 1.0) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0.0) + amount

    def observe(self, name: str, seconds: float) -> None:
        with self._lock:
            bucket = self._latencies.setdefault(name, deque(maxlen=self._window))
            bucket.append(max(0.0, float(seconds)))

    def counter(self, name: str) -> float:
        with self._lock:
            return self._counters.get(name, 0.0)

    def timings(self, name: str) -> list[float]:
        with self._lock:
            return list(self._latencies.get(name, ()))

    def _stats(self, samples: list[float]) -> dict[str, float]:
        if not samples:
            return {"count": 0, "avg": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
        ordered = sorted(samples)
        count = len(ordered)
        pick = lambda q: ordered[min(count - 1, int(q * (count - 1)))]
        return {
            "count": count,
            "avg": sum(ordered) / count,
            "p50": pick(0.5),
            "p95": pick(0.95),
            "max": ordered[-1],
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            latencies = {name: list(values) for name, values in self._latencies.items()}
        elapsed = max(1e-6, time.monotonic() - self._started)
        timings = {name: self._stats(values) for name, values in latencies.items()}
        hits = counters.get("cache_hit", 0.0)
        misses = counters.get("cache_miss", 0.0)
        total = hits + misses
        completed = counters.get("task_completed", 0.0)
        failed = counters.get("task_failed", 0.0)
        return {
            "uptime": elapsed,
            "counters": counters,
            "timings": timings,
            "tasks_per_second": round(completed / elapsed, 3),
            "failure_rate": round(failed / max(1.0, completed + failed), 4),
            "cache_hit_rate": round(hits / total, 4) if total else 0.0,
            "retries": int(counters.get("retry", 0.0)),
            "deduplicated": int(counters.get("task_deduplicated", 0.0)),
        }


# ---------------------------------------------------------------------------
# adaptive concurrency
# ---------------------------------------------------------------------------


class AdaptiveConcurrency:
    """Derive a worker ceiling from measured pressure, not a fixed guess."""

    def __init__(self, minimum: int = 2, maximum: int = 16,
                 cpu_ceiling: float = 85.0, memory_ceiling: float = 88.0,
                 metrics: Metrics | None = None):
        self.minimum = max(1, minimum)
        self.maximum = max(self.minimum, maximum)
        self.cpu_ceiling = cpu_ceiling
        self.memory_ceiling = memory_ceiling
        self.metrics = metrics
        cores = os.cpu_count() or 4
        self._current = min(self.maximum, max(self.minimum, cores * 2))
        self._lock = threading.Lock()

    def capacity(self, sample: Any = None) -> int:
        """Return the worker count for the next dispatch window."""
        cpu = getattr(sample, "cpu_percent", None)
        mem = getattr(sample, "mem_fraction", None)
        if cpu is None:
            try:
                import psutil
                cpu = psutil.cpu_percent(interval=None)
                mem = psutil.virtual_memory().percent / 100.0
            except Exception:
                cpu, mem = None, None
        with self._lock:
            target = self._current
            if cpu is not None and cpu >= self.cpu_ceiling:
                target = max(self.minimum, target // 2)
            elif cpu is not None and cpu <= self.cpu_ceiling * 0.6:
                target = min(self.maximum, target + 1)
            if mem is not None and mem >= self.memory_ceiling:
                target = max(self.minimum, target // 2)
            # smooth: never jump by more than one step per sample
            if target > self._current:
                self._current = min(target, self._current + 1)
            else:
                self._current = target
            if self.metrics:
                self.metrics.inc("concurrency_samples")
            return self._current

    def set_maximum(self, value: int) -> None:
        with self._lock:
            self.maximum = max(self.minimum, int(value))
            self._current = min(self._current, self.maximum)

    @property
    def current(self) -> int:
        with self._lock:
            return self._current


# ---------------------------------------------------------------------------
# scheduler
# ---------------------------------------------------------------------------


@dataclass(order=True)
class _Job:
    priority: int
    sequence: int
    key: str = field(compare=False)
    fn: Callable[[], Any] = field(compare=False, default=lambda: None)
    deps: tuple[str, ...] = field(compare=False, default=())
    submitted: float = field(compare=False, default_factory=time.monotonic)


class TaskScheduler:
    """Priority + dependency aware bounded scheduler with streaming results.

    ``on_result`` is invoked from a worker thread; callers marshal to the GUI
    thread themselves (the workspace uses ``Bridge`` signals for that).
    """

    def __init__(self, concurrency: AdaptiveConcurrency | None = None,
                 metrics: Metrics | None = None,
                 on_result: Callable[[str, str, Any, str], None] | None = None,
                 name: str = "zeus-scheduler", dispatch_delay: float = 0.008):
        self.concurrency = concurrency or AdaptiveConcurrency()
        self.metrics = metrics or Metrics()
        self.on_result = on_result
        self.name = name
        self.dispatch_delay = max(0.0, float(dispatch_delay))
        self._lock = threading.RLock()
        self._queue: list[_Job] = []
        self._seq = itertools.count()
        self._known: set[str] = set()
        self._done: set[str] = set()
        self._failed: set[str] = set()
        self._running: dict[str, threading.Thread] = {}
        self._stop = threading.Event()
        self._idle = threading.Condition(self._lock)
        self._results: deque[tuple[str, str, Any, str]] = deque(maxlen=1000)
        self._pump_scheduled = False

    # ---- submission ----
    def submit(self, key: str, fn: Callable[[], Any], priority: int = 5,
               deps: Iterable[str] = ()) -> bool:
        """Queue ``key`` unless it is already known. Returns True if queued."""
        with self._lock:
            if key in self._known:
                self.metrics.inc("task_deduplicated")
                return False
            self._known.add(key)
            heapq.heappush(self._queue, _Job(int(priority), next(self._seq), key,
                                             fn, tuple(deps)))
            self.metrics.inc("task_submitted")
            self._schedule_pump()
            return True

    def _schedule_pump(self) -> None:
        """Coalesce a burst of submissions so priority order is honoured."""
        if self._pump_scheduled:
            return
        self._pump_scheduled = True
        if self.dispatch_delay <= 0:
            self._pump_scheduled = False
            self._pump()
            return
        timer = threading.Timer(self.dispatch_delay, self._delayed_pump)
        timer.daemon = True
        timer.start()

    def _delayed_pump(self) -> None:
        with self._lock:
            self._pump_scheduled = False
        self._pump()

    def _ready(self, job: _Job) -> bool:
        return all(dep in self._done or dep in self._failed for dep in job.deps)

    def _pump(self) -> None:
        """Dispatch ready jobs while capacity remains."""
        with self._lock:
            while self._queue and not self._stop.is_set():
                capacity = self.concurrency.capacity()
                if len(self._running) >= capacity:
                    return
                # find the highest-priority ready job without dropping blocked ones
                chosen = None
                for index, job in enumerate(self._queue):
                    if self._ready(job):
                        chosen = index
                        break
                if chosen is None:
                    return
                job = self._queue.pop(chosen)
                heapq.heapify(self._queue)
                if any(dep in self._failed for dep in job.deps):
                    self._finish(job.key, "skipped", None, "dependency failed")
                    continue
                thread = threading.Thread(target=self._execute, args=(job,),
                                          name=f"{self.name}-{job.key[:16]}", daemon=True)
                self._running[job.key] = thread
                thread.start()

    def _execute(self, job: _Job) -> None:
        started = time.monotonic()
        self.metrics.inc("task_started")
        status, result, error = "ok", None, ""
        try:
            result = job.fn()
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            status, error = "failed", str(exc)
        latency = time.monotonic() - started
        self.metrics.observe("task", latency)
        self.metrics.inc("task_completed" if status == "ok" else "task_failed")
        with self._lock:
            self._running.pop(job.key, None)
        self._finish(job.key, status, result, error)
        try:
            self._pump()
        except Exception:
            pass

    def _finish(self, key: str, status: str, result: Any, error: str) -> None:
        with self._lock:
            self._done.add(key)
            if status in ("failed", "skipped"):
                self._failed.add(key)
            self._results.append((key, status, result, error))
            self._idle.notify_all()
        if self.on_result is not None:
            try:
                self.on_result(key, status, result, error)
            except Exception:
                pass

    # ---- lifecycle ----
    def pending(self) -> int:
        with self._lock:
            return len(self._queue) + len(self._running)

    def busy(self) -> bool:
        return self.pending() > 0

    def wait(self, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._lock:
            while self._queue or self._running:
                if self._stop.is_set():
                    return False
                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                if remaining is not None and remaining <= 0:
                    return False
                self._idle.wait(remaining if remaining is not None else 0.1)
        return True

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        with self._lock:
            self._queue.clear()
            threads = list(self._running.values())
            self._idle.notify_all()
        for thread in threads:
            thread.join(timeout)

    def drain_results(self) -> list[tuple[str, str, Any, str]]:
        with self._lock:
            items = list(self._results)
            self._results.clear()
        return items

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "queued": len(self._queue),
                "running": len(self._running),
                "done": len(self._done),
                "failed": len(self._failed),
                "capacity": self.concurrency.current,
            }


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class Timer:
    """Context manager recording elapsed seconds into a Metrics instance."""

    def __init__(self, metrics: Metrics | None, name: str):
        self.metrics = metrics
        self.name = name
        self.elapsed = 0.0

    def __enter__(self) -> "Timer":
        self._start = time.perf_counter()
        return self

    def __exit__(self, *exc_info) -> None:
        self.elapsed = time.perf_counter() - self._start
        if self.metrics is not None:
            self.metrics.observe(self.name, self.elapsed)


def bounded_pool(size: int, name: str = "zeus-pool"):
    """ThreadPoolExecutor with a validated, non-zero ceiling."""
    from concurrent.futures import ThreadPoolExecutor
    return ThreadPoolExecutor(max_workers=max(1, int(size)), thread_name_prefix=name)
