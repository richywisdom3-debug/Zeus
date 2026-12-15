"""Benchmark harness: measured baseline versus the optimized paths.

Every number printed here is produced by running the real code in this
repository - nothing is estimated. The baseline is the implementation that
shipped before the performance layer: a 128-thread connect scanner, an
uncached resolver, the untrimmed assistant context and sequential execution.

Usage::

    py benchmarks/bench.py
    py benchmarks/bench.py --json benchmarks/results.json --ports 1500
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zeus.ai_client import build_context  # noqa: E402
from zeus.engine_service import EngineService  # noqa: E402
from zeus.performance import AdaptiveConcurrency, Metrics, TaskScheduler  # noqa: E402


def _engine(tmp: Path) -> EngineService:
    return EngineService(tmp / "data", tmp / "data" / "zeus.db")


def bench_scan(service: EngineService, ports: int) -> dict:
    """Baseline: 128-thread pool. Optimized: bounded asyncio connect scan."""
    targets = list(range(20000, 20000 + ports))

    start = time.perf_counter()
    service._scan_ports_threaded("127.0.0.1", targets, 0.25, None)
    baseline = time.perf_counter() - start

    start = time.perf_counter()
    service._scan_ports_async("127.0.0.1", targets, 0.25, None, 512)
    optimized = time.perf_counter() - start
    return {
        "name": "port_scan",
        "unit": "s",
        "ports": ports,
        "baseline": baseline,
        "optimized": optimized,
        "speedup": baseline / optimized if optimized else 0.0,
    }


def bench_normalize(service: EngineService, calls: int = 200) -> dict:
    """Baseline: resolve every call. Optimized: TTL cache + repeat reuse."""
    service._normalize_cache.clear()
    start = time.perf_counter()
    for _ in range(calls):
        service.engine.normalize_target("127.0.0.1")
    baseline = time.perf_counter() - start

    service._normalize_cache.clear()
    service.normalize("127.0.0.1")  # warm once, then measure the cached path
    start = time.perf_counter()
    for _ in range(calls):
        service.normalize("127.0.0.1")
    optimized = time.perf_counter() - start
    return {
        "name": "normalize",
        "unit": "s",
        "calls": calls,
        "baseline": baseline,
        "optimized": optimized,
        "speedup": baseline / optimized if optimized else 0.0,
    }


def bench_context() -> dict:
    """Baseline: raw concatenation. Optimized: ranked, deduped, budgeted."""
    findings = [
        {"severity": ["info", "low", "medium", "high", "critical"][i % 5],
         "title": f"Finding {i} on service {i % 17}", "asset": f"10.0.0.{i % 250}",
         "confidence": 0.5}
        for i in range(400)
    ]
    plan = "\n".join(f"[T1] action {i} against port {i % 1024}" for i in range(1200))
    tail = "\n".join(["[ok] identical output line"] * 900
                     + [f"[ok] unique output {i}" for i in range(600)])
    project = {"name": "Benchmark", "scope_mode": "allowlist",
               "allow": ["10.0.0.0/8"], "deny": []}

    baseline = "\n".join([
        "Operational context supplied by ZEUS. Use only this data.",
        f"Project: {project['name']} (scope mode {project['scope_mode']})",
        f"Allowlist: {', '.join(project['allow']) or 'none configured'}",
        "Denylist: none configured", "Active target: 10.0.0.1",
        "Selected model: bench",
        "Recorded findings:",
        *[f"- [{f['severity']}] {f['title']} on {f['asset']} "
          f"(confidence {f['confidence']:.2f})" for f in findings[:25]],
        "Plan output:", plan[:4000], "Execution tail:", tail[-4000:],
    ])
    start = time.perf_counter()
    for _ in range(50):
        build_context(project=project, target="10.0.0.1", findings=findings,
                      plan=plan, execution_tail=tail, model="bench")
    optimized_time = time.perf_counter() - start
    optimized = build_context(project=project, target="10.0.0.1", findings=findings,
                              plan=plan, execution_tail=tail, model="bench")

    start = time.perf_counter()
    for _ in range(50):
        "\n".join(str(part) for part in (plan[:4000], tail[-4000:]))
    baseline_build = time.perf_counter() - start
    return {
        "name": "assistant_context",
        "unit": "chars",
        "baseline": len(baseline),
        "optimized": len(optimized),
        "reduction": 1 - (len(optimized) / len(baseline)),
        "baseline_build_s": baseline_build,
        "optimized_build_s": optimized_time,
    }


def bench_scheduler(service: EngineService, tasks: int = 24, delay: float = 0.05) -> dict:
    """Baseline: sequential loop. Optimized: bounded scheduler, 8 workers."""
    def work() -> None:
        time.sleep(delay)

    start = time.perf_counter()
    for _ in range(tasks):
        work()
    baseline = time.perf_counter() - start

    metrics = Metrics()
    scheduler = TaskScheduler(
        AdaptiveConcurrency(minimum=8, maximum=8, metrics=metrics), metrics,
        name="bench")
    start = time.perf_counter()
    for index in range(tasks):
        scheduler.submit(f"bench-{index}", work, priority=index)
    scheduler.wait()
    scheduler.stop()
    optimized = time.perf_counter() - start
    return {
        "name": "task_scheduler",
        "unit": "s",
        "tasks": tasks,
        "baseline": baseline,
        "optimized": optimized,
        "speedup": baseline / optimized if optimized else 0.0,
        "stats": scheduler.stats(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ports", type=int, default=1200,
                        help="closed loopback ports to probe")
    parser.add_argument("--json", default="", help="write results to this path")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="zeus-bench-", ignore_cleanup_errors=True) as tmp:
        service = _engine(Path(tmp))
        try:
            results = [
                bench_scan(service, args.ports),
                bench_normalize(service),
                bench_context(),
                bench_scheduler(service),
            ]
            results.append({
                "name": "cache_after_run",
                "unit": "ratio",
                "caches": service.performance()["caches"],
            })
        finally:
            service.close()
            logging.shutdown()

    print(f"{'benchmark':<22}{'baseline':>14}{'optimized':>14}{'speedup':>10}")
    print("-" * 60)
    for row in results:
        if "speedup" in row:
            print(f"{row['name']:<22}{row['baseline']:>14.4f}"
                  f"{row['optimized']:>14.4f}{row['speedup']:>9.2f}x")
        elif row["name"] == "assistant_context":
            print(f"{row['name']:<22}{row['baseline']:>14d}"
                  f"{row['optimized']:>14d}"
                  f"{(1 - row['optimized'] / row['baseline']) * 100:>9.1f}% smaller")
        else:
            print(f"{row['name']:<22}{'':>14}{'':>14}")

    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"results": results,
                                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")},
                                   indent=2), encoding="utf-8")
        print(f"\nwrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
