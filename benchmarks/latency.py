"""High-resolution latency benchmark for ZEUS local ops, network paths and model.

Every number is measured on the current machine with ``time.perf_counter_ns``
(monotonic, nanoseconds). Warm-up runs before measurement; every sample is
reported (min/median/p95/p99/max, sample count), no outliers are trimmed.
Percentiles are nearest-rank: ``sorted[ceil(p/100 * n) - 1]``.

Sub-2 ms is reported separately for each metric. It is a measurement target for
suitable local operations, never a claim about model inference or full tasks.

Usage::

    python benchmarks/latency.py --json benchmarks/latency.json
    python benchmarks/latency.py --no-model      # skip live model inference
    python benchmarks/latency.py --ping-host 1.1.1.1
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("ZEUS_NO_INTRO", "1")


def _ms(ns: float) -> float:
    return round(ns / 1_000_000.0, 4)


def _percentile(ordered: list[int], p: float) -> float:
    index = max(0, min(len(ordered) - 1, math.ceil(p / 100.0 * len(ordered)) - 1))
    return ordered[index]


def summarize(samples_ns: list[int]) -> dict:
    ordered = sorted(samples_ns)
    n = len(ordered)
    return {
        "samples": n,
        "min_ms": _ms(ordered[0]),
        "median_ms": _ms(statistics.median(ordered)),
        "p95_ms": _ms(_percentile(ordered, 95)),
        "p99_ms": _ms(_percentile(ordered, 99)),
        "max_ms": _ms(ordered[-1]),
        "mean_ms": _ms(statistics.mean(ordered)),
        "median_under_2ms": statistics.median(ordered) < 2_000_000,
        "p95_under_2ms": _percentile(ordered, 95) < 2_000_000,
    }


def measure(name: str, category: str, fn, *, warmup: int, samples: int,
            notes: str = "") -> dict:
    for _ in range(warmup):
        fn()
    timings: list[int] = []
    for _ in range(samples):
        started = time.perf_counter_ns()
        fn()
        timings.append(time.perf_counter_ns() - started)
    row = {"name": name, "category": category, "notes": notes, **summarize(timings)}
    print(f"{name:<34}{row['median_ms']:>10.4f} ms  p95={row['p95_ms']:>8.4f}  "
          f"p99={row['p99_ms']:>8.4f}  n={row['samples']:<6} "
          f"sub2ms={'yes' if row['median_under_2ms'] else 'no'}")
    return row


# ----------------------------------------------------------------- local ops
# ------------------------------------------------------- v10 local hot paths
def v10_measurements(ctx, project_id: str, client) -> list[dict]:
    """Local hot paths added in v10: asset/anchor/coverage, campaigns and traffic.

    Operations that commit to SQLite are labelled ``durable-sqlite`` and are
    reported exactly as they measure. WAL plus ``synchronous=NORMAL`` keeps them
    fast, but they are never folded into a sub-2 ms claim unless the samples are.
    """
    from zeus.dual_graph import AssetGraph, DualGraph
    from zeus.planner_loop import CampaignManager
    from zeus.security import ExecutionScope
    from zeus.traffic import TrafficStore

    assets = AssetGraph(ctx.db, project_id)
    for index in range(200):
        assets.upsert("endpoint", f"https://lab.example.test/item{index}")
    anchor_asset = assets.upsert("endpoint", "https://lab.example.test/anchor")
    graph = DualGraph(ctx.db, project_id, "cmp-latency")
    intent = graph.upsert_exploration("intent", "latency-intent", title="Benchmark")
    graph.anchor(intent["id"], anchor_asset["id"])
    traffic = TrafficStore(ctx.db, project_id)
    recorded = traffic.record("GET", "https://lab.example.test/latency", status=200)
    scope = ExecutionScope(ctx.db, ctx.approvals)
    campaigns = CampaignManager(
        ctx.db, scope, project_id,
        sender=lambda url, timeout, limit: {"url": url, "status": 200,
                                            "headers": {}, "body_bytes": b""})
    # An allowlisted target keeps the campaign in ``pending``: goals may only be
    # enqueued before a run starts, and the benchmark measures enqueue itself.
    campaign = campaigns.create("Benchmark campaign", "https://10.10.4.4/one",
                                budget_seconds=30)
    counter = {"n": 0}

    def unique(prefix="endpoint"):
        counter["n"] += 1
        return f"https://lab.example.test/{prefix}{counter['n']}"

    return [
        measure("asset_upsert_new", "durable-sqlite",
                lambda: assets.upsert("endpoint", unique()), warmup=20, samples=200,
                notes="insert + inferred parent edges, WAL commit"),
        measure("asset_lookup_indexed", "durable-sqlite",
                lambda: assets.find("endpoint", "https://lab.example.test/item7"),
                warmup=50, samples=500, notes="unique(project,kind,key) lookup"),
        measure("anchor_link", "durable-sqlite",
                lambda: graph.anchor(intent["id"], anchor_asset["id"]),
                warmup=20, samples=200, notes="idempotent coverage-anchor upsert"),
        measure("anchor_reverse_lookup", "durable-sqlite",
                lambda: graph.anchors_for_asset(anchor_asset["id"]),
                warmup=50, samples=500),
        measure("coverage_query_indexed", "durable-sqlite",
                lambda: graph.coverage(project_id=project_id), warmup=10, samples=100,
                notes="repeat refresh: validated coverage cache (three index counts) "
                      "plus bounded 200-asset page; a cold scan is not claimed here"),
        measure("traffic_metadata_insert", "durable-sqlite",
                lambda: traffic.record("GET", unique("traffic"), status=200),
                warmup=20, samples=200, notes="evidence row insert, empty bodies"),
        measure("traffic_metadata_fetch", "durable-sqlite",
                lambda: traffic.get(recorded["id"]), warmup=50, samples=500),
        measure("intent_enqueue", "durable-sqlite",
                lambda: campaigns.add_goal(campaign["id"], "follow-up", unique("intent")),
                warmup=5, samples=50,
                notes="durable intent + exploration node + planner event"),
        measure("api_auth_and_dispatch", "internal-call",
                lambda: client.call("secrets.catalogue", "list"), warmup=50, samples=500,
                notes="capability dispatch through the API boundary (no telemetry sampling)"),
    ]


def local_measurements() -> list[dict]:
    from PySide6.QtWidgets import QApplication

    from zeus.app import build_context
    from zeus.api_backend import build_backend
    from zeus.cache import TTLCache, is_cacheable, key_for
    from zeus.specialized_agents import AGENT_KEYS

    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory(prefix="zeus-latency-", ignore_cleanup_errors=True) as tmp:
        os.environ["ZEUS_DATA_DIR"] = tmp
        ctx, _controller = build_context(app)
        try:
            manager = ctx.specialized
            cache = TTLCache(maxsize=64, ttl=300.0)
            cache.set("k", {"value": 1})

            project = ctx.db.create_project("Latency")
            ctx.db.update_scope(project["id"], ["10.10.0.0/16"], ["10.10.9.9"])
            project_id = project["id"]

            client = build_backend(ctx)
            results = [
                measure("cache_get_hit", "in-memory", lambda: cache.get("k"),
                        warmup=200, samples=5000,
                        notes="TTLCache hit path; dict + lock"),
                measure("cache_get_or_compute_hit", "in-memory",
                        lambda: cache.get_or_compute("k", lambda: {"value": 2}),
                        warmup=200, samples=3000),
                measure("cache_key_for", "in-memory",
                        lambda: key_for("normalize", "10.10.0.5"), warmup=500,
                        samples=5000),
                measure("cache_is_cacheable", "in-memory",
                        lambda: is_cacheable("normalize:10.10.0.5"), warmup=500,
                        samples=5000),
                measure("approval_evaluate_t0", "internal-call",
                        lambda: ctx.approvals.evaluate(
                            project_id, "10.10.4.4", "T0",
                            ips=["10.10.4.4"], action="bench"),
                        warmup=20, samples=300,
                        notes="in-memory decision matrix; no persistence"),
                measure("agent_resolve_alias", "internal-call",
                        lambda: manager.resolve("crypto"),
                        warmup=200, samples=5000),
                measure("agent_describe", "internal-call",
                        lambda: manager.describe("cryptography"),
                        warmup=100, samples=2000),
                measure("agent_route", "internal-call",
                        lambda: manager.route("scan ports and analyse cve hash"),
                        warmup=100, samples=1000),
                measure("agent_status_all", "internal-call",
                        lambda: manager.status(), warmup=50, samples=500),
                measure("agent_history", "internal-call",
                        lambda: manager.history(limit=20),
                        warmup=100, samples=1000),
            ]

            dispatch_samples: list[int] = []
            for key in AGENT_KEYS:
                assert manager.dispatch(key, "status")["ok"]
            for _ in range(200):  # warm-up all fourteen
                for key in AGENT_KEYS:
                    manager.dispatch(key, "status")
            for _ in range(5):
                for key in AGENT_KEYS:
                    started = time.perf_counter_ns()
                    envelope = manager.dispatch(key, "status")
                    dispatch_samples.append(time.perf_counter_ns() - started)
                    assert envelope["ok"]
            dispatch_row = {
                "name": "agent_dispatch_status", "category": "internal-call",
                "notes": "all 14 specialized agents, warm registry",
                **summarize(dispatch_samples),
            }
            print(f"{dispatch_row['name']:<34}{dispatch_row['median_ms']:>10.4f} ms  "
                  f"p95={dispatch_row['p95_ms']:>8.4f}  p99={dispatch_row['p99_ms']:>8.4f}  "
                  f"n={dispatch_row['samples']:<6} "
                  f"sub2ms={'yes' if dispatch_row['median_under_2ms'] else 'no'}")
            results.append(dispatch_row)

            results.extend([
                measure("api_boundary_list_agents", "internal-call",
                        lambda: client.call("agent.specialized", "list"),
                        warmup=50, samples=500,
                        notes="in-process API boundary dispatch"),
                measure("api_boundary_route", "internal-call",
                        lambda: client.call("agent.specialized", "route",
                                            task="analyse cve"),
                        warmup=50, samples=500),
            ])

            results.extend(v10_measurements(ctx, project_id, client))
            return results
        finally:
            closer = getattr(ctx, "engine", None)
            for resource in (ctx.engine if closer else None, ctx.db):
                close = getattr(resource, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:
                        pass


# ----------------------------------------------------------------- network
def tcp_connect_ms(host: str, port: int, *, warmup: int = 10,
                   samples: int = 200, timeout: float = 1.0) -> dict:
    for _ in range(warmup):
        with socket.create_connection((host, port), timeout=timeout):
            pass
    timings: list[int] = []
    for _ in range(samples):
        started = time.perf_counter_ns()
        with socket.create_connection((host, port), timeout=timeout):
            timings.append(time.perf_counter_ns() - started)
    return summarize(timings)


def http_get_ms(url: str, *, warmup: int = 3, samples: int = 30,
                timeout: float = 5.0) -> dict:
    def once() -> int:
        started = time.perf_counter_ns()
        with urllib.request.urlopen(url, timeout=timeout) as response:
            response.read()
        return time.perf_counter_ns() - started

    for _ in range(warmup):
        once()
    return summarize([once() for _ in range(samples)])


def ping_ms(host: str, count: int = 20) -> dict:
    """ICMP round-trip via the OS ping binary. Windows reports 1 ms granularity."""
    system = platform.system().lower()
    if system == "windows":
        command = ["ping", "-n", str(count), host]
    else:
        command = ["ping", "-c", str(count), host]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=count * 2 + 5)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"host": host, "available": False, "error": str(exc)}
    output = completed.stdout
    values: list[float] = []
    for line in output.splitlines():
        if "<1ms" in line or "<1 ms" in line:
            values.append(0.5)
            continue
        match = re.search(r"(?:time|Average)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", line,
                          re.IGNORECASE)
        if match and "average" not in line.lower():
            values.append(float(match.group(1)))
    if not values:
        return {"host": host, "available": False, "error": "no RTT lines parsed",
                "raw_tail": output[-200:]}
    return {"host": host, "available": True, "samples": len(values),
            "min_ms": min(values), "median_ms": statistics.median(values),
            "max_ms": max(values),
            "median_under_2ms": statistics.median(values) < 2.0,
            "resolution_note": "OS ping output; Windows is 1 ms granularity, <1ms=0.5"}


def gateway() -> str:
    if platform.system().lower() == "windows":
        try:
            out = subprocess.run(["ipconfig"], capture_output=True, text=True,
                                 timeout=10).stdout
            for line in out.splitlines():
                if "Default Gateway" in line:
                    match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if match and not match.group(1).startswith("0."):
                        return match.group(1)
        except (OSError, subprocess.SubprocessError):
            pass
    return ""


# ----------------------------------------------------------------- model
def model_measurement(prompt: str = "Reply with the single word: ok",
                      samples: int = 3) -> dict:
    from zeus.ai_client import AIClient
    from zeus.config import Config

    with tempfile.TemporaryDirectory(prefix="zeus-model-bench-") as tmp:
        client = AIClient(Config(Path(tmp)))
        model = client.default_model()
        ttfts: list[float] = []
        totals: list[float] = []
        errors: list[str] = []
        reply = ""
        for _ in range(samples):
            started = time.perf_counter()
            first: list[float] = []

            def on_token(piece: str) -> None:
                if not first:
                    first.append((time.perf_counter() - started) * 1000.0)

            try:
                reply = client.chat([{"role": "user", "content": prompt}], model,
                                    on_token=on_token)
                totals.append((time.perf_counter() - started) * 1000.0)
                if first:
                    ttfts.append(first[0])
            except Exception as exc:  # recorded honestly
                errors.append(f"{type(exc).__name__}: {exc}")
        result: dict = {
            "name": "model_chat_stream",
            "category": "model-inference",
            "provider": client.provider,
            "model": model,
            "base_url": client.base_url,
            "endpoint_reachable": client.provider == "bitllm",
            "notes": "local BitLLM node; time-to-first-token and total completion",
            "errors": errors,
        }
        if ttfts:
            result["ttft"] = summarize([int(v * 1_000_000) for v in ttfts])
            result["ttft"]["unit"] = "ms"
        if totals:
            result["total"] = summarize([int(v * 1_000_000) for v in totals])
            result["total"]["unit"] = "ms"
        result["reply_preview"] = reply[:120]
        return result


def environment() -> dict:
    try:
        import psutil
        memory_gb = round(psutil.virtual_memory().total / (1024 ** 3), 1)
        cpu = platform.processor() or os.environ.get("PROCESSOR_IDENTIFIER", "")
    except Exception:
        memory_gb, cpu = None, platform.processor()
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "python": sys.version.split()[0],
        "machine": platform.machine(),
        "processor": cpu,
        "cpu_count": os.cpu_count(),
        "memory_gb": memory_gb,
        "clock": "time.perf_counter_ns (monotonic)",
        "percentile_definition": "nearest-rank: sorted[ceil(p/100*n)-1]",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "QT_QPA_PLATFORM=offscreen; Windows 11 desktop",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", default="", help="write full results JSON here")
    parser.add_argument("--no-model", action="store_true",
                        help="skip live model inference")
    parser.add_argument("--no-network", action="store_true",
                        help="skip TCP/HTTP/ICMP measurements")
    parser.add_argument("--ping-host", default="1.1.1.1")
    parser.add_argument("--model-samples", type=int, default=3)
    args = parser.parse_args()

    print("== local operations ==")
    report: dict = {"environment": environment(), "local": [], "network": {},
                    "model": {}}
    report["local"] = local_measurements()

    if not args.no_network:
        print("\n== network (loopback vs gateway vs internet) ==")
        network: dict = {}
        try:
            network["tcp_loopback_bitllm"] = {
                "target": "127.0.0.1:7778", "type": "tcp-connect",
                **tcp_connect_ms("127.0.0.1", 7778)}
            print(f"tcp_loopback_bitllm: median={network['tcp_loopback_bitllm']['median_ms']} ms "
                  f"p95={network['tcp_loopback_bitllm']['p95_ms']} ms")
        except OSError as exc:
            network["tcp_loopback_bitllm"] = {"target": "127.0.0.1:7778",
                                              "available": False, "error": str(exc)}
        try:
            network["http_models_local"] = {
                "target": "http://127.0.0.1:7778/v1/models",
                "type": "http-request-new-connection",
                **http_get_ms("http://127.0.0.1:7778/v1/models")}
            print(f"http_models_local: median={network['http_models_local']['median_ms']} ms "
                  f"p95={network['http_models_local']['p95_ms']} ms")
        except Exception as exc:
            network["http_models_local"] = {"target": "http://127.0.0.1:7778/v1/models",
                                            "available": False, "error": str(exc)}
        try:
            network["tcp_internet_https"] = {
                "target": f"{args.ping_host}:443", "type": "tcp-connect",
                **tcp_connect_ms(args.ping_host, 443, warmup=3, samples=30)}
            print(f"tcp_internet_https: median={network['tcp_internet_https']['median_ms']} ms "
                  f"p95={network['tcp_internet_https']['p95_ms']} ms")
        except OSError as exc:
            network["tcp_internet_https"] = {"target": f"{args.ping_host}:443",
                                             "available": False, "error": str(exc)}
        network["ping_loopback"] = ping_ms("127.0.0.1", count=20)
        network["ping_internet"] = ping_ms(args.ping_host, count=20)
        gw = gateway()
        if gw:
            network["ping_gateway"] = ping_ms(gw, count=20)
        network["conditions"] = {
            "note": "loopback and local BitLLM node on the same machine; "
                    "gateway/internet cross the host NIC and are not controlled by ZEUS"
        }
        report["network"] = network

    if not args.no_model:
        print("\n== model inference ==")
        report["model"] = model_measurement(samples=args.model_samples)
        if report["model"].get("total"):
            print(f"model_chat_stream: provider={report['model']['provider']} "
                  f"model={report['model']['model']} "
                  f"ttft_median={report['model'].get('ttft', {}).get('median_ms')} ms "
                  f"total_median={report['model']['total']['median_ms']} ms")
        if report["model"].get("errors"):
            print("model errors:", report["model"]["errors"])

    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nwrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
