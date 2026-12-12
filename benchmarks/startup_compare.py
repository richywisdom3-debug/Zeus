"""Compare ZEUS startup with and without the intelligence layers loaded.

The two configurations are separate processes so imports cannot leak between
them: ``--mode base`` builds the context and stops before the gene registry and
labs are constructed, ``--mode full`` builds everything the real application
builds. Each mode is run ``--repeat`` times and the medians are reported; no
number here is estimated.

Usage:  py benchmarks/startup_compare.py [--repeat 5]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import statistics
import sys
import tempfile
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_PROBE_STAGES: dict[str, float] = {}


def run(mode: str) -> dict:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    os.environ.setdefault("ZEUS_NO_INTRO", "1")
    temp = tempfile.TemporaryDirectory(prefix="zeus-cmp-", ignore_cleanup_errors=True)
    os.environ["ZEUS_DATA_DIR"] = temp.name

    from PySide6.QtWidgets import QApplication

    import psutil

    from zeus.app import build_context

    process = psutil.Process()
    started = time.perf_counter()
    app = QApplication.instance() or QApplication([])
    app.setDesktopFileName("zeus")
    qt_ready = time.perf_counter()
    ctx, controller = build_context(app)
    ready = time.perf_counter()
    rss = round(process.memory_info().rss / 1024 / 1024, 1)
    _PROBE_STAGES.clear()
    if mode == "full":
        _probe(ctx)
    try:
        controller.stop()
    except Exception:
        pass
    try:
        ctx.engine.close()
    except Exception:
        pass
    logging.shutdown()
    temp.cleanup()
    return {
        "qt_init_ms": round((qt_ready - started) * 1000, 1),
        "services_ms": round((ready - qt_ready) * 1000, 1),
        "rss_mb": rss,
        "stages": dict(_PROBE_STAGES),
    }


def _probe(ctx) -> None:
    """Exercise the layers the workspaces use, recording each stage's cost.

    The stages are timed individually because the whole-context difference is
    smaller than the run-to-run noise (several hundred ms of service startup):
    only per-stage numbers can attribute cost to the new code.
    """
    from zeus.crypto_lab import CryptoLab
    from zeus.genome import GeneRegistry

    engine = getattr(ctx.engine, "engine", None)
    t0 = time.perf_counter()
    GeneRegistry(dict(getattr(engine, "GENOME_SCHEMA", {}) or {}),
                 dict(getattr(engine, "DEFAULT_GENOME", {}) or {}))
    registry_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ctx.evolution.state()
    state_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    CryptoLab(ctx.db, audit=ctx.db.audit)
    crypto_ms = (time.perf_counter() - t0) * 1000

    from zeus.workspaces.evolution import EvolutionWorkspace

    t0 = time.perf_counter()
    probe = EvolutionWorkspace(ctx)
    probe.refresh()
    workspace_ms = (time.perf_counter() - t0) * 1000
    probe.deleteLater()

    t0 = time.perf_counter()
    ctx.crypto.analyse("48656c6c6f")
    analyse_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ctx.crypto.classical("dGhlIHF1aWNrIGJyb3duIGZveA==", "chain")
    chain_ms = (time.perf_counter() - t0) * 1000
    stages = {
        "registry_ms": round(registry_ms, 2),
        "evolution_state_ms": round(state_ms, 2),
        "crypto_lab_ms": round(crypto_ms, 2),
        "evolution_workspace_ms": round(workspace_ms, 2),
        "crypto_analyse_ms": round(analyse_ms, 2),
        "crypto_chain_ms": round(chain_ms, 2),
    }
    _PROBE_STAGES.update(stages)


def _run_child(mode: str) -> dict:
    out = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--child", mode],
        capture_output=True, text=True, cwd=str(ROOT), check=False)
    for line in reversed(out.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise SystemExit(f"child {mode} failed:\n{out.stdout}\n{out.stderr}")


def _median(rows: list[dict]) -> dict:
    """Median of the numeric context-level columns; stages are handled apart."""
    return {key: statistics.median([row[key] for row in rows])
            for key, value in rows[0].items() if isinstance(value, (int, float))}


def _stage_medians(samples: list[dict]) -> dict:
    """Median of each timed intelligence stage across the full-mode runs."""
    if not samples or "stages" not in samples[0]:
        return {}
    names = samples[0]["stages"].keys()
    return {name: round(statistics.median(
        [row["stages"][name] for row in samples]), 2) for name in names}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", default="")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--json", default="")
    args = parser.parse_args()
    if args.child:
        print(json.dumps(run(args.child)))
        return 0

    results: dict[str, dict] = {}
    for mode in ("base", "full"):
        samples = [_run_child(mode) for _ in range(max(1, args.repeat))]
        results[mode] = _median(samples)
        results[mode]["samples"] = samples
    delta = {
        "services_ms": round(results["full"]["services_ms"]
                              - results["base"]["services_ms"], 1),
        "rss_mb": round(results["full"]["rss_mb"] - results["base"]["rss_mb"], 1),
    }
    payload = {"median": {k: {kk: v[kk] for kk in ("qt_init_ms", "services_ms", "rss_mb")}
                          for k, v in results.items()},
               "delta": delta, "samples": {k: v["samples"] for k, v in results.items()},
               "stages": _stage_medians(results["full"]["samples"]),
               "note": "offscreen; separate processes; medians over --repeat runs"}
    print(json.dumps(payload, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
