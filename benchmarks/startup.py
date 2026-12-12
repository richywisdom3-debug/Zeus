"""Measure real GUI startup latency and resident memory through the shell path.

Launches ``MainWindow`` in-process with the offscreen platform, records the time
from QApplication creation to the first rendered frame, then samples RSS for a
few seconds of live telemetry. Prints JSON; no values are estimated.

Usage:  py benchmarks/startup.py [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("ZEUS_NO_INTRO", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", default="")
    parser.add_argument("--samples", type=int, default=12)
    args = parser.parse_args()

    temp = tempfile.TemporaryDirectory(prefix="zeus-startup-", ignore_cleanup_errors=True)
    os.environ["ZEUS_DATA_DIR"] = temp.name

    from PySide6.QtWidgets import QApplication

    import psutil

    from zeus.app import build_context
    from zeus.main_window import MainWindow

    process = psutil.Process()
    started = time.perf_counter()
    app = QApplication.instance() or QApplication([])
    app.setDesktopFileName("zeus")
    qt_ready = time.perf_counter()

    ctx, controller = build_context(app)
    services_ready = time.perf_counter()

    window = MainWindow(ctx, controller)
    window.show()
    app.processEvents()
    first_frame = time.perf_counter()

    # Cost of the two intelligence layers, measured on the live context rather
    # than assumed: registry construction, champion hydration and lab setup.
    from zeus.crypto_lab import CryptoLab
    from zeus.evolution_lab import EvolutionLab
    from zeus.genome import GeneRegistry

    engine_module = getattr(ctx.engine, "engine", None)
    t0 = time.perf_counter()
    registry = GeneRegistry(dict(getattr(engine_module, "GENOME_SCHEMA", {}) or {}),
                            dict(getattr(engine_module, "DEFAULT_GENOME", {}) or {}))
    t1 = time.perf_counter()
    lab = EvolutionLab(registry, ctx.db, audit=ctx.db.audit)
    t2 = time.perf_counter()
    CryptoLab(ctx.db, audit=ctx.db.audit)
    t3 = time.perf_counter()
    layers = {
        "registry_ms": round((t1 - t0) * 1000, 3),
        "evolution_lab_ms": round((t2 - t1) * 1000, 3),
        "crypto_lab_ms": round((t3 - t2) * 1000, 3),
        "genes": len(registry.all()),
        "promotion_ms": 0.0,
    }
    # A full promotion cycle: evaluate a mutated candidate and record the run.
    t4 = time.perf_counter()
    if not ctx.db.current_champion():
        ctx.evolution.seed_baseline()
        ctx.evolution.evaluate(ctx.db.current_champion()["genome_uid"])
    candidate = lab.propose(seed=1, rate=0.3)
    lab.evaluate(candidate["uid"])
    layers["promotion_ms"] = round((time.perf_counter() - t4) * 1000, 3)
    t5 = time.perf_counter()
    from zeus.workspaces.evolution import EvolutionWorkspace

    probe = EvolutionWorkspace(ctx)
    probe.refresh()
    layers["workspace_refresh_ms"] = round((time.perf_counter() - t5) * 1000, 3)
    probe.deleteLater()

    rss: list[float] = []
    for _ in range(max(1, args.samples)):
        time.sleep(0.25)
        window._sample()
        window._sync_approvals()
        window._drain_engine()
        app.processEvents()
        rss.append(round(process.memory_info().rss / 1024 / 1024, 1))

    window.close()
    app.processEvents()
    closed = time.perf_counter()

    result = {
        "platform": sys.platform,
        "qt_init_ms": round((qt_ready - started) * 1000, 1),
        "services_ms": round((services_ready - qt_ready) * 1000, 1),
        "window_ms": round((first_frame - services_ready) * 1000, 1),
        "first_frame_ms": round((first_frame - started) * 1000, 1),
        "rss_mb_first": rss[0],
        "rss_mb_last": rss[-1],
        "rss_mb_max": max(rss),
        "growth_mb": round(rss[-1] - rss[0], 1),
        "samples": len(rss),
        "close_ms": round((closed - first_frame) * 1000, 1),
        "intelligence": layers,
        "note": "offscreen platform; software rasterisation",
    }
    print(json.dumps(result, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
