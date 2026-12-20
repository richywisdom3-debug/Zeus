#!/usr/bin/env python3
"""Batch compute for arithmetic queries, benchmarked against a single query.

Run::

    python tools/batch_compute.py "what is 2+2" "what is 6*7"

Each query is solved with the offline model's arithmetic evaluator. The tool
prints the answer, the per-query time and the batch time so the cost of each
extra query on top of the first is visible.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zeus.offline_solver import solve  # noqa: E402


def main(argv: list[str]) -> int:
    queries = argv or ["what is 2+2", "what is 6*7", "what is 10/4"]
    timings = []
    answers = []
    started = time.perf_counter()
    for query in queries:
        t0 = time.perf_counter()
        answers.append(solve(query).replace("\n", " "))
        timings.append(round((time.perf_counter() - t0) * 1000, 3))
    total = round((time.perf_counter() - started) * 1000, 3)
    print(json.dumps({"queries": queries, "answers": answers,
                      "per_query_ms": timings, "total_ms": total}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
