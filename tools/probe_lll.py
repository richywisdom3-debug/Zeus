"""Measure exact LLL cost per dimension and type of basis."""
import random
import sys
import time
import tracemalloc
from fractions import Fraction

sys.path.insert(0, ".")
from zeus.lattice import lll_reduce_fast, is_lll_reduced  # noqa: E402

DELTA = Fraction(99, 100)


def signed_lll_basis(dim, q=None, seed=0):
    """The shape a Hidden Number Problem produces: q on the diagonal block."""
    rng = random.Random(seed)
    q = q or (1 << 64)
    basis = [[0] * (dim + 1) for _ in range(dim + 1)]
    for i in range(dim):
        basis[i][i] = q
        basis[i][dim] = rng.randrange(q)
    basis[dim][dim] = 1
    return basis


def knapsack_basis(dim, seed=0):
    rng = random.Random(seed)
    weights = sorted(rng.randrange(1 << 30) for _ in range(dim))
    basis = []
    for index, weight in enumerate(weights):
        row = [0] * (dim + 1)
        row[index] = 1
        row[dim] = weight
        basis.append(row)
    row = [0] * (dim + 1)
    row[dim] = sum(weights) // 2
    basis.append(row)
    return basis


def run(dim, kind):
    basis = signed_lll_basis(dim) if kind == "signed" else knapsack_basis(dim)
    tracemalloc.start()
    started = time.perf_counter()
    try:
        reduced = lll_reduce_fast(basis, delta=DELTA, max_iterations=5_000_000)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
        ok, why = is_lll_reduced(reduced, DELTA)
        print(f"{kind} dim {dim:3d}  {elapsed:8.2f}s  peak {peak / 1e6:8.2f} MB  "
              f"reduced={ok} {why[:50]}", flush=True)
    except Exception as exc:
        print(f"{kind} dim {dim:3d}  FAILED {time.perf_counter() - started:8.2f}s: "
              f"{type(exc).__name__} {exc}", flush=True)
    finally:
        tracemalloc.stop()


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        kind, _, size = arg.partition(":")
        run(int(size), kind)
