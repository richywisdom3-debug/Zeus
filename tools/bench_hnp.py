"""Benchmark exact-arithmetic HNP recovery at feasible dimensions."""
from __future__ import annotations

import random
import sys
import time

sys.path.insert(0, ".")

from zeus import ecdsa_engine as ec
from zeus import lattice as lat


def dataset(curve, d, count, bound_bits, seed=7):
    rng = random.Random(seed)
    t_values, u_values = [], []
    for index in range(count):
        nonce = rng.randrange(1, 1 << bound_bits)
        message = f"bench {index}".encode()
        r, s = ec.sign(message, d, curve, k=nonce)
        z = ec._hash_int(message, curve)
        inverse = ec.inv_mod(s, curve.n)
        t_values.append((r * inverse) % curve.n)
        u_values.append((z * inverse) % curve.n)
    return t_values, u_values


def solve_exact(t_values, u_values, order, bound_bits):
    count = len(t_values)
    scale = 1 << bound_bits
    dimension = count + 2
    rows = []
    for index in range(count):
        row = [0] * dimension
        row[index] = order * order
        rows.append(row)
    rows.append([t * order for t in t_values] + [scale, 0])
    rows.append([u * order for u in u_values] + [0, scale * order])
    reduced = lat.lll_reduce(rows, delta=lat.Fraction(99, 100), max_iterations=200_000)
    for vector in reduced:
        value = vector[count]
        if value % scale:
            continue
        candidate = abs(value // scale)
        if 1 <= candidate < order:
            ok, _why = lat.verify_hnp_recovery(t_values, u_values, order,
                                               candidate, bound_bits)
            if ok:
                return candidate
    return None


def main() -> int:
    curve = ec.CURVES["P-256"]
    d = 0x00C0FFEE1234567890ABCDEF
    cases = [(8, 36), (10, 30), (12, 26), (14, 22)]
    for count, bound_bits in cases:
        t_values, u_values = dataset(curve, d, count, bound_bits)
        started = time.perf_counter()
        try:
            recovered = solve_exact(t_values, u_values, curve.n, bound_bits)
        except Exception as exc:
            print(f"m={count:>2} bound={bound_bits:>2}  error: {exc}")
            continue
        elapsed = time.perf_counter() - started
        print(f"m={count:>2} bound={bound_bits:>2}  dim={count + 2:>2}  "
              f"{elapsed:6.1f}s  recovered={recovered == d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
