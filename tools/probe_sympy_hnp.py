"""Probe sympy exact LLL on a real P-256 HNP instance."""
from __future__ import annotations

import random
import sys
import time

sys.path.insert(0, ".")

from sympy import Matrix

from zeus import ecdsa_engine as ec
from zeus import lattice as lat


def dataset(curve, d, count, bound_bits, seed=11):
    rng = random.Random(seed)
    t_values, u_values = [], []
    for index in range(count):
        nonce = rng.randrange(1, 1 << bound_bits)
        message = f"probe {index}".encode()
        r, s = ec.sign(message, d, curve, k=nonce)
        z = ec._hash_int(message, curve)
        inverse = ec.inv_mod(s, curve.n)
        t_values.append((r * inverse) % curve.n)
        u_values.append((z * inverse) % curve.n)
    return t_values, u_values


def main() -> int:
    curve = ec.CURVES["P-256"]
    d = 0x00C0FFEE1234567890ABCDEF
    for count, bound_bits in ((20, 16), (24, 16), (16, 24)):
        t_values, u_values = dataset(curve, d, count, bound_bits)
        n = curve.n
        scale = 1 << bound_bits
        dim = count + 2
        rows = []
        for i in range(count):
            row = [0] * dim
            row[i] = n * n
            rows.append(row)
        rows.append([t * n for t in t_values] + [scale, 0])
        rows.append([u * n for u in u_values] + [0, scale * n])
        started = time.perf_counter()
        reduced = Matrix(rows).lll(delta=0.75)
        elapsed = time.perf_counter() - started
        found = None
        for row in reduced.tolist():
            value = row[count]
            if value % scale:
                continue
            candidate = abs(value // scale)
            if 1 <= candidate < n:
                ok, _ = lat.verify_hnp_recovery(t_values, u_values, n, candidate,
                                                bound_bits)
                if ok:
                    found = candidate
                    break
        print(f"m={count} bound={bound_bits} dim={dim} {elapsed:5.2f}s "
              f"recovered={found == d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
