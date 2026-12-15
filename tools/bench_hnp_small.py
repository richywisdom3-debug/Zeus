import random
import sys
import time

sys.path.insert(0, ".")

from zeus import ecdsa_engine as ec
from zeus import lattice as lat


def dataset(curve, d, count, bound_bits, seed=5):
    rng = random.Random(seed)
    t_values, u_values = [], []
    for index in range(count):
        nonce = rng.randrange(1, 1 << bound_bits)
        message = f"hnp {index}".encode()
        r, s = ec.sign(message, d, curve, k=nonce)
        z = ec._hash_int(message, curve)
        inverse = ec.inv_mod(s, curve.n)
        t_values.append(r * inverse % curve.n)
        u_values.append(z * inverse % curve.n)
    return t_values, u_values


def main() -> None:
    curve = ec.CURVES["P-256"]
    d = 0x00C0FFEE1234567890ABCDEF
    for count, bits in ((6, 64), (8, 48), (10, 40), (12, 32), (14, 26)):
        t_values, u_values = dataset(curve, d, count, bits)
        started = time.perf_counter()
        try:
            result = lat.solve_hnp(t_values, u_values, curve.n, bits,
                                   max_columns=40)
        except Exception as exc:
            print(f"m={count:2d} bits={bits:2d} error {exc}", flush=True)
            continue
        elapsed = time.perf_counter() - started
        print(f"m={count:2d} bits={bits:2d} dim={count + 2:2d} {elapsed:6.1f}s "
              f"ok={result.recovered == d} {result.detail[:60]}", flush=True)


if __name__ == "__main__":
    main()
