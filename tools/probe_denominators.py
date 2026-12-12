import sys

sys.path.insert(0, ".")
import zeus.lattice as L  # noqa: E402
from zeus.hnp_verification import DATASETS, dataset  # noqa: E402

for limit_bits in (10 ** 60, 1 << 100000):
    print(f"==== limit = {limit_bits.bit_length()} bits ====")
    L._PROBE.clear()
    for name in DATASETS:
        L._PROBE.clear()
        modulus, t, u, key = dataset(name)
        spec = DATASETS[name]
        try:
            result = L.solve_hnp(t, u, modulus, bound_bits=spec.bound_bits)
            tag = "recovered" if result.recovered is not None else "no-recovery"
            detail = result.detail[:40]
        except Exception as exc:
            tag, detail = "error", f"{type(exc).__name__}: {exc}"[:40]
        print(f"{name:24s} max_den_bits={max(L._PROBE) if L._PROBE else 0:7d} "
              f"{tag:12s} {detail}")
        if limit_bits < 1 << 100000:
            break
