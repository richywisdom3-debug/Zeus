import sys
import time

sys.path.insert(0, ".")
from zeus.lattice import benchmark_lll  # noqa: E402

dims = [16, 24, 32, 40, 48, 56, 64]
print(f"{'dim':>4} {'sec':>9} {'peak MB':>9} {'prec b':>7} {'out b':>7} {'ok':>6}  condition")
for row in benchmark_lll(dims, seed=7, max_seconds=300):
    print(f"{row.dimension:>4} {row.seconds:>9.2f} {row.peak_kb / 1024:>9.2f} "
          f"{row.precision_bits:>7} {row.output_bits:>7} {str(row.verified):>6}  "
          f"{row.condition[:44]}")
    if row.seconds > 300:
        print("  (stopped: exceeded 300 s budget)")
        break
