import statistics
import sys
import time

sys.path.insert(0, ".")
from zeus import hnp_verification as hv  # noqa: E402

started = time.perf_counter()
result = hv.sweep(names=["p256-48bit-5sig", "p256-64bit-6sig", "p256-64bit-4sig",
                        "small-unbiased-6sig", "small-weak-bias-6sig"])
print("summary:", result.summary())
print("per dataset:", result.by_dataset())
for trial in result.trials:
    print(f"  {trial.name:24s} recovered={trial.recovered!s:5s} correct={trial.correct!s:5s} "
          f"dim={trial.dimension:3d} {trial.elapsed:6.2f}s  {trial.detail[:80]}")
print(f"total {time.perf_counter() - started:.1f}s")
times = [trial.elapsed for trial in result.trials if trial.recovered]
if times:
    print("recovery seconds: mean %.2f median %.2f max %.2f"
          % (statistics.mean(times), statistics.median(times), max(times)))
