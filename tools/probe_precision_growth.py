import sys
from fractions import Fraction

sys.path.insert(0, ".")
import zeus.lattice as L  # noqa: E402

# Re-implement the guard as an observer by monkeypatching Fraction comparison:
# simplest reliable approach is to call with an enormous limit and sample the
# intermediate coefficient sizes through a tracing wrapper on _fdot.
import zeus.lattice as mod  # noqa: E402

bits: list[int] = []
orig = mod._fdot


def traced(left, right):
    value = orig(left, right)
    bits.append(max(v.denominator.bit_length() for v in left + right))
    return value


mod._fdot = traced

for dim in (16, 20, 24, 28, 32):
    bits.clear()
    basis = mod.signed_basis(dim, seed=7)
    try:
        mod.lll_reduce_fast(basis, max_denominator=1 << 4000000)
        status = "ok"
    except Exception as exc:
        status = f"{type(exc).__name__}: {str(exc)[:40]}"
    print(f"dim {dim:>3}  calls={len(bits):>7}  max_series_den_bits="
          f"{max(bits) if bits else 0:>10}  {status}")
mod._fdot = orig
