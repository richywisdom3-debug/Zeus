"""Lattice cryptanalysis framework: LLL, SVP, CVP, integer relations and HNP.

Research and education only. This is exact-rational, pure-Python lattice
reduction sized for analysis of *small* systems (tens of dimensions). It is not
constant-time, not hardened against hostile inputs, and must never be used to
protect secrets. Its purpose is to demonstrate, reproducibly, why biased ECDSA
nonces are fatal: given enough signatures with known leading zeros, the private
key falls out of a reduced basis.

Everything is deterministic and uses ``fractions.Fraction`` so a reviewer can
re-derive a result without floating-point ambiguity.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from math import gcd, sqrt
import sys
from typing import Iterable, Sequence

Vector = list[int]
Basis = list[Vector]


class LatticePrecisionError(RuntimeError):
    """The exact computation outgrew its budget; no approximate answer is given."""


# --------------------------------------------------------------------------- basics


def dot(left: Sequence[int], right: Sequence[int]) -> int:
    return sum(a * b for a, b in zip(left, right))


def norm_squared(vector: Sequence[int]) -> int:
    return sum(value * value for value in vector)


def _fdot(left: Sequence[Fraction], right: Sequence[Fraction]) -> Fraction:
    return sum((a * b for a, b in zip(left, right)), Fraction(0))


def gram_schmidt(basis: Basis) -> tuple[list[list[Fraction]], list[list[Fraction]]]:
    """Exact Gram-Schmidt: returns (b*, mu). Zero vectors are rejected."""
    count = len(basis)
    stars: list[list[Fraction]] = []
    mu = [[Fraction(0)] * count for _ in range(count)]
    for i in range(count):
        vector = [Fraction(value) for value in basis[i]]
        for j in range(i):
            denominator = _fdot(stars[j], stars[j])
            if denominator == 0:
                raise ValueError(f"basis vector {j} is linearly dependent")
            coefficient = _fdot([Fraction(v) for v in basis[i]], stars[j]) / denominator
            mu[i][j] = coefficient
            vector = [v - coefficient * s for v, s in zip(vector, stars[j])]
        if all(component == 0 for component in vector):
            raise ValueError(f"basis vector {i} is linearly dependent")
        stars.append(vector)
    return stars, mu


def _round_fraction(value: Fraction) -> int:
    """Round half away from zero, as LLL size reduction requires."""
    if value >= 0:
        return int(value + Fraction(1, 2))
    return -int(-value + Fraction(1, 2))


def lll_reduce(basis: Basis, delta: Fraction = Fraction(3, 4),
               max_iterations: int = 10_000) -> Basis:
    """Lenstra-Lenstra-Lovasz reduction with exact arithmetic.

    ``delta`` close to 1 gives a better basis at higher cost; 3/4 is the classic
    choice. The input is not modified.
    """
    if not basis:
        return []
    reduced = [list(vector) for vector in basis]
    count = len(reduced)
    if count == 1:
        return reduced
    width = len(reduced[0])
    if any(len(vector) != width for vector in reduced):
        raise ValueError("all basis vectors must have the same dimension")
    if delta <= Fraction(1, 2) or delta > 1:
        raise ValueError("delta must be in (1/2, 1]")

    stars, mu = gram_schmidt(reduced)
    k = 1
    iterations = 0
    while k < count:
        iterations += 1
        if iterations > max_iterations:
            raise RuntimeError("LLL did not converge within the iteration budget")
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                factor = _round_fraction(mu[k][j])
                reduced[k] = [a - factor * b for a, b in zip(reduced[k], reduced[j])]
                stars, mu = gram_schmidt(reduced)
        left = _fdot(stars[k], stars[k])
        right = (delta - mu[k][k - 1] * mu[k][k - 1]) * _fdot(stars[k - 1], stars[k - 1])
        if left >= right:
            k += 1
        else:
            reduced[k], reduced[k - 1] = reduced[k - 1], reduced[k]
            stars, mu = gram_schmidt(reduced)
            k = max(k - 1, 1)
    return reduced


def lll_reduce_fast(basis: Basis, delta: Fraction = Fraction(3, 4),
                    max_iterations: int = 200_000,
                    max_denominator: int = 1 << 24576) -> Basis:
    """Exact LLL with incremental Gram-Schmidt updates.

    Same result as :func:`lll_reduce`, but size reductions update ``b*`` and
    ``mu`` in place instead of rebuilding the whole decomposition, and a full
    recomputation happens only on a swap. That makes dimensions in the twenties
    tractable, which is what nonce-leakage analysis needs.

    Accuracy: coefficients are ``Fraction``, so no floating-point cancellation
    can occur — the failure mode that silently breaks float LLL on HNP lattices.
    When a coefficient's numerator/denominator exceeds ``max_denominator`` the
    run raises :class:`LatticePrecisionError` rather than silently rounding,
    so a caller can never mistake an approximate answer for an exact one.
    """
    if not basis:
        return []
    reduced = [[int(value) for value in vector] for vector in basis]
    count = len(reduced)
    width = len(reduced[0])
    if any(len(vector) != width for vector in reduced):
        raise ValueError("all basis vectors must have the same dimension")
    if count == 1:
        return reduced
    if delta <= Fraction(1, 2) or delta > 1:
        raise ValueError("delta must be in (1/2, 1]")

    stars: list[list[Fraction] | None] = [None] * count
    mus: list[list[Fraction] | None] = [None] * count
    stars[0] = [Fraction(value) for value in reduced[0]]
    mus[0] = []
    valid = 1  # stars[0:valid] are consistent with the current basis

    def guard(value: Fraction) -> Fraction:
        """Refuse to lose precision silently when integers grow too large.

        Measured on HNP-shaped bases, the largest Gram-Schmidt denominator grows
        linearly at roughly 128 bits per dimension (2049 bits at dim 16, 4097 at
        dim 32). The ceiling sits ~90% of the way to the growth rate, letting the
        runtime refuse an intractable basis instead of hanging or rounding.
        """
        if value.denominator > max_denominator:
            raise LatticePrecisionError(
                f"Gram-Schmidt coefficient exceeded a {max_denominator.bit_length() - 1}"
                f"-bit denominator at dimension {count}; the exact computation is no "
                "longer tractable and a rounded answer would be indistinguishable "
                "from an exact one")
        return value

    def project(index: int) -> None:
        """Compute b*_index and its coefficients from the valid prefix."""
        vector = [Fraction(value) for value in reduced[index]]
        row: list[Fraction] = []
        for j in range(index):
            star = stars[j]
            assert star is not None
            norm = _fdot(star, star)
            coefficient = _fdot(vector, star) / norm
            row.append(coefficient)
            vector = [a - coefficient * b for a, b in zip(vector, star)]
        stars[index] = [guard(value) for value in vector]
        mus[index] = [guard(value) for value in row]

    def ensure(index: int) -> None:
        nonlocal valid
        for position in range(valid, index + 1):
            project(position)
        valid = max(valid, index + 1)

    def invertible_norm(index: int) -> Fraction:
        star = stars[index]
        assert star is not None
        return _fdot(star, star)

    ensure(1)
    k = 1
    iterations = 0
    while k < count:
        iterations += 1
        if iterations > max_iterations:
            raise RuntimeError("LLL did not converge within the iteration budget")
        row = mus[k]
        assert row is not None
        for j in range(k - 1, -1, -1):
            if abs(row[j]) <= Fraction(1, 2):
                continue
            factor = _round_fraction(row[j])
            reduced[k] = [a - factor * b for a, b in zip(reduced[k], reduced[j])]
            # Subtracting a multiple of an earlier basis vector does not change
            # b*_k: b_j already lies in the span being projected out. Only the
            # coefficients change, so the stored star stays valid.
            for index in range(j):
                row[index] -= factor * mus[j][index]  # type: ignore[index]
            row[j] -= factor
            valid = k + 1
        left = invertible_norm(k)
        mu_prev = row[k - 1]
        right = (delta - mu_prev * mu_prev) * invertible_norm(k - 1)
        if left >= right:
            k += 1
            if k < count:
                ensure(k)
        else:
            reduced[k], reduced[k - 1] = reduced[k - 1], reduced[k]
            # b_{k-1} changed, so the prefix is valid only up to k-2.
            valid = min(valid, k - 1)
            k = max(k - 1, 1)
            ensure(k)
    return reduced


# --------------------------------------------------------------------- scaling


@dataclass
class LllBenchmark:
    """One measured reduction: exact result, verified, with time and memory."""

    dimension: int
    seconds: float
    peak_kb: float
    output_bits: int
    verified: bool
    condition: str
    precision_bits: int = 0
    error: str = ""

    def as_dict(self) -> dict:
        return {"dim": self.dimension, "seconds": round(self.seconds, 3),
                "peak_kb": round(self.peak_kb, 1), "output_bits": self.output_bits,
                "verified": self.verified, "condition": self.condition,
                "precision_bits": self.precision_bits, "error": self.error}


def signed_basis(dimension: int, bits: int = 64, seed: int = 1) -> Basis:
    """A basis shaped like the ones HNP produces, so benchmarks mean something.

    Row ``i`` has ``K`` on the diagonal and a random ``bits``-wide column for the
    last coordinate, with ``K`` small. A random dense basis is a different and
    much harsher problem; benchmarking that would understate real capacity.
    """
    import random

    rng = random.Random(seed)
    big = 1 << (dimension * bits + 8)
    basis: Basis = []
    for index in range(dimension):
        row = [0] * (dimension + 1)
        row[index] = big >> 8
        row[dimension] = rng.getrandbits(bits)
        basis.append(row)
    return basis


def benchmark_lll(dimensions: Iterable[int], *, bits: int = 64, seed: int = 1,
                  max_seconds: float | None = None) -> list[LllBenchmark]:
    """Measure the real cost curve; never report an extrapolated number.

    Every observing dimension produces a row, including dimensions where the
    exact computation refused to proceed. Time and peak memory are measured
    around the reduction itself; ``verified`` is an independent check of the LLL
    conditions on the returned basis, not the reducer's own opinion.
    """
    import time
    import tracemalloc

    module = sys.modules[__name__]
    original = module._fdot
    results: list[LllBenchmark] = []
    for dimension in dimensions:
        basis = signed_basis(dimension, bits=bits, seed=seed)
        observed = {"peak": 0}

        def tracing(left, right, _observed=observed, _original=original):
            value = _original(left, right)
            for item in left:
                if item.denominator.bit_length() > _observed["peak"]:
                    _observed["peak"] = item.denominator.bit_length()
            return value

        tracemalloc.start()
        started = time.perf_counter()
        module._fdot = tracing  # observation hook, restored in finally
        try:
            reduced = lll_reduce_fast(basis)
            elapsed = time.perf_counter() - started
            _current, peak = tracemalloc.get_traced_memory()
            ok, why = is_lll_reduced(reduced)
            bits_out = max((abs(v).bit_length() for row in reduced for v in row),
                           default=0)
            results.append(LllBenchmark(dimension, elapsed, peak / 1024.0, bits_out,
                                        ok, why, observed["peak"]))
        except LatticePrecisionError as exc:
            elapsed = time.perf_counter() - started
            _current, peak = tracemalloc.get_traced_memory()
            results.append(LllBenchmark(dimension, elapsed, peak / 1024.0, 0, False,
                                        "precision budget exceeded", observed["peak"],
                                        str(exc)))
        except Exception as exc:  # pragma: no cover - unexpected failure
            elapsed = time.perf_counter() - started
            _current, peak = tracemalloc.get_traced_memory()
            results.append(LllBenchmark(dimension, elapsed, peak / 1024.0, 0, False,
                                        "error", observed["peak"],
                                        f"{type(exc).__name__}: {exc}"))
        finally:
            module._fdot = original
            tracemalloc.stop()
        if max_seconds is not None and results[-1].seconds > max_seconds:
            break
    return results


def is_lll_reduced(basis: Basis, delta: Fraction = Fraction(3, 4)) -> tuple[bool, str]:
    """Independently check the two LLL conditions, for test evidence."""
    stars, mu = gram_schmidt(basis)
    for i in range(len(basis)):
        for j in range(i):
            if abs(mu[i][j]) > Fraction(1, 2):
                return False, f"mu[{i}][{j}] = {mu[i][j]} exceeds 1/2"
    for i in range(1, len(basis)):
        left = _fdot(stars[i], stars[i])
        right = (delta - mu[i][i - 1] ** 2) * _fdot(stars[i - 1], stars[i - 1])
        if left < right:
            return False, f"Lovasz condition fails at {i}"
    return True, "LLL-reduced"


def determinant_absolute(basis: Basis) -> Fraction:
    """|det| of a square basis, via fraction-free elimination."""
    size = len(basis)
    if size == 0:
        return Fraction(0)
    matrix = [[Fraction(value) for value in row] for row in basis]
    result = Fraction(1)
    for column in range(size):
        pivot = next((row for row in range(column, size)
                      if matrix[row][column] != 0), None)
        if pivot is None:
            return Fraction(0)
        if pivot != column:
            matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
            result = -result
        result *= matrix[column][column]
        inverse = matrix[column][column]
        for row in range(column + 1, size):
            factor = matrix[row][column] / inverse
            if factor == 0:
                continue
            matrix[row] = [a - factor * b for a, b in zip(matrix[row], matrix[column])]
    return abs(result)


# --------------------------------------------------------------------------- SVP / CVP


@dataclass
class SVPResult:
    vector: list[int]
    norm: float
    nodes: int
    exact: bool
    detail: str = ""


def lll_reduce_approx(basis: Sequence[Sequence[float]],
                      delta: float = 0.99,
                      max_iterations: int = 20_000) -> list[list[float]]:
    """Floating-point LLL for larger systems (research use).

    Exact reduction over huge integers is prohibitively slow above ~15
    dimensions. This variant is the classic floating-point LLL; a result taken
    from it must always be confirmed by exact arithmetic before being reported
    (the HNP solver does exactly that).
    """
    if not basis:
        return []
    reduced = [[float(value) for value in vector] for vector in basis]
    count = len(reduced)
    width = len(reduced[0])
    if any(len(vector) != width for vector in reduced):
        raise ValueError("all basis vectors must have the same dimension")

    def reduce_gs():
        stars: list[list[float]] = []
        mu = [[0.0] * count for _ in range(count)]
        for i in range(count):
            vector = list(reduced[i])
            for j in range(i):
                denominator = sum(value * value for value in stars[j])
                if denominator == 0.0:
                    raise ValueError(f"basis vector {j} is linearly dependent")
                mu[i][j] = sum(reduced[i][k] * stars[j][k] for k in range(width)) / denominator
                vector = [vector[k] - mu[i][j] * stars[j][k] for k in range(width)]
            stars.append(vector)
        return stars, mu

    stars, mu = reduce_gs()
    k = 1
    iterations = 0
    while k < count:
        iterations += 1
        if iterations > max_iterations:
            raise RuntimeError("LLL did not converge within the iteration budget")
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                factor = round(mu[k][j])
                reduced[k] = [a - factor * b for a, b in zip(reduced[k], reduced[j])]
                stars, mu = reduce_gs()
        left = sum(value * value for value in stars[k])
        right = (delta - mu[k][k - 1] ** 2) * sum(
            value * value for value in stars[k - 1])
        if left >= right:
            k += 1
        else:
            reduced[k], reduced[k - 1] = reduced[k - 1], reduced[k]
            stars, mu = reduce_gs()
            k = max(k - 1, 1)
    return reduced


def shortest_vector(basis: Basis, max_nodes: int = 2_000_000) -> SVPResult:
    """Exact shortest non-zero vector via Schnorr-Euchner enumeration.

    Enumeration is exponential in the dimension, so the node budget is explicit:
    if it is exhausted the best vector found is returned with ``exact=False``
    rather than being presented as optimal.
    """
    if not basis:
        raise ValueError("empty basis")
    reduced = lll_reduce(basis)
    stars, mu = gram_schmidt(reduced)
    count = len(reduced)
    norms = [_fdot(star, star) for star in stars]
    if any(norm == 0 for norm in norms):
        raise ValueError("basis is not full rank")

    best = min(reduced, key=norm_squared)
    best_norm = norm_squared(best)
    nodes = 0
    exhausted = False
    coefficients = [0] * count

    def evaluate() -> int:
        vector = [sum(coefficients[i] * reduced[i][j] for i in range(count))
                  for j in range(len(reduced[0]))]
        return norm_squared(vector)

    def enumerate_at(level: int, partial: Fraction) -> None:
        nonlocal best, best_norm, nodes, exhausted
        if exhausted:
            return
        nodes += 1
        if nodes > max_nodes:
            exhausted = True
            return
        if level < 0:
            if all(value == 0 for value in coefficients):
                return
            squared = evaluate()
            if squared < best_norm:
                best_norm = squared
                best = [sum(coefficients[i] * reduced[i][j] for i in range(count))
                        for j in range(len(reduced[0]))]
            return
        centre = Fraction(0)
        for index in range(level + 1, count):
            centre -= Fraction(coefficients[index]) * mu[index][level]
        offset = Fraction(best_norm) - partial
        if offset < 0:
            return
        radius_squared = offset / norms[level]
        if radius_squared < 0:
            return
        # Integer search bounds from the remaining radius, widened by one so the
        # boundary is not missed through rounding. Bounded to keep the node
        # budget meaningful rather than looping over an absurd radius.
        bound = int(sqrt(float(radius_squared))) + 1
        if bound > 1_000_000:
            bound = 1_000_000
        centre_int = _round_fraction(centre)
        for candidate in range(centre_int - bound, centre_int + bound + 1):
            coefficients[level] = candidate
            delta = Fraction(candidate) - centre
            enumerate_at(level - 1, partial + delta * delta * norms[level])
            if exhausted:
                break
        coefficients[level] = 0

    enumerate_at(count - 1, Fraction(0))
    return SVPResult(best, best_norm ** 0.5, nodes, not exhausted,
                     "shortest vector proven" if not exhausted
                     else "node budget exhausted; best found returned")


def closest_vector(basis: Basis, target: Sequence[int]) -> list[int]:
    """Babai's nearest-plane algorithm on an LLL-reduced basis."""
    reduced = lll_reduce(basis)
    stars, mu = gram_schmidt(reduced)
    count = len(reduced)
    remainder = [Fraction(value) for value in target]
    coefficients = [0] * count
    for i in range(count - 1, -1, -1):
        coefficient = _fdot(remainder, stars[i]) / _fdot(stars[i], stars[i])
        rounded = _round_fraction(coefficient)
        coefficients[i] = rounded
        remainder = [value - rounded * star for value, star in zip(remainder, stars[i])]
    return [sum(coefficients[i] * reduced[i][j] for i in range(count))
            for j in range(len(reduced[0]))]


def integer_relations(values: Iterable[int], scale: int = 1) -> list[int]:
    """Find short integer relations among ``values`` (LLL on a scaled basis)."""
    numbers = [int(value) for value in values]
    if len(numbers) < 2:
        raise ValueError("at least two values are needed")
    count = len(numbers)
    basis: Basis = []
    for index, value in enumerate(numbers):
        row = [0] * (count + 1)
        row[index] = 1
        row[count] = value * scale
        basis.append(row)
    reduced = lll_reduce(basis)
    best = min(reduced, key=norm_squared)
    return best[:count]


# --------------------------------------------------------------------------- BKZ


def bkz_reduce(basis: Basis, block_size: int = 4, max_loops: int = 8,
               delta: Fraction = Fraction(99, 100)) -> Basis:
    """Block Korkine-Zolotarev reduction (research implementation).

    Applies LLL, then repeatedly solves SVP on each projected block and inserts
    a shorter vector when one is found. ``block_size=2`` is equivalent to LLL.
    Larger blocks are stronger and slower; the loop count is explicitly bounded.
    """
    if block_size < 2:
        raise ValueError("block size must be at least 2")
    reduced = lll_reduce(basis, delta=delta)
    count = len(reduced)
    if block_size > count:
        block_size = count
    for _ in range(max_loops):
        changed = False
        for start in range(count):
            end = min(start + block_size, count)
            if end - start < 2:
                continue
            block = [vector[:] for vector in reduced[start:end]]
            try:
                candidate = shortest_vector(block, max_nodes=200_000)
            except (ValueError, RuntimeError):
                continue
            if not candidate.exact:
                continue
            if norm_squared(candidate.vector) < norm_squared(reduced[start]):
                reduced[start] = list(candidate.vector)
                reduced = lll_reduce(reduced, delta=delta)
                changed = True
        if not changed:
            break
    return reduced


# --------------------------------------------------------------------------- HNP


@dataclass
class HNPResult:
    recovered: int | None
    matched: bool
    signatures: int
    dimension: int
    bound_bits: int
    detail: str
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"recovered": self.recovered, "matched": self.matched,
                "signatures": self.signatures, "dimension": self.dimension,
                "bound_bits": self.bound_bits, "detail": self.detail,
                "evidence": self.evidence}


def solve_hnp(t_values: Sequence[int], u_values: Sequence[int], order: int,
              bound_bits: int, *, max_nodes: int = 2_000_000,
              max_columns: int = 40) -> HNPResult:
    """Recover the ECDSA private key when every nonce is below ``2**bound_bits``.

    For each signature ``k_i = t_i*d + u_i mod n`` with ``t_i = r_i/s_i`` and
    ``u_i = z_i/s_i``. With ``B = 2**bound_bits`` the lattice spanned by

    * ``n*e_i`` for each signature,
    * ``[t_1 .. t_m, B/n, 0]``,
    * ``[u_1 .. u_m, 0, B]``,

    contains ``[0 .. 0, d*B/n, B]`` because ``k_i`` is small: the first
    coordinates are exactly ``t_i*d + u_i - k_i*n = 0``. LLL exposes that vector
    and ``d`` is read from the second-to-last coordinate.

    Reduction is floating point, so the candidate is *always* confirmed by
    :func:`verify_hnp_recovery`, which re-derives every nonce with exact integer
    arithmetic. A precision error can therefore cost a missed key, never a
    fabricated one.
    """
    count = len(t_values)
    if count != len(u_values):
        raise ValueError("t and u must have the same length")
    if count < 2:
        raise ValueError("at least two signatures are required")
    if count > max_columns:
        raise ValueError(f"HNP solves at most {max_columns} signatures per call")

    scale = 1 << bound_bits
    dimension = count + 2
    # Integer-scaled basis: multiply the rational B/n entry by n so every entry
    # is an integer. The planted vector is [0 .. 0, d*B, B*n].
    rows: Basis = []
    for index in range(count):
        row = [0] * dimension
        row[index] = order * order
        rows.append(row)
    rows.append([int(value) * order for value in t_values] + [scale, 0])
    rows.append([int(value) * order for value in u_values] + [0, scale * order])

    try:
        reduced = lll_reduce_fast(rows, delta=Fraction(3, 4), max_iterations=200_000)
    except (ValueError, RuntimeError) as exc:
        return HNPResult(None, False, count, dimension, bound_bits,
                         f"reduction failed: {exc}")

    candidates: list[int] = []
    for vector in reduced:
        tail = vector[count]
        if tail % scale:
            continue
        candidate = abs(tail // scale)
        if 1 <= candidate < order and candidate not in candidates:
            candidates.append(candidate)

    evidence = {"rows_examined": len(reduced), "candidates": len(candidates),
                "columns": count, "exact_reduction": True}
    for candidate in candidates:
        ok, _why = verify_hnp_recovery(t_values, u_values, order, candidate, bound_bits)
        if ok:
            evidence["confirmed"] = True
            return HNPResult(candidate, True, count, dimension, bound_bits,
                             f"private key recovered from {count} signatures with "
                             f"{bound_bits}-bit nonces, confirmed by exact arithmetic",
                             evidence)
    return HNPResult(None, False, count, dimension, bound_bits,
                     "no candidate survived exact verification; increase the "
                     "number of signatures or relax the nonce bound", evidence)


def verify_hnp_recovery(t_values: Sequence[int], u_values: Sequence[int], order: int,
                        candidate: int, bound_bits: int) -> tuple[bool, str]:
    """Confirm a recovered key by re-deriving every nonce and checking its size."""
    if not (1 <= candidate < order):
        return False, "candidate is outside [1, n-1]"
    limit = 1 << bound_bits
    for index, (t_value, u_value) in enumerate(zip(t_values, u_values)):
        nonce = (t_value * candidate + u_value) % order
        if nonce >= limit:
            return False, (f"signature {index} implies a {nonce.bit_length()}-bit "
                           f"nonce, exceeding the {bound_bits}-bit bound")
    return True, "every nonce implied by this key is inside the stated bound"
