"""LLL scalability: precision guarding, measured curve, independent validation.

Claims under test: the reducer is exact (no silent rounding), it refuses rather
than guesses when coefficients outgrow the budget, and the reported cost curve is
measured data — every row independently verified as LLL-reduced.
"""
from __future__ import annotations

from fractions import Fraction

import pytest

from zeus.lattice import (
    LatticePrecisionError, LllBenchmark, benchmark_lll, is_lll_reduced,
    lll_reduce, lll_reduce_fast, signed_basis,
)


def test_signed_basis_has_the_shape_hnp_produces():
    basis = signed_basis(6, bits=32, seed=3)
    assert len(basis) == 6
    assert all(len(row) == 7 for row in basis)
    # Integral, and the left block is diagonal.
    assert all(row[i] == 0 for row in basis for i in range(6)
               if i != basis.index(row))


def test_fast_and_reference_reducers_agree():
    basis = signed_basis(8, bits=16, seed=11)
    fast = lll_reduce_fast(basis)
    reference = lll_reduce(basis)
    assert is_lll_reduced(fast)[0]
    # Same reduced basis up to ordering/normalisation: compare the Gram-Schmidt
    # norms, which is what "reduced" means.
    from zeus.lattice import gram_schmidt
    fast_stars, _ = gram_schmidt(fast)
    ref_stars, _ = gram_schmidt(reference)
    fast_norms = sorted(round(float(sum(x * x for x in star)), 6) for star in fast_stars)
    ref_norms = sorted(round(float(sum(x * x for x in star)), 6) for star in ref_stars)
    assert fast_norms == pytest.approx(ref_norms, rel=1e-9)


def test_precision_budget_is_refused_not_rounded():
    basis = signed_basis(32, bits=64, seed=7)
    with pytest.raises(LatticePrecisionError, match="no longer tractable"):
        lll_reduce_fast(basis, max_denominator=1 << 256)


def test_missing_precision_never_yields_a_result():
    """A refused reduction must raise, never return a plausible-looking basis."""
    basis = signed_basis(24, bits=64, seed=7)
    try:
        reduced = lll_reduce_fast(basis, max_denominator=1 << 64)
    except LatticePrecisionError:
        return
    pytest.fail(f"returned {len(reduced)} vectors despite an impossible budget")


def test_result_is_exact_integers():
    basis = signed_basis(12, bits=48, seed=5)
    reduced = lll_reduce_fast(basis)
    assert all(isinstance(value, int) for row in reduced for value in row)
    assert is_lll_reduced(reduced)[0]


def test_determinant_is_preserved_by_reduction():
    from zeus.lattice import determinant_absolute

    basis = signed_basis(6, bits=24, seed=2)
    square = [row[:-1] for row in basis]
    reduced = lll_reduce_fast(basis)
    square_reduced = [row[:-1] for row in reduced]
    assert determinant_absolute(square) == determinant_absolute(square_reduced)


def test_benchmark_measures_each_dimension_and_verifies_it():
    rows = benchmark_lll([8, 16], seed=7)
    assert [row.dimension for row in rows] == [8, 16]
    for row in rows:
        assert isinstance(row, LllBenchmark)
        assert row.seconds > 0 and row.peak_kb > 0
        assert row.verified is True, row.condition
        assert row.precision_bits > 0


def test_benchmark_records_refusal_instead_of_stopping():
    rows = benchmark_lll([8, 32], seed=7)
    # Whatever happens, every requested dimension produces a row.
    assert len(rows) == 2
    assert all(isinstance(row.seconds, float) for row in rows)


def test_benchmark_reports_measured_precision_growth():
    rows = benchmark_lll([16, 24], seed=7)
    first, second = rows
    # Measured: precision grows by ~128 bits per dimension on this basis family.
    growth = (second.precision_bits - first.precision_bits) / (24 - 16)
    assert 100 <= growth <= 160, f"unexpected precision growth {growth} bits/dim"


def test_benchmark_time_budget_stops_the_sweep():
    rows = benchmark_lll([16, 24, 32], seed=7, max_seconds=0.0)
    assert len(rows) == 1


def test_fdot_hook_is_restored_after_a_benchmark():
    import zeus.lattice as module

    original = module._fdot
    benchmark_lll([8], seed=7)
    assert module._fdot is original


def test_delta_bounds_are_still_enforced():
    basis = signed_basis(4, bits=8, seed=1)
    for bad in (Fraction(1, 2), Fraction(0), Fraction(3, 2)):
        with pytest.raises(ValueError):
            lll_reduce_fast(basis, delta=bad)
