"""Lattice framework tests: LLL invariants, SVP/CVP, integer relations, HNP.

These tests check mathematical properties (same lattice, reduced basis, optimal
short vector) rather than comparing against hard-coded output, apart from one
classic textbook reduction.
"""
from __future__ import annotations

from fractions import Fraction

import pytest

from zeus import ecdsa_engine as ec
from zeus import lattice as lat


# ------------------------------------------------------------------ LLL
def test_lll_reproduces_the_classic_textbook_example():
    basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    reduced = lat.lll_reduce(basis)
    ok, why = lat.is_lll_reduced(reduced)
    assert ok, why
    expected = sorted([[0, 1, 0], [1, 0, 1], [-1, 0, 2]])
    assert sorted(reduced) == expected


def test_lll_preserves_the_lattice_determinant():
    basis = [[4, 1, 0], [1, 3, 1], [0, 1, 5]]
    reduced = lat.lll_reduce(basis)
    assert lat.determinant_absolute(basis) == lat.determinant_absolute(reduced)
    ok, why = lat.is_lll_reduced(reduced)
    assert ok, why


def test_lll_shortens_the_first_vector():
    basis = [[10, 1], [1, 10]]
    reduced = lat.lll_reduce(basis)
    assert lat.norm_squared(reduced[0]) <= lat.norm_squared(basis[0])
    assert lat.determinant_absolute(basis) == lat.determinant_absolute(reduced)


def test_lll_rejects_invalid_input():
    with pytest.raises(ValueError):
        lat.lll_reduce([[1, 2], [3]])
    with pytest.raises(ValueError):
        lat.lll_reduce([[2, 0], [0, 2]], delta=Fraction(1, 2))
    with pytest.raises(ValueError):
        lat.gram_schmidt([[1, 2], [2, 4]])


def test_lll_accepts_a_large_delta_and_stays_reduced():
    basis = [[7, 3, 1], [2, 9, 4], [1, 1, 8]]
    reduced = lat.lll_reduce(basis, delta=Fraction(99, 100))
    ok, why = lat.is_lll_reduced(reduced, delta=Fraction(99, 100))
    assert ok, why


# ------------------------------------------------------------------ SVP / CVP
def test_shortest_vector_finds_the_optimum_in_two_dimensions():
    result = lat.shortest_vector([[4, 1], [1, 3]])
    assert result.exact
    assert lat.norm_squared(result.vector) == 10
    assert sorted(abs(value) for value in result.vector) == [1, 3]


def test_shortest_vector_never_returns_zero():
    result = lat.shortest_vector([[2, 0], [0, 2]])
    assert result.vector != [0, 0]
    assert lat.norm_squared(result.vector) == 4


def test_closest_vector_solves_the_integer_lattice_case():
    assert lat.closest_vector([[1, 0], [0, 1]], [3, -2]) == [3, -2]
    # Four points of 2Z^2 tie at distance sqrt(2) from (3, -5); any is correct.
    nearest = lat.closest_vector([[2, 0], [0, 2]], [3, -5])
    assert lat.norm_squared([nearest[0] - 3, nearest[1] + 5]) == 2


def test_integer_relations_recovers_a_planted_relation():
    values = [100, 70, 10]  # 2*100 - 3*70 + 1*10 == 0
    relation = lat.integer_relations(values)
    assert any(relation)
    assert sum(a * b for a, b in zip(relation, values)) == 0


def test_determinant_of_singular_basis_is_zero():
    assert lat.determinant_absolute([[1, 2], [2, 4]]) == 0


# ------------------------------------------------------------------ BKZ
def test_bkz_preserves_the_lattice_and_is_at_least_lll_reduced():
    basis = [[10, 3, 2], [3, 11, 5], [2, 5, 12]]
    reduced = lat.bkz_reduce(basis, block_size=3, max_loops=4)
    ok, why = lat.is_lll_reduced(reduced)
    assert ok, why
    assert lat.determinant_absolute(basis) == lat.determinant_absolute(reduced)


def test_bkz_rejects_a_tiny_block():
    with pytest.raises(ValueError):
        lat.bkz_reduce([[1, 0], [0, 1]], block_size=1)


# ------------------------------------------------------------------ HNP
def _biased_signatures(curve, d: int, count: int, bound_bits: int,
                       seed: int = 1234):
    """Synthetic dataset: every nonce is a fixed-size small integer."""
    import random

    rng = random.Random(seed)
    t_values, u_values = [], []
    for index in range(count):
        nonce = rng.randrange(1, 1 << bound_bits)
        message = f"synthetic message {index}".encode()
        r, s = ec.sign(message, d, curve, k=nonce)
        z = ec._hash_int(message, curve)
        s_inv = ec.inv_mod(s, curve.n)
        t_values.append((r * s_inv) % curve.n)
        u_values.append((z * s_inv) % curve.n)
    return t_values, u_values


@pytest.mark.parametrize("bound_bits,count", [(64, 6)])
def test_hnp_recovers_a_key_from_biased_nonces(bound_bits, count):
    """Real P-256 key recovery from synthetic 64-bit nonces.

    Dimension 8 keeps exact reduction tractable (about 13 s). Larger instances
    recover too but scale steeply; ``tools/bench_hnp_small.py`` records the
    measured cost per dimension.
    """
    curve = ec.CURVES["P-256"]
    d = 0x00C0FFEE1234567890ABCDEF
    t_values, u_values = _biased_signatures(curve, d, count, bound_bits)

    result = lat.solve_hnp(t_values, u_values, curve.n, bound_bits)
    assert result.recovered is not None, result.detail
    assert result.recovered == d, (
        f"recovered {hex(result.recovered)} but expected {hex(d)}")
    ok, why = lat.verify_hnp_recovery(t_values, u_values, curve.n,
                                      result.recovered, bound_bits)
    assert ok, why


def test_hnp_reports_failure_honestly_on_unbiased_nonces():
    """Without a bias there is no short vector; the solver must not invent one.

    Uses a 61-bit synthetic modulus so exact reduction stays fast; the math is
    the same Hidden Number Problem, only the group is smaller.
    """
    import random

    rng = random.Random(99)
    modulus = (1 << 61) - 1
    d = rng.randrange(1, modulus)
    t_values, u_values = [], []
    for _index in range(6):
        t = rng.randrange(1, modulus)
        nonce = rng.randrange(1, modulus)  # full range: no bias to exploit
        u_values.append((nonce - t * d) % modulus)
        t_values.append(t)
    result = lat.solve_hnp(t_values, u_values, modulus, 20)
    assert result.recovered is None
    assert "no candidate survived" in result.detail


def test_verify_hnp_recovery_rejects_a_wrong_candidate():
    curve = ec.CURVES["P-256"]
    d = 0xABCDEF
    t_values, u_values = _biased_signatures(curve, d, 12, 16)
    ok, _why = lat.verify_hnp_recovery(t_values, u_values, curve.n, d + 1, 16)
    assert ok is False


def test_incremental_reduction_matches_the_reference_implementation():
    """The fast reducer must produce a genuinely LLL-reduced basis.

    It originally corrupted b*_k during size reduction, which silently produced
    non-reduced output, so this comparison is a permanent regression guard.
    """
    import random

    rng = random.Random(17)
    checked = 0
    for _trial in range(40):
        count = rng.randint(2, 6)
        width = rng.randint(count, 7)
        basis = [[rng.randint(-30, 30) for _ in range(width)] for _ in range(count)]
        try:
            reference = lat.lll_reduce(basis)
            fast = lat.lll_reduce_fast(basis)
        except ValueError:
            continue
        checked += 1
        assert lat.is_lll_reduced(fast)[0], lat.is_lll_reduced(fast)[1]
        assert (min(lat.norm_squared(v) for v in fast)
                <= min(lat.norm_squared(v) for v in reference))
    assert checked >= 20
