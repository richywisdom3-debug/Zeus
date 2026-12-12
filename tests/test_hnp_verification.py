"""HNP rigour: reproducibility, success rates, independent confirmation, failures."""
from __future__ import annotations

import pytest

from zeus import hnp_verification as hv
from zeus import lattice as lat


def test_named_datasets_are_byte_for_byte_reproducible():
    first = hv.dataset("small-unbiased-6sig")
    second = hv.dataset("small-unbiased-6sig")
    assert first == second
    modulus, t_values, u_values, private = first
    assert modulus == hv.SMALL_MODULUS
    assert len(t_values) == len(u_values) == 6
    # The recorded key must satisfy every equation: t*d + u == k (mod n).
    nonces = [(t * private + u) % modulus for t, u in zip(t_values, u_values)]
    assert all(0 < nonce < modulus for nonce in nonces)
    assert len(set(nonces)) == len(nonces)


def test_keys_parameter_gives_independent_instances():
    base = hv.dataset("small-unbiased-6sig")
    other = hv.dataset("small-unbiased-6sig", key=1)
    assert base[1:] != other[1:]


def test_independent_check_accepts_the_true_key_and_rejects_neighbours():
    modulus, t_values, u_values, private = hv.dataset("p256-48bit-5sig")
    ok, nonces = hv.independent_nonce_check(modulus, t_values, u_values, private, 48)
    assert ok is True
    assert all(nonce < (1 << 48) for nonce in nonces)
    for wrong in (private + 1, private - 1, private ^ 0xFF):
        ok, bad = hv.independent_nonce_check(modulus, t_values, u_values, wrong, 48)
        assert ok is False, f"{wrong:#x} accepted"


def test_independent_check_rejects_repeated_nonces():
    modulus = 101
    # A degenerate instance where two equations imply the same nonce.
    t_values, u_values = [3, 3], [7, 7]
    ok, nonces = hv.independent_nonce_check(modulus, t_values, u_values, 5, 0)
    assert nonces[0] == nonces[1]
    assert ok is False


@pytest.mark.parametrize("name,bias", [
    ("small-unbiased-6sig", True),
    ("small-weak-bias-6sig", True),
])
def test_unbiased_datasets_never_produce_a_fabricated_key(name, bias):
    """No bias means no short vector, and the solver must say so."""
    modulus, t_values, u_values, _private = hv.dataset(name)
    result = lat.solve_hnp(t_values, u_values, modulus, 20)
    assert result.recovered is None
    assert "no candidate survived" in result.detail
    assert result.evidence.get("confirmed") is None


def test_too_few_signatures_is_reported_not_guessed():
    modulus, t_values, u_values, _private = hv.dataset("small-weak-bias-6sig")
    with pytest.raises(ValueError):
        lat.solve_hnp(t_values[:1], u_values[:1], modulus, 40)
    with pytest.raises(ValueError):
        lat.solve_hnp(t_values[:3], u_values[:2], modulus, 40)


def test_sweep_records_attempts_successes_and_errors():
    sweep = hv.sweep(names=["small-unbiased-6sig"], keys=[None, 1])
    assert sweep.attempts == 2
    assert sweep.successes == 0
    assert sweep.rate == 0.0
    assert "0/2" in sweep.summary()
    assert "sample size 2" in sweep.summary()
    assert sweep.by_dataset() == {"small-unbiased-6sig": "0/2"}


def test_sweep_reports_a_real_recovery_with_two_independent_checks():
    sweep = hv.sweep(names=["p256-48bit-5sig"], keys=[1])
    assert sweep.attempts == 1
    trial = sweep.trials[0]
    assert trial.recovered is True
    assert trial.correct is True, trial.detail
    assert "independent check passed" in trial.detail
    assert 0.0 < trial.elapsed < 120.0
    assert trial.dimension == 7


def test_every_dataset_entry_documents_its_parameters():
    for name, spec in hv.DATASETS.items():
        payload = spec.as_dict()
        assert payload["modulus_bits"] >= 61
        assert payload["signatures"] >= 4
        assert spec.note and spec.seed >= 0
        assert name == spec.name
