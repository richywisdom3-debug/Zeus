"""Real post-quantum crypto: ML-KEM, ML-DSA and SLH-DSA through pqcrypto.

These tests exercise the actual primitives â€” key generation, encapsulation and
decapsulation, signing and verification, and tamper rejection â€” and check them
against the FIPS 203/204/205 size constants. A toy implementation would satisfy
none of that, which is the point of testing it this way.
"""
from __future__ import annotations

import pytest

from zeus import pqc

pytestmark = pytest.mark.skipif(
    not pqc.BACKEND_AVAILABLE,
    reason=f"post-quantum backend unavailable: {pqc.BACKEND_REASON}")


# --------------------------------------------------------------------- backend
def test_backend_reports_its_real_version():
    status = pqc.backend_status()
    assert status["available"] is True
    assert "pqcrypto" in status["detail"]
    assert set(status["kem"]) >= {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
    assert "ML-DSA-44" in status["signatures"]
    assert any(name.startswith("SLH-DSA") for name in status["signatures"])


# ---------------------------------------------------------------------- ML-KEM
@pytest.mark.parametrize("variant,ek,dk,ct", [
    ("ML-KEM-512", 800, 1632, 768),
    ("ML-KEM-768", 1184, 2400, 1088),
    ("ML-KEM-1024", 1568, 3168, 1568),
])
def test_ml_kem_key_and_ciphertext_sizes_match_fips_203(variant, ek, dk, ct):
    kem = pqc.kem_factory(variant)
    pair = kem.keygen()
    assert len(pair.public_key) == ek
    assert len(pair.secret_key) == dk
    capsule = kem.encapsulate(pair.public_key)
    assert len(capsule.ciphertext) == ct
    assert len(capsule.shared_secret) == 32


@pytest.mark.parametrize("variant", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_ml_kem_round_trip_recovers_the_same_secret(variant):
    kem = pqc.kem_factory(variant)
    pair = kem.keygen()
    capsule = kem.encapsulate(pair.public_key)
    assert kem.decapsulate(pair.secret_key, capsule.ciphertext) == capsule.shared_secret


def test_two_encapsulations_are_independent():
    kem = pqc.kem_factory("ML-KEM-768")
    pair = kem.keygen()
    first = kem.encapsulate(pair.public_key)
    second = kem.encapsulate(pair.public_key)
    assert first.shared_secret != second.shared_secret
    assert first.ciphertext != second.ciphertext
    # Both still decapsulate correctly: encapsulation is randomised, not broken.
    assert kem.decapsulate(pair.secret_key, first.ciphertext) == first.shared_secret
    assert kem.decapsulate(pair.secret_key, second.ciphertext) == second.shared_secret


def test_tampered_ciphertext_does_not_yield_the_original_secret():
    kem = pqc.kem_factory("ML-KEM-768")
    pair = kem.keygen()
    capsule = kem.encapsulate(pair.public_key)
    tampered = bytearray(capsule.ciphertext)
    tampered[100] ^= 0xFF
    # ML-KEM uses implicit rejection: decapsulation succeeds but produces a
    # different secret, so a corrupted channel never yields the session key.
    recovered = kem.decapsulate(pair.secret_key, bytes(tampered))
    assert recovered != capsule.shared_secret


def test_unknown_kem_variant_is_refused():
    with pytest.raises(ValueError, match="unknown"):
        pqc.kem_factory("ML-KEM-999")


# ---------------------------------------------------------------------- ML-DSA
@pytest.mark.parametrize("variant,pk,sig", [
    ("ML-DSA-44", 1312, 2420),
    ("ML-DSA-65", 1952, 3309),
    ("ML-DSA-87", 2592, 4627),
])
def test_ml_dsa_sizes_match_fips_204(variant, pk, sig):
    signer = pqc.signature_factory(variant)
    pair = signer.keygen()
    assert len(pair.public_key) == pk
    message = b"ZEUS post-quantum signature test"
    result = signer.sign(pair.secret_key, message)
    assert len(result.signature) == sig
    assert signer.verify(pair.public_key, message, result.signature) is True


def test_ml_dsa_rejects_a_modified_message():
    signer = pqc.signature_factory("ML-DSA-65")
    pair = signer.keygen()
    result = signer.sign(pair.secret_key, b"original")
    # A well-formed signature that does not match returns False; only a
    # wrong-length signature is an error (see the empty-signature test).
    assert signer.verify(pair.public_key, b"modified", result.signature) is False


def test_ml_dsa_rejects_a_modified_signature():
    signer = pqc.signature_factory("ML-DSA-65")
    pair = signer.keygen()
    result = signer.sign(pair.secret_key, b"payload")
    broken = bytearray(result.signature)
    broken[10] ^= 0x01
    assert signer.verify(pair.public_key, b"payload", bytes(broken)) is False


def test_ml_dsa_rejects_a_foreign_key():
    signer = pqc.signature_factory("ML-DSA-44")
    mine, other = signer.keygen(), signer.keygen()
    result = signer.sign(mine.secret_key, b"payload")
    assert signer.verify(other.public_key, b"payload", result.signature) is False


def test_keypair_repr_redacts_secret_material():
    kem = pqc.kem_factory("ML-KEM-512")
    pair = kem.keygen()
    text = repr(pair)
    assert pair.secret_key.hex() not in text
    assert str(list(pair.secret_key[:16])) not in text


# -------------------------------------------------------------------- SLH-DSA
@pytest.mark.parametrize("variant,sig", [
    ("SLH-DSA-SHA2-128s", 7856),
    ("SLH-DSA-SHAKE-128f", 17088),
])
def test_slh_dsa_signature_sizes_match_fips_205(variant, sig):
    signer = pqc.signature_factory(variant)
    pair = signer.keygen()
    result = signer.sign(pair.secret_key, b"stateless hash signature")
    assert len(result.signature) == sig
    assert signer.verify(pair.public_key, b"stateless hash signature",
                         result.signature) is True


def test_slh_dsa_rejects_tampering():
    signer = pqc.signature_factory("SLH-DSA-SHA2-128s")
    pair = signer.keygen()
    result = signer.sign(pair.secret_key, b"message")
    assert signer.verify(pair.public_key, b"other message", result.signature) is False


def test_wrong_length_signature_is_an_error_not_a_false_verdict():
    """Distinguish 'invalid signature' (False) from 'not a signature' (error)."""
    signer = pqc.signature_factory("ML-DSA-65")
    pair = signer.keygen()
    with pytest.raises(pqc.PqcError, match="FIPS 204"):
        signer.verify(pair.public_key, b"payload", b"too short")


# ----------------------------------------------------------------- size checks
def test_size_validators_accept_real_output_and_reject_wrong_lengths():
    kem = pqc.kem_factory("ML-KEM-768")
    pair = kem.keygen()
    capsule = kem.encapsulate(pair.public_key)
    ok, problems = pqc.validate_ml_kem_sizes(
        "ML-KEM-768", ek=len(pair.public_key), dk=len(pair.secret_key),
        ct=len(capsule.ciphertext), ss=len(capsule.shared_secret))
    assert ok is True and problems == []
    ok, problems = pqc.validate_ml_kem_sizes(
        "ML-KEM-768", ek=100, dk=len(pair.secret_key),
        ct=len(capsule.ciphertext), ss=len(capsule.shared_secret))
    assert ok is False and problems

    signer = pqc.signature_factory("ML-DSA-65")
    spair = signer.keygen()
    ok, _ = pqc.validate_ml_dsa_sizes("ML-DSA-65", pk=len(spair.public_key), sig=3309)
    assert ok is True
    ok, problems = pqc.validate_ml_dsa_sizes("ML-DSA-65", pk=10, sig=3309)
    assert ok is False and problems


# --------------------------------------------------------------------- hybrid
def test_hybrid_exchange_agrees_and_binds_both_halves():
    pair = pqc.hybrid_keygen("ML-KEM-768")
    capsule = pqc.hybrid_encapsulate(pair.x25519_public, pair.kem.public_key)
    recovered = pqc.hybrid_decapsulate(pair, capsule.x25519_public,
                                       capsule.ciphertext)
    assert recovered == capsule.shared_secret
    assert len(capsule.shared_secret) == 32


def test_hybrid_combine_is_not_a_bare_concatenation():
    left, right = b"\x01" * 32, b"\x02" * 32
    combined = pqc.hybrid_combine(left, right)
    assert len(combined) == 32
    assert combined not in (left, right)
    # Order- and context-sensitive: swapping the halves changes the key.
    assert pqc.hybrid_combine(right, left) != combined
    assert pqc.hybrid_combine(left, right, context=b"other") != combined


# ------------------------------------------------------------------ self test
def test_self_test_runs_every_primitive_and_passes():
    result = pqc.self_test()
    rendered = result.render()
    assert "[fail]" not in rendered, rendered
    assert "ML-KEM" in rendered and "ML-DSA" in rendered and "SLH-DSA" in rendered
    assert "PASS" in rendered.upper()

