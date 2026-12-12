"""ECDSA engine verification: independent math, cross-checked against a library.

Every assertion here is either a property of the curve (G on curve, n*G = O),
a round-trip, a negative case, or a differential comparison with the installed
``cryptography`` package. The differential tests matter: they prove the hand
written arithmetic agrees with a widely reviewed implementation.
"""
from __future__ import annotations

import pytest

from zeus import ecdsa_engine as ec

CURVE_NAMES = ["secp256k1", "P-256", "P-384", "P-521"]


# ------------------------------------------------------------------ parameters
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_base_point_is_on_the_curve(name):
    curve = ec.CURVES[name]
    assert curve.contains(curve.G)
    assert (curve.gy * curve.gy) % curve.p == (
        pow(curve.gx, 3, curve.p) + curve.a * curve.gx + curve.b) % curve.p


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_generator_has_order_n(name):
    curve = ec.CURVES[name]
    assert ec.scalar_mult(curve.n, curve.G, curve) is None
    assert ec.scalar_mult(1, curve.G, curve) == curve.G
    assert ec.scalar_mult(curve.n - 1, curve.G, curve) == ec.negate(curve.G, curve)


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_curve_order_is_prime_and_cofactor_one(name):
    """h = 1 is what lets validate_point skip the subgroup multiplication."""
    curve = ec.CURVES[name]
    assert curve.h == 1
    assert _is_probable_prime(curve.n)


def _is_probable_prime(value: int) -> bool:
    if value < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if value % small == 0:
            return value == small
    d, r = value - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for base in (2, 3, 5, 7, 11, 13, 17):
        x = pow(base, d, value)
        if x in (1, value - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, value)
            if x == value - 1:
                break
        else:
            return False
    return True


# ------------------------------------------------------------------ group law
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_group_law_is_consistent(name):
    curve = ec.CURVES[name]
    g = curve.G
    two = ec.point_add(g, g, curve)
    assert two == ec.point_double(g, curve)
    three_a = ec.point_add(two, g, curve)
    three_b = ec.scalar_mult(3, g, curve)
    assert three_a == three_b
    # commutativity and associativity on a small sample
    four = ec.point_add(two, two, curve)
    assert ec.point_add(two, three_a, curve) == ec.point_add(four, g, curve)
    assert ec.point_add(g, two, curve) == ec.point_add(two, g, curve)
    # P + (-P) = O, P + O = P
    assert ec.point_add(g, ec.negate(g, curve), curve) is None
    assert ec.point_add(None, g, curve) == g
    assert ec.scalar_mult(0, g, curve) is None


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_distributive_scalar_multiplication(name):
    curve = ec.CURVES[name]
    a, b = 12345, 67890
    left = ec.scalar_mult(a + b, curve.G, curve)
    right = ec.point_add(ec.scalar_mult(a, curve.G, curve),
                         ec.scalar_mult(b, curve.G, curve), curve)
    assert left == right


# ------------------------------------------------------------------ key validation
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_key_generation_and_validation(name):
    curve = ec.CURVES[name]
    d = 0x1234567890ABCDEF1234567890ABCDEF
    point = ec.public_key(d, curve)
    ok, why = ec.validate_keypair(d, point, curve)
    assert ok, why
    assert ec.validate_private_key(0, curve)[0] is False
    assert ec.validate_private_key(curve.n, curve)[0] is False
    assert ec.validate_private_key(-1, curve)[0] is False


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_off_curve_point_is_rejected(name):
    curve = ec.CURVES[name]
    bad = (curve.gx, (curve.gy + 1) % curve.p)
    ok, why = ec.validate_point(bad, curve)
    assert not ok and "not on the curve" in why
    assert ec.validate_point(None, curve)[0] is False


# ------------------------------------------------------------------ sign / verify
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_sign_and_verify_round_trip(name):
    curve = ec.CURVES[name]
    d = 0xC0FFEE0123456789ABCDEF
    point = ec.public_key(d, curve)
    message = b"ZEUS independent ECDSA verification"
    r, s = ec.sign(message, d, curve)
    result = ec.verify(message, point, r, s, curve)
    assert result.valid, result.reason
    assert ec.verify(message + b"!", point, r, s, curve).valid is False


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_deterministic_nonce_is_reproducible(name):
    curve = ec.CURVES[name]
    d = 0xDEADBEEF
    first = ec.sign(b"same message", d, curve)
    second = ec.sign(b"same message", d, curve)
    assert first == second
    assert ec.sign(b"other message", d, curve) != first


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_tampered_components_are_rejected(name):
    curve = ec.CURVES[name]
    d = 0xABCDEF123456
    point = ec.public_key(d, curve)
    message = b"tamper test"
    r, s = ec.sign(message, d, curve)
    assert ec.verify(message, point, r, s, curve).valid
    assert not ec.verify(message, point, r, (s + 1) % curve.n, curve).valid
    assert not ec.verify(message, point, (r + 1) % curve.n, s, curve).valid
    assert not ec.verify(message, point, 0, s, curve).valid
    assert not ec.verify(message, point, r, 0, curve).valid
    assert not ec.verify(message, point, curve.n, s, curve).valid
    assert not ec.verify(message, point, r, curve.n, curve).valid


def test_invalid_curve_name_is_refused():
    with pytest.raises(ValueError):
        ec.curve("P-999")
    assert ec.curve("secp256r1").name == "P-256"
    assert ec.curve("prime256v1").name == "P-256"


# ------------------------------------------------------------------ DER / SEC1
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_der_round_trip(name):
    curve = ec.CURVES[name]
    d = 0x9999888877776666
    r, s = ec.sign(b"der", d, curve)
    der = ec.encode_signature(r, s)
    assert ec.decode_signature(der) == (r, s)
    assert ec.verify_der(b"der", ec.public_key(d, curve), der, curve).valid


def test_der_decoder_rejects_malformed_input():
    for blob in (b"", b"\x30", b"\x30\x00", b"\x31\x06\x02\x01\x01\x02\x01\x01",
                 b"\x30\x06\x02\x01\x01\x02\x01",
                 b"\x30\x07\x02\x02\x00\x01\x02\x01\x01",
                 b"\x30\x06\x02\x01\x01\x02\x01\x01\x00"):
        with pytest.raises(ValueError):
            ec.decode_signature(blob)
    # negative integer
    with pytest.raises(ValueError):
        ec.decode_signature(b"\x30\x06\x02\x01\x80\x02\x01\x01")


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_public_key_encodings_round_trip(name):
    curve = ec.CURVES[name]
    point = ec.public_key(0x1234567890, curve)
    compressed = ec.encode_public_key(point, curve, compressed=True)
    uncompressed = ec.encode_public_key(point, curve, compressed=False)
    assert len(compressed) == curve.size + 1
    assert len(uncompressed) == 2 * curve.size + 1
    assert ec.decode_public_key(compressed, curve) == point
    assert ec.decode_public_key(uncompressed, curve) == point
    with pytest.raises(ValueError):
        ec.decode_public_key(b"\x05" + b"\x00" * curve.size, curve)
    with pytest.raises(ValueError):
        ec.decode_public_key(compressed[:-1], curve)


def test_receiving_point_with_bad_parity_is_rejected():
    curve = ec.CURVES["secp256k1"]
    point = ec.public_key(7, curve)
    compressed = ec.encode_public_key(point, curve, compressed=True)
    flipped = bytes([compressed[0] ^ 1]) + compressed[1:]
    # Flipping the parity byte selects the other root; it is a valid point but
    # not the same key, so decoding must not silently return the original.
    assert ec.decode_public_key(flipped, curve) != point


# ------------------------------------------------------------------ recovery
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_public_key_recovery(name):
    curve = ec.CURVES[name]
    d = 0xFEEDFACE12345678
    point = ec.public_key(d, curve)
    message = b"recover me"
    r, s = ec.sign(message, d, curve)

    # A signature does not pin the sign of R, so recovery returns candidates.
    candidates = ec.recover_public_keys(message, r, s, curve)
    assert point in [candidate for _recid, candidate in candidates]
    assert all(ec.verify(message, key, r, s, curve).valid
               for _recid, key in candidates)

    # With the true recovery id the signer's key is recovered exactly.
    z = ec._hash_int(message, curve)
    k = ec.recover_nonce(r, s, z, d, curve)
    big_r = ec.scalar_mult(k, curve.G, curve)
    recid = (big_r[1] & 1) | (2 if big_r[0] >= curve.n else 0)
    assert ec.recover_public_key(message, r, s, curve, recovery_id=recid) == point
    with pytest.raises(ValueError):
        ec.recover_public_key(message, r, s, curve, recovery_id=7)


# ------------------------------------------------------------------ nonce reuse
@pytest.mark.parametrize("name", CURVE_NAMES)
def test_nonce_reuse_recovers_the_private_key(name):
    curve = ec.CURVES[name]
    d = 0x112233445566778899
    k = 0x0BADF00DCAFEBABE
    m1, m2 = b"first message", b"second message"
    z1 = ec._hash_int(m1, curve)
    z2 = ec._hash_int(m2, curve)
    r1, s1 = ec.sign(m1, d, curve, k=k)
    r2, s2 = ec.sign(m2, d, curve, k=k)
    assert r1 == r2
    recovered = ec.recover_key_from_reuse(r1, s1, z1, s2, z2, curve)
    assert recovered == d
    findings = ec.analyse_nonce_reuse([(r1, s1, z1), (r2, s2, z2)], curve)
    assert findings and findings[0].proven is True
    assert findings[0].severity == "critical"


def test_distinct_nonces_report_no_compromise():
    curve = ec.CURVES["P-256"]
    d = 0x424242
    entries = []
    for index in range(6):
        message = f"message {index}".encode()
        r, s = ec.sign(message, d, curve)
        entries.append((r, s, ec._hash_int(message, curve)))
    assert ec.analyse_nonce_reuse(entries, curve) == []
    report = ec.analyse_signature_set(entries, curve)
    assert report["key_recovered"] is False
    assert "no proven" in report["verdict"]


def test_reuse_with_equal_s_does_not_claim_recovery():
    curve = ec.CURVES["secp256k1"]
    with pytest.raises(ValueError):
        ec.recover_key_from_reuse(5, 7, 11, 7, 13, curve)


def test_known_nonce_statistics_are_labelled_heuristic():
    curve = ec.CURVES["secp256k1"]
    biased = [1, 3, 5, 7, 9, 11, 13, 15, 17, 19]
    findings = ec.analyse_known_nonces(biased, curve)
    assert findings, "strongly biased nonces must raise at least one indicator"
    assert all(finding.proven is False for finding in findings)
    assert all(finding.confidence < 1.0 for finding in findings)


# ------------------------------------------------------------------ differential
crypto = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec as lib_ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    decode_dss_signature, encode_dss_signature,
)

LIBRARY_CURVES = {
    "secp256k1": lib_ec.SECP256K1(),
    "P-256": lib_ec.SECP256R1(),
    "P-384": lib_ec.SECP384R1(),
    "P-521": lib_ec.SECP521R1(),
}


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_our_signature_verifies_in_the_library(name):
    curve = ec.CURVES[name]
    d = 0x5A5A5A5A1234
    message = b"cross-library check"
    r, s = ec.sign(message, d, curve)
    private = lib_ec.derive_private_key(d, LIBRARY_CURVES[name])
    private.public_key().verify(encode_dss_signature(r, s), message,
                                lib_ec.ECDSA(hashes.SHA256()))
    # and the reverse: a library signature must verify in our engine
    lib_sig = private.sign(message, lib_ec.ECDSA(hashes.SHA256()))
    lib_r, lib_s = decode_dss_signature(lib_sig)
    point = ec.public_key(d, curve)
    assert ec.verify(message, point, lib_r, lib_s, curve).valid


@pytest.mark.parametrize("name", CURVE_NAMES)
def test_public_key_encoding_matches_the_library(name):
    d = 0x0F0F0F0F
    private = lib_ec.derive_private_key(d, LIBRARY_CURVES[name])
    ours = ec.public_key(d, ec.CURVES[name])
    uncompressed = ec.encode_public_key(ours, ec.CURVES[name], compressed=False)
    library = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    assert uncompressed == library


def test_library_rejects_our_tampered_signature():
    curve = ec.CURVES["P-256"]
    d = 0x1234
    message = b"tamper"
    r, s = ec.sign(message, d, curve)
    private = lib_ec.derive_private_key(d, LIBRARY_CURVES["P-256"])
    with pytest.raises(Exception):
        private.public_key().verify(encode_dss_signature(r, s + 1), message,
                                    lib_ec.ECDSA(hashes.SHA256()))
