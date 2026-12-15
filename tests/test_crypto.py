"""Cryptographic analysis: honesty of labels, primitives, and the CTF lab."""
from __future__ import annotations

import base64
import os

import pytest

from zeus import crypto_engine as ce
from zeus.crypto_lab import (
    CryptoLab, english_score, known_plaintext, repeating_key_xor, single_byte_xor,
    xor_bytes,
)
from zeus.database import Database

PLAIN = (b"The quick brown fox jumps over the lazy dog. ZEUS analyses supplied "
         b"data only. This sentence exists so the key-length detector has enough "
         b"blocks to work with.")


@pytest.fixture()
def lab(tmp_path) -> CryptoLab:
    db = Database(tmp_path / "zeus.db")
    return CryptoLab(db, audit=lambda event, detail: db.audit("test", event, detail))


# ---------------------------------------------------------------- entropy
def test_entropy_bounds():
    assert ce.shannon_entropy(b"") == 0.0
    assert ce.shannon_entropy(b"A" * 4096) == 0.0
    assert ce.shannon_entropy(bytes(range(256))) == 8.0
    assert 0.0 < ce.shannon_entropy(os.urandom(4096)) <= 8.0


def test_index_of_coincidence_separates_text_from_random():
    english = b"the quick brown fox jumps over the lazy dog again and again"
    assert ce.index_of_coincidence(english) > ce.index_of_coincidence(
        os.urandom(4096))


def test_chi_square_is_low_for_uniform_bytes():
    assert ce.chi_square(os.urandom(8192)) < ce.chi_square(b"A" * 8192)


# ---------------------------------------------------------------- encoding
def test_encoding_detection_labels_structure_confirmed():
    findings = ce.detect_encoding("deadbeef" * 8)
    titles = {finding.title: finding for finding in findings}
    assert titles["Hexadecimal"].kind == "confirmed"


def test_base64_is_only_a_hypothesis():
    payload = base64.b64encode(b"zeus analysis payload").decode()
    findings = ce.detect_encoding(payload)
    b64 = [f for f in findings if f.title == "Base64"]
    assert b64 and b64[0].kind == "hypothesis"
    assert b64[0].confidence < 1.0


def test_encoding_chain_unwraps_nested_layers(lab):
    inner = base64.b64encode(b"the final plaintext").decode().encode()
    outer = base64.b64encode(inner).decode()
    result = lab.classical(outer, "chain")
    assert result["best"]["output"] == "the final plaintext"


# ---------------------------------------------------------------- hashes
def test_hash_identification_is_by_length_only():
    findings = ce.identify_hash("a" * 64)
    assert {f.title for f in findings} >= {"SHA-256", "SHA3-256"}
    assert all(f.kind == "hypothesis" for f in findings)


def test_hash_identification_is_confirmed_for_crypt_formats():
    findings = ce.identify_hash("$2b$12$abcdefghijklmnopqrstuv")
    assert findings and findings[0].title == "bcrypt"
    assert findings[0].kind == "confirmed"


def test_hash_computation_matches_stdlib():
    import hashlib
    digests = ce.compute_hashes(b"zeus")
    assert digests["sha256"] == hashlib.sha256(b"zeus").hexdigest()
    assert digests["sha3_512"] == hashlib.sha3_512(b"zeus").hexdigest()
    assert len(digests["sha256"]) == 64
    assert len(digests["sha3_512"]) == 128


def test_hash_verification_is_only_confirmed_on_match():
    digest = ce.compute_hashes(b"zeus")["sha256"]
    good = ce.verify_hash("sha256", digest, b"zeus")
    bad = ce.verify_hash("sha256", digest, b"not zeus")
    assert good.kind == "confirmed" and good.evidence == "verified"
    assert bad.kind == "hypothesis"


# ---------------------------------------------------------------- ciphertext
def test_random_blob_is_reported_as_a_hypothesis():
    findings = ce.identify_ciphertext(os.urandom(64))
    assert findings
    assert all(f.kind == "hypothesis" for f in findings)
    assert all(f.confidence < 1.0 for f in findings)


def test_plaintext_input_is_recognised_as_text():
    findings = ce.identify_ciphertext(b"meeting notes for the operations team")
    assert findings[0].title == "Plaintext"


# ---------------------------------------------------------------- primitives
@pytest.mark.parametrize("mode", ["gcm", "cbc", "ctr"])
def test_aes_round_trip(mode):
    key, iv = os.urandom(32), os.urandom(16)
    blob = ce.aes_encrypt(key, iv, b"secret payload", mode)
    if mode == "gcm":
        plain = ce.aes_decrypt(key, iv, blob["ciphertext"], "gcm", tag=blob["tag"])
    else:
        plain = ce.aes_decrypt(key, blob["iv"], blob["ciphertext"], mode)
    assert plain["plaintext"] == b"secret payload"


@pytest.mark.parametrize("bits", [128, 192, 256])
def test_aes_key_sizes_are_covered(bits):
    blob = ce.aes_encrypt(os.urandom(bits // 8), os.urandom(12), b"x")
    assert blob["key_bits"] == bits


def test_gcm_rejects_tampering():
    from cryptography.exceptions import InvalidTag
    key, iv = os.urandom(32), os.urandom(12)
    blob = ce.aes_encrypt(key, iv, b"payload")
    tampered = bytearray(blob["ciphertext"])
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        ce.aes_decrypt(key, iv, bytes(tampered), "gcm", tag=blob["tag"])


def test_pkcs7_validation():
    padded = ce._pkcs7_pad(b"1234567890")
    assert ce.validate_pkcs7(padded).kind == "confirmed"
    assert ce.validate_pkcs7(b"not padded!!!").kind == "hypothesis"


def test_signature_primitives_verify():
    assert ce.rsa_sign_verify(b"zeus")["verified"]
    assert ce.ec_sign_verify(b"zeus", "P-256")["verified"]
    assert ce.ed25519_sign_verify(b"zeus")["verified"]
    assert ce.dh_exchange()["match"]
    assert ce.hmac_compute(b"key", b"msg")["stdlib_match"]


def test_kdf_inventory_covers_required_families():
    names = {entry["name"] for entry in ce.kdf_inventory()}
    assert {"Scrypt", "PBKDF2-HMAC-SHA256", "Argon2id"} <= names


@pytest.mark.parametrize("kdf", ["pbkdf2", "scrypt", "argon2", "hkdf"])
def test_key_derivation_is_deterministic(kdf):
    salt = os.urandom(16)
    first = ce.derive_key(kdf, "passphrase", salt, iterations=1000)
    second = ce.derive_key(kdf, "passphrase", salt, iterations=1000)
    assert first == second
    assert len(first) == 32


def test_unknown_kdf_is_rejected():
    with pytest.raises(ValueError):
        ce.derive_key("made-up", "x", b"salt")


def test_weak_configuration_audit_is_evidence_typed():
    findings = ce.audit_configuration("cipher=DES mode=ECB verify=False")
    assert findings
    severities = {f.data.get("severity") for f in findings}
    assert "high" in severities


def test_clean_configuration_reports_no_match():
    findings = ce.audit_configuration("cipher=aes-256-gcm, tls verified")
    assert findings[0].kind == "confirmed"
    assert "no rule" in findings[0].detail


# ---------------------------------------------------------------- lab
def test_single_byte_xor_recovers_text():
    cipher = xor_bytes(PLAIN, b"\x42")
    best = single_byte_xor(cipher)[0]
    assert best.output.startswith("The quick brown fox")
    assert best.key == "0x42"


def test_repeating_key_recovery_canonicalises_period():
    cipher = xor_bytes(PLAIN, b"SECRET")
    best = repeating_key_xor(cipher)[0]
    assert best.output.startswith("The quick brown fox")
    assert best.key == b"SECRET".hex()


def test_known_plaintext_confirms_only_when_verified():
    cipher = xor_bytes(PLAIN * 2, b"ABC")
    result = known_plaintext(cipher, PLAIN)
    assert result.confirmed
    short = known_plaintext(xor_bytes(PLAIN, b"\x01"), PLAIN)
    assert not short.confirmed


def test_classical_search_reports_decoded_layers(lab):
    encoded = base64.b64encode(xor_bytes(PLAIN, b"\x42")).decode()
    result = lab.classical(encoded, "xor")
    assert result["layers"] == ["base64"]
    assert result["best"]["output"].startswith("The quick brown fox")


def test_analysis_is_recorded_and_reproducible(lab):
    # 0x48 0x65 0x6c 0x6c 0x6f 0x20 0x77 0x6f 0x72 0x6c 0x64 0x21 → 12 bytes
    report = lab.analyse("48656c6c6f20776f726c6421")
    stored = lab.db.experiment(report["experiment_id"])
    assert stored["input"]["bytes"] == 12
    replayed = lab.reproduce(report["experiment_id"])
    assert replayed["reproduced"]["hashes"] == report["hashes"]


def test_english_score_separates_prose_from_noise():
    assert english_score("the quick brown fox jumps over the lazy dog") > 0.7
    assert english_score("Zq7#kL9!mXv2") < 0.4


def test_experiment_history_is_chronological(lab):
    lab.analyse("deadbeef")
    lab.classical("deadbeef", "xor")
    history = lab.history()
    assert len(history) == 2
    assert history[0]["id"] != history[1]["id"]
