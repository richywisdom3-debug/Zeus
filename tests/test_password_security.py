"""Tests for the password and credential security engine."""
from __future__ import annotations

import base64
import hashlib

import pytest

from zeus import password_security as pw


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode().rstrip("=")


def test_argon2id_identification_and_weak_configuration():
    salt = b"S" * 16
    stored = f"$argon2id$v=19$m=8192,t=1,p=1${_b64(salt)}${_b64(b'D' * 32)}"
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == "argon2id"
    assert analysis.parameters == {"version": 19, "memory_kib": 8192,
                                   "iterations": 1, "parallelism": 1}
    assert analysis.salt == salt
    assert analysis.digest_length == 32
    assert any("memory cost" in w for w in analysis.weaknesses)
    assert any("iteration count" in w for w in analysis.weaknesses)


def test_argon2_strong_configuration_has_no_weakness():
    stored = (f"$argon2id$v=19$m=65536,t=3,p=1${_b64(b'S' * 16)}"
              f"${_b64(b'D' * 32)}")
    analysis = pw.identify_hash(stored)
    assert analysis.weaknesses == ()


def test_argon2i_is_identified_but_not_verifiable():
    stored = f"$argon2i$v=19$m=65536,t=3,p=1${_b64(b'S' * 16)}${_b64(b'D' * 32)}"
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == "argon2i"
    assert any("verification not available" in note for note in analysis.notes)


def test_bcrypt_identification():
    stored = "$2b$12$" + "." * 22 + "/" * 31
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == "bcrypt"
    assert analysis.variant == "2b"
    assert analysis.parameters["cost"] == 12
    assert analysis.weaknesses == ()
    # The salt is decoded with bcrypt's own alphabet, so it is 16 raw bytes
    # rather than the 22-character encoding.
    assert analysis.salt == b"\x00" * 16
    assert "verification available" in " ".join(analysis.notes)


def test_bcrypt_low_cost_and_legacy_variant_are_flagged():
    analysis = pw.identify_hash("$2a$04$" + "." * 22 + "/" * 31)
    assert analysis.variant == "2a"
    assert any("below OWASP minimum" in w for w in analysis.weaknesses)
    assert any("legacy bcrypt variant" in w for w in analysis.weaknesses)


def test_scrypt_identification_and_weakness():
    weak = f"scrypt$ln=10,r=1,p=1${_b64(b'S' * 8)}${_b64(b'D' * 32)}"
    analysis = pw.identify_hash(weak)
    assert analysis.algorithm == "scrypt"
    assert analysis.parameters["n"] == 1024
    assert any("N=1024" in w for w in analysis.weaknesses)
    assert any("salt shorter" in w for w in analysis.weaknesses)
    strong = f"$scrypt$ln=17,r=8,p=1${_b64(b'S' * 16)}${_b64(b'D' * 32)}"
    assert pw.identify_hash(strong).weaknesses == ()


@pytest.mark.parametrize("stored,expected", [
    (f"pbkdf2_sha256$600000${_b64(b'S' * 16)}${_b64(b'D' * 32)}", "sha256"),
    (f"$pbkdf2-sha256$600000${_b64(b'S' * 16)}${_b64(b'D' * 32)}", "sha256"),
    (f"pbkdf2_sha1$1300000${_b64(b'S' * 16)}${_b64(b'D' * 20)}", "sha1"),
])
def test_pbkdf2_variants(stored, expected):
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == "pbkdf2"
    assert analysis.variant == expected


def test_pbkdf2_weak_iteration_count_is_flagged():
    analysis = pw.identify_hash(f"pbkdf2_sha256$1000${_b64(b'S' * 16)}${_b64(b'D' * 32)}")
    assert any("below OWASP minimum" in w for w in analysis.weaknesses)


@pytest.mark.parametrize("stored,algorithm", [
    ("$1$abcd$" + "." * 22, "md5crypt"),
    ("$5$rounds=5000$abcd$" + "." * 43, "sha256crypt"),
    ("$6$rounds=5000$abcd$" + "." * 86, "sha512crypt"),
])
def test_legacy_crypt_schemes(stored, algorithm):
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == algorithm
    assert analysis.weaknesses


def test_ldap_schemes():
    digest = hashlib.sha1(b"password").digest()
    stored = "{SSHA}" + base64.b64encode(digest + b"salt").decode()
    analysis = pw.identify_hash(stored)
    assert analysis.algorithm == "ssha"
    assert analysis.salt == b"salt"
    assert pw.identify_hash("{MD5}" + base64.b64encode(b"x" * 16).decode()).algorithm == "md5"


def test_raw_hashes_are_not_treated_as_password_hashes():
    analysis = pw.identify_hash(hashlib.sha256(b"x").hexdigest())
    assert analysis.algorithm == "raw-hash"
    assert analysis.is_password_hash is False
    assert analysis.weaknesses


def test_unknown_and_empty_input():
    assert pw.identify_hash("").algorithm == "unknown"
    assert pw.identify_hash("not-a-hash").algorithm == "unknown"
    assert pw.identify_hash("!!!").confidence == 0.0


def test_malformed_argon2_base64_is_reported_not_raised():
    analysis = pw.identify_hash("$argon2id$v=19$m=65536,t=3,p=1$!!!!$!!!!")
    assert analysis.confidence < 1.0
    assert any("invalid base64" in note for note in analysis.notes)


def test_strength_common_password_is_very_weak():
    report = pw.evaluate_strength("password")
    assert report.label in {"very weak", "weak"}
    assert report.effective_entropy_bits < report.raw_entropy_bits
    assert any("common" in finding for finding in report.findings)
    assert 0.0 < report.confidence < 1.0


def test_strength_grows_with_length_and_classes():
    short = pw.evaluate_strength("abc123")
    long = pw.evaluate_strength("Vq7#Kp2!mZx9Tundra")
    assert long.effective_entropy_bits > short.effective_entropy_bits
    assert long.label in {"reasonable", "strong"}


@pytest.mark.parametrize("password,needle", [
    ("aaaaaaaaaa", "repeated"),
    ("qwerty1234", "keyboard"),
    ("abcdefghij", "sequential"),
    ("Summer2024", "year"),
])
def test_pattern_detection(password, needle):
    findings = pw.evaluate_strength(password).findings
    assert any(needle in finding for finding in findings), findings


def test_policy_evaluation():
    ok, problems = pw.evaluate_policy("Vq7#Kp2!mZx9")
    assert ok and not problems
    ok, problems = pw.evaluate_policy("password")
    assert not ok
    assert any("policy minimum" in problem for problem in problems)


def test_storage_audit_flags_duplicate_and_missing_salts():
    salt = b"S" * 16
    record_a = f"pbkdf2_sha256$600000${_b64(salt)}${_b64(b'A' * 32)}"
    record_b = f"pbkdf2_sha256$600000${_b64(salt)}${_b64(b'B' * 32)}"
    findings = pw.audit_storage([("a", record_a), ("b", record_b),
                                 ("c", "unsalted"), ("d", hashlib.md5(b"x").hexdigest())])
    codes = [finding.code for finding in findings]
    assert "duplicate-salt" in codes
    assert "not-a-password-hash" in codes
    assert all("A" * 10 not in finding.detail for finding in findings)


def test_storage_audit_clean_records():
    stored = f"pbkdf2_sha256$600000${_b64(b'U' * 16)}${_b64(b'D' * 32)}"
    assert pw.audit_storage([("only", stored)]) == []


def test_verify_pbkdf2_roundtrip():
    salt = b"unique-salt-1234"
    digest = hashlib.pbkdf2_hmac("sha256", b"correct horse", salt, 120_000)
    stored = f"pbkdf2_sha256$120000${_b64(salt)}${_b64(digest)}"
    assert pw.verify_hash("correct horse", stored)[0] is True
    assert pw.verify_hash("wrong horse", stored)[0] is False


def test_verify_scrypt_roundtrip():
    salt = b"scrypt-salt-1234"
    digest = hashlib.scrypt(b"correct horse", salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    stored = f"scrypt$ln=14,r=8,p=1${_b64(salt)}${_b64(digest)}"
    assert pw.verify_hash("correct horse", stored)[0] is True
    assert pw.verify_hash("wrong horse", stored)[0] is False


@pytest.mark.skipif(not pw.HAVE_ARGON2, reason="Argon2id not available")
def test_verify_argon2id_roundtrip():
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    salt = b"argon2-salt-1234"
    digest = Argon2id(salt=salt, length=32, iterations=2, lanes=1,
                      memory_cost=19_456).derive(b"correct horse")
    stored = f"$argon2id$v=19$m=19456,t=2,p=1${_b64(salt)}${_b64(digest)}"
    assert pw.verify_hash("correct horse", stored)[0] is True
    assert pw.verify_hash("wrong horse", stored)[0] is False


def test_verify_bcrypt_is_supported():
    import bcrypt
    stored = bcrypt.hashpw(b"anything", bcrypt.gensalt(rounds=4)).decode()
    result, reason = pw.verify_hash("anything", stored)
    assert result is True
    assert "bcrypt" in reason and "verified" in reason
    assert pw.verify_hash("something else", stored)[0] is False


def test_verify_unsupported_algorithm_is_explicit():
    # $2b$ placeholders decode structurally but are not a real hash of anything;
    # a valid-format string must still yield a definite False, never None.
    stored = "$2b$12$" + "." * 22 + "/" * 31
    result, reason = pw.verify_hash("anything", stored)
    assert result is False
    assert "did not match" in reason


def test_verify_malformed_does_not_raise():
    stored = "pbkdf2_sha256$abc$!!!!$!!!!"
    result, reason = pw.verify_hash("x", stored)
    assert result is None
    assert reason


def test_known_answer_tests_all_pass():
    results = pw.run_known_answer_tests()
    assert results
    failed = [result for result in results if not result.passed]
    assert not failed, [result.detail for result in failed]


def test_synthetic_dataset_is_deterministic_and_verifiable():
    first = pw.synthesize_dataset(12, seed=4)
    second = pw.synthesize_dataset(12, seed=4)
    assert first == second
    assert all(item["label"].startswith("synthetic-") for item in first)
    verified = 0
    for item in first:
        result, _ = pw.verify_hash(item["password"], item["stored"])
        if result is not None:
            assert result is True
            verified += 1
    assert verified >= 6


def test_sanitized_report_hides_hash_material():
    stored = f"pbkdf2_sha256$1000${_b64(b'S' * 16)}${_b64(b'D' * 32)}"
    findings = pw.audit_storage([("user", stored)])
    report = pw.sanitized_report(findings)
    assert "PASSWORD STORAGE ASSESSMENT" in report
    assert "No plaintext password" in report
    assert "D" * 10 not in report


def test_random_password_properties():
    engine = pw.PasswordSecurityEngine()
    for _attempt in range(50):
        value = engine.random_password(24)
        assert len(value) == 24
        assert any(c.islower() for c in value)
        assert any(c.isupper() for c in value)
        assert any(c.isdigit() for c in value)
        assert any(not c.isalnum() for c in value)
    with pytest.raises(ValueError):
        engine.random_password(4)
