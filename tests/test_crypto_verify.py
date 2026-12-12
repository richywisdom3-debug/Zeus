"""Published-vector and property verification for the crypto layer."""
from __future__ import annotations

import pytest

from zeus import crypto_verify as cv


# ------------------------------------------------------------------ hidden bugs
@pytest.mark.parametrize("result", cv.run_symmetric_kats(),
                         ids=lambda item: item.name)
def test_symmetric_known_answer(result):
    assert result.passed, f"{result.name}: expected {result.expected}, got {result.actual}"


@pytest.mark.parametrize("result", cv.run_hash_kats(), ids=lambda item: item.name)
def test_hash_known_answer(result):
    assert result.passed, f"{result.name}: expected {result.expected}, got {result.actual}"


def test_kat_summary_reports_every_vector_individually():
    report = cv.run_all_kats()
    assert report["total"] == len(cv.VECTORS) + 3
    assert report["failed"] == 0, [r for r in report["results"] if not r["passed"]]
    assert report["verdict"] == "all vectors pass"


def test_aes_key_sizes_are_all_exercised_by_vectors():
    sizes = {len(entry["key"]) for entry in cv.VECTORS}
    assert sizes == {16, 24, 32}


# ------------------------------------------------------------------ properties
def test_aes_roundtrip_property_holds_for_all_modes():
    report = cv.verify_aes_roundtrip_property(iterations=48)
    assert report["passed"], report["failures"]
    assert report["checked"] == 48 * 3


def test_gcm_rejects_every_tampering_case():
    report = cv.verify_gcm_rejects_tampering()
    assert report["intact_accepted"] is True
    assert report["tamper_cases_rejected"] == report["tamper_cases"] == 3, report["cases"]


def test_empty_and_boundary_sizes_round_trip():
    key = bytes(32)
    iv = bytes(16)
    for size in (0, 1, 15, 16, 17, 31, 32, 33, 1000):
        plaintext = bytes((index * 7) % 256 for index in range(size))
        for mode in ("gcm", "cbc", "ctr"):
            blob = cv.ce.aes_encrypt(key, iv, plaintext, mode)
            if mode == "gcm":
                back = cv.ce.aes_decrypt(key, iv, blob["ciphertext"], "gcm",
                                         tag=blob["tag"])["plaintext"]
            else:
                back = cv.ce.aes_decrypt(key, iv, blob["ciphertext"], mode)["plaintext"]
            assert back == plaintext, f"{mode} failed at size {size}"


def test_invalid_key_and_iv_lengths_are_refused():
    for key in (b"", b"short", bytes(15), bytes(17), bytes(33)):
        with pytest.raises(ValueError):
            cv.ce.aes_encrypt(key, bytes(16), b"data", "cbc")
    with pytest.raises(ValueError):
        cv.ce.aes_encrypt(bytes(16), b"short", b"data", "cbc")
    with pytest.raises(ValueError):
        cv.ce.aes_encrypt(bytes(16), bytes(16), b"data", "unsupported")


# ------------------------------------------------------------------ audit
def test_audit_accepts_a_correct_gcm_usage():
    findings = cv.audit_aes_configuration(bytes(32), "gcm", iv=bytes(12),
                                          tag=bytes(16))
    assert [f for f in findings if f.severity in ("critical", "high")] == []


def test_audit_flags_ecb_as_critical():
    findings = cv.audit_aes_configuration(bytes(16), "ecb")
    ecb = [f for f in findings if f.check == "mode"]
    assert ecb and ecb[0].severity == "critical" and ecb[0].proven


def test_audit_flags_short_tag_and_zero_iv():
    findings = cv.audit_aes_configuration(bytes(16), "gcm", iv=bytes(12), tag=bytes(8))
    assert any(f.check == "tag_length" and f.severity == "critical" for f in findings)
    findings = cv.audit_aes_configuration(bytes(16), "cbc", iv=bytes(16))
    assert any(f.check == "iv_predictable" and f.severity == "critical"
               for f in findings)


def test_audit_flags_invalid_key_length():
    findings = cv.audit_aes_configuration(bytes(10), "gcm", iv=bytes(12), tag=bytes(16))
    bad = [f for f in findings if f.check == "key_length"]
    assert bad and bad[0].severity == "critical" and bad[0].proven


def test_nonce_reuse_is_proven_and_evidenced():
    records = [("key-a", b"\x00" * 12), ("key-b", b"\x01" * 12),
               ("key-a", b"\x00" * 12)]
    findings = cv.audit_nonce_uniqueness(records)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.proven is True
    assert finding.severity == "critical"
    assert finding.evidence["records"] == [0, 2]


def test_distinct_nonces_report_nothing():
    records = [("key-a", bytes([index]) * 12) for index in range(10)]
    assert cv.audit_nonce_uniqueness(records) == []


def test_nonce_counter_construction_is_only_a_heuristic():
    nonces = [index.to_bytes(12, "big") for index in range(8)]
    findings = cv.audit_nonce_construction(nonces)
    assert any(f.check == "nonce_counter" for f in findings)
    assert all(f.proven is False for f in findings)
