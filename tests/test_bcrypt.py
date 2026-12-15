"""bcrypt recognition, validation and verification.

Vectors are fixed cost-4 hashes so the suite stays fast; the same code path
handles production costs 10-12.
"""
from __future__ import annotations

import pytest

from zeus import password_security as ps

HASH_2B = "$2b$04$jypBSYPvmrzGOiDIlCqlRus8qYavepAQBgTCTw7Cg.mjBbcbuCfIm"
HASH_2A = "$2a$04$L9z43M4JHXVT4YabzP/vFufmopN15sndytyp13dq3z7kUzNZX0PWu"


def test_backend_reports_version_and_bounds():
    status = ps.bcrypt_status()
    assert status["available"] is True
    assert status["max_password_bytes"] == 72
    assert (status["min_cost"], status["max_cost"]) == (4, 31)
    assert "5." in status["version"]


def test_identifies_bcrypt_with_decoded_sixteen_byte_salt():
    analysis = ps.identify_hash(HASH_2B)
    assert analysis.algorithm == "bcrypt"
    assert analysis.variant == "2b"
    assert analysis.parameters["cost"] == 4
    assert len(analysis.salt) == 16
    assert "verification available" in " ".join(analysis.notes)


def test_verifies_correct_password_and_rejects_wrong_one():
    assert ps.verify_hash("correct horse battery staple", HASH_2B) == (
        True, "bcrypt 2b cost 4 verified")
    matched, reason = ps.verify_hash("Correct horse battery staple", HASH_2B)
    assert matched is False and "did not match" in reason


@pytest.mark.parametrize("prefix", ["$2a$", "$2b$", "$2y$", "$2x$"])
def test_variant_compatibility(prefix):
    stored = prefix + HASH_2B[4:]
    matched, reason = ps.verify_hash("correct horse battery staple", stored)
    assert matched is True, reason


def test_identifies_2a_as_legacy():
    analysis = ps.identify_hash(HASH_2A)
    assert analysis.variant == "2a"
    assert any("legacy bcrypt variant" in item for item in analysis.weaknesses)


@pytest.mark.parametrize("cost", ["03", "00", "32", "99"])
def test_cost_outside_valid_range_is_malformed(cost):
    stored = f"$2b${cost}$" + HASH_2B[7:]
    check = ps.validate_bcrypt(stored)
    assert check.valid is False
    assert any("cost" in problem for problem in check.problems)
    matched, reason = ps.verify_hash("anything", stored)
    assert matched is False and "malformed bcrypt hash" in reason


def test_low_cost_is_valid_but_flagged_weak():
    check = ps.validate_bcrypt(HASH_2B)
    assert check.valid and check.cost == 4
    analysis = ps.identify_hash(HASH_2B)
    assert any("below OWASP minimum" in item for item in analysis.weaknesses)


@pytest.mark.parametrize("stored", [
    "",
    "not-a-hash",
    "$2b$04$tooshort",
    HASH_2B[:-1],
    HASH_2B + "x",
    "$2b$04$" + "!" * 22 + HASH_2B[30:],
    "$2b$04$!" + HASH_2B[8:],
])
def test_malformed_strings_never_raise(stored):
    analysis = ps.identify_hash(stored)
    assert analysis.algorithm in {"bcrypt", "unknown"}
    check = ps.validate_bcrypt(stored)
    matched, reason = ps.verify_hash("x", stored)
    assert matched in (False, None)
    assert isinstance(reason, str) and reason
    if stored.startswith("$2b$"):
        assert check.valid is False


def test_password_over_72_bytes_is_refused_not_truncated():
    matched, reason = ps.verify_hash("a" * 73, HASH_2B)
    assert matched is False
    assert "72" in reason and "not truncate" in reason


def test_nul_byte_is_refused():
    matched, reason = ps.verify_hash("a\x00b", HASH_2B)
    assert matched is False
    assert "NUL" in reason


def test_unicode_password_is_measured_in_utf8_bytes():
    stored = "$2b$04$" + HASH_2B[7:]
    matched, reason = ps.verify_hash("é" * 37, stored)
    assert matched is False and "74 bytes" in reason


def test_full_generated_round_trip():
    bcrypt = pytest.importorskip("bcrypt")
    stored = bcrypt.hashpw(b"round trip", bcrypt.gensalt(rounds=4)).decode()
    assert ps.verify_hash("round trip", stored)[0] is True
    assert ps.verify_hash("round traps", stored)[0] is False
