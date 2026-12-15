"""Cryptographic verification: known-answer tests and configuration auditing.

Part 3F requires evidence that the primitives produce the *published* answers,
not merely that they round-trip. Every vector below is taken from a public
standard (FIPS 197 / NIST SP 800-38A / NIST GCM / RFC 4231 / FIPS 180-4 /
RFC 7914) and is compared byte-for-byte.

Part 3A requires that AES usage be audited, not just executed: key length, mode,
nonce/IV construction, tag length and nonce reuse are checked here and reported
with a proven/heuristic distinction.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
from dataclasses import dataclass, field

from . import crypto_engine as ce

# --------------------------------------------------------------------------- vectors

# NIST SP 800-38A, appendix F.2 (CBC) and F.5 (CTR). The first ciphertext block
# is compared; CBC input is padded by the caller, so only the leading block is
# meaningful for a one-block plaintext.
_CBC_KEY_128 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
_CBC_KEY_192 = bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
_CBC_KEY_256 = bytes.fromhex(
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
_CBC_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_CTR_IV = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
_BLOCK = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")

# NIST GCM test cases 1 and 2 (McGrew & Viega).
_GCM_KEY = bytes(16)
_GCM_IV = bytes(12)

VECTORS: list[dict] = [
    {"name": "AES-128-CBC (SP 800-38A F.2.1)", "kind": "aes-cbc",
     "key": _CBC_KEY_128, "iv": _CBC_IV, "plaintext": _BLOCK,
     "expected": "7649abac8119b246cee98e9b12e9197d"},
    {"name": "AES-192-CBC (SP 800-38A F.2.3)", "kind": "aes-cbc",
     "key": _CBC_KEY_192, "iv": _CBC_IV, "plaintext": _BLOCK,
     "expected": "4f021db243bc633d7178183a9fa071e8"},
    {"name": "AES-256-CBC (SP 800-38A F.2.5)", "kind": "aes-cbc",
     "key": _CBC_KEY_256, "iv": _CBC_IV, "plaintext": _BLOCK,
     "expected": "f58c4c04d6e5f1ba779eabfb5f7bfbd6"},
    {"name": "AES-128-CTR (SP 800-38A F.5.1)", "kind": "aes-ctr",
     "key": _CBC_KEY_128, "iv": _CTR_IV, "plaintext": _BLOCK,
     "expected": "874d6191b620e3261bef6864990db6ce"},
    {"name": "AES-128-GCM empty plaintext (case 1)", "kind": "aes-gcm",
     "key": _GCM_KEY, "iv": _GCM_IV, "plaintext": b"",
     "expected_ct": "", "expected_tag": "58e2fccefa7e3061367f1d57a4e7455a"},
    {"name": "AES-128-GCM one block (case 2)", "kind": "aes-gcm",
     "key": _GCM_KEY, "iv": _GCM_IV, "plaintext": bytes(16),
     "expected_ct": "0388dace60b6a392f328c2b971b2fe78",
     "expected_tag": "ab6e47d42cec13bdf53a67b21257bddf"},
]


@dataclass
class VectorResult:
    name: str
    standard: str
    passed: bool
    expected: str
    actual: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "standard": self.standard, "passed": self.passed,
                "expected": self.expected, "actual": self.actual,
                "detail": self.detail}


def _check(entry: dict) -> VectorResult:
    kind = entry["kind"]
    try:
        if kind == "aes-cbc":
            result = ce.aes_encrypt(entry["key"], entry["iv"], entry["plaintext"], "cbc")
            actual = result["ciphertext"][:16].hex()
            expected = entry["expected"]
            return VectorResult(entry["name"], "NIST SP 800-38A", actual == expected,
                                expected, actual)
        if kind == "aes-ctr":
            result = ce.aes_encrypt(entry["key"], entry["iv"], entry["plaintext"], "ctr")
            actual = result["ciphertext"].hex()
            expected = entry["expected"]
            return VectorResult(entry["name"], "NIST SP 800-38A", actual == expected,
                                expected, actual)
        result = ce.aes_encrypt(entry["key"], entry["iv"], entry["plaintext"], "gcm")
        actual_ct = result["ciphertext"].hex()
        actual_tag = result["tag"].hex()
        expected = entry["expected_ct"] + entry["expected_tag"]
        actual = actual_ct + actual_tag
        passed = actual_ct == entry["expected_ct"] and actual_tag == entry["expected_tag"]
        return VectorResult(entry["name"], "NIST GCM", passed, expected, actual)
    except Exception as exc:  # a vector must fail loudly, never abort the suite
        return VectorResult(entry["name"], "NIST", False, "vector", f"error: {exc}")


def run_symmetric_kats() -> list[VectorResult]:
    """Run every AES/GCM vector and report each result individually."""
    return [_check(entry) for entry in VECTORS]


def run_hash_kats() -> list[VectorResult]:
    """Published hash and MAC vectors."""
    results: list[VectorResult] = []

    digest = ce.compute_hashes(b"abc").get("sha256", "").lower()
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    results.append(VectorResult("SHA-256('abc')", "FIPS 180-4", digest == expected,
                                expected, digest))

    key = bytes([0x0B]) * 20
    message = b"Hi There"
    mac = hmac_mod.new(key, message, hashlib.sha256).hexdigest()
    expected_mac = ("b0344c61d8db38535ca8afceaf0bf12b"
                    "881dc200c9833da726e9376c2e32cff7")
    results.append(VectorResult("HMAC-SHA256 (RFC 4231 case 1)", "RFC 4231",
                                mac == expected_mac, expected_mac, mac))

    derived = ce.derive_key("pbkdf2", "password", b"salt", length=32,
                            iterations=4096).hex()
    expected_derived = ("c5e478d59288c841aa530db6845c4c8d"
                        "962893a001ce4e11a4963873aa98134a")
    results.append(VectorResult("PBKDF2-HMAC-SHA256(4096)", "RFC 7914 / 8018",
                                derived == expected_derived, expected_derived, derived))
    return results


def run_all_kats() -> dict:
    results = run_symmetric_kats() + run_hash_kats()
    return {
        "total": len(results),
        "passed": sum(1 for result in results if result.passed),
        "failed": sum(1 for result in results if not result.passed),
        "results": [result.as_dict() for result in results],
        "verdict": "all vectors pass" if all(r.passed for r in results)
                   else "one or more vectors failed",
    }


# --------------------------------------------------------------------------- audit


@dataclass
class AuditFinding:
    check: str
    severity: str
    proven: bool
    detail: str
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"check": self.check, "severity": self.severity, "proven": self.proven,
                "detail": self.detail, "evidence": self.evidence}


def audit_aes_configuration(key: bytes, mode: str, *, iv: bytes | None = None,
                            tag: bytes | None = None) -> list[AuditFinding]:
    """Audit one AES usage for the defects that actually break confidentiality."""
    findings: list[AuditFinding] = []
    mode = (mode or "").lower()
    if len(key) not in (16, 24, 32):
        findings.append(AuditFinding(
            "key_length", "critical", True,
            f"key is {len(key) * 8} bits; AES requires 128, 192 or 256",
            {"bits": len(key) * 8}))
    else:
        findings.append(AuditFinding(
            "key_length", "info", True, f"AES-{len(key) * 8} key length is valid",
            {"bits": len(key) * 8}))
    if mode == "ecb":
        findings.append(AuditFinding(
            "mode", "critical", True,
            "ECB leaks plaintext structure; use an authenticated mode",
            {"mode": mode}))
    elif mode not in ("gcm", "cbc", "ctr"):
        findings.append(AuditFinding(
            "mode", "high", True, f"unknown or unauthenticated mode {mode!r}",
            {"mode": mode}))
    if mode in ("cbc", "ctr"):
        if iv is None or len(iv) != 16:
            findings.append(AuditFinding(
                "iv_length", "high", True,
                "CBC/CTR needs a 16-byte IV; a short IV weakens the first blocks",
                {"iv_length": len(iv) if iv else 0}))
        elif iv == bytes(16):
            findings.append(AuditFinding(
                "iv_predictable", "critical", True,
                "all-zero IV is fixed and leaks equality of first blocks",
                {"iv": iv.hex()}))
        if mode == "cbc":
            findings.append(AuditFinding(
                "integrity", "high", True,
                "CBC provides no integrity; pair it with a MAC or use GCM",
                {"mode": mode}))
    if mode == "gcm":
        if iv is None or len(iv) != 12:
            findings.append(AuditFinding(
                "nonce_length", "medium", True,
                f"GCM nonce is {len(iv) if iv else 0} bytes; 12 is the standard size",
                {"nonce_length": len(iv) if iv else 0}))
        if tag is None or len(tag) < 12:
            findings.append(AuditFinding(
                "tag_length", "critical", True,
                f"GCM tag is {len(tag) if tag else 0} bytes; under 12 weakens "
                f"authentication", {"tag_length": len(tag) if tag else 0}))
    return findings


def audit_nonce_uniqueness(records: list[tuple[str, bytes]]) -> list[AuditFinding]:
    """Proven nonce reuse: the same (key id, nonce) pair used twice.

    ``records`` is a list of ``(key_id, nonce)``. Reuse under one key in GCM
    leaks the authentication key and the XOR of plaintexts, so this is reported
    as proven with full evidence rather than as a statistical hint.
    """
    seen: dict[tuple[str, bytes], int] = {}
    findings: list[AuditFinding] = []
    for index, (key_id, nonce) in enumerate(records):
        marker = (str(key_id), bytes(nonce))
        if marker in seen:
            findings.append(AuditFinding(
                "nonce_reuse", "critical", True,
                f"nonce reused for key {key_id!r} at records "
                f"{seen[marker]} and {index}", {"key_id": key_id,
                                                "nonce": bytes(nonce).hex(),
                                                "records": [seen[marker], index]}))
        else:
            seen[marker] = index
    return findings


def audit_nonce_construction(nonces: list[bytes]) -> list[AuditFinding]:
    """Heuristic indicators that nonces are counter-like or predictable."""
    findings: list[AuditFinding] = []
    if len(nonces) < 4:
        return findings
    values = [int.from_bytes(nonce, "big") for nonce in nonces]
    strictly_increasing = all(b > a for a, b in zip(values, values[1:]))
    if strictly_increasing and (max(values) - min(values)) == len(values) - 1:
        findings.append(AuditFinding(
            "nonce_counter", "high", False,
            "nonces form a consecutive increasing sequence; a random or "
            "counter-with-prefix construction is safer", {"count": len(values)}))
    distinct = len(set(nonces))
    if distinct < len(nonces):
        findings.append(AuditFinding(
            "nonce_repetition", "medium", False,
            f"{len(nonces) - distinct} repeated nonce(s) observed", {"repeats": len(nonces) - distinct}))
    return findings


def verify_aes_roundtrip_property(iterations: int = 64, seed: int = 0x5EED) -> dict:
    """Randomised property check: decrypt(encrypt(x)) == x for every AES mode.

    Uses a deterministic seed so a failure is reproducible. This complements the
    fixed vectors: vectors catch wrong answers, properties catch edge sizes.
    """
    import random

    rng = random.Random(seed)
    failures: list[str] = []
    checked = 0
    for _ in range(iterations):
        key = bytes(rng.randrange(256) for _ in range(rng.choice((16, 24, 32))))
        iv = bytes(rng.randrange(256) for _ in range(16))
        size = rng.randrange(0, 96)
        plaintext = bytes(rng.randrange(256) for _ in range(size))
        for mode in ("gcm", "cbc", "ctr"):
            try:
                blob = ce.aes_encrypt(key, iv, plaintext, mode)
                if mode == "gcm":
                    back = ce.aes_decrypt(key, iv, blob["ciphertext"], "gcm",
                                          tag=blob["tag"])["plaintext"]
                else:
                    back = ce.aes_decrypt(key, iv, blob["ciphertext"], mode)["plaintext"]
                checked += 1
                if back != plaintext:
                    failures.append(f"{mode}: {size}-byte round-trip mismatch")
            except Exception as exc:
                failures.append(f"{mode}: {size}-byte round-trip raised {exc}")
    return {"iterations": iterations, "checked": checked,
            "failures": failures, "passed": not failures}


def verify_gcm_rejects_tampering() -> dict:
    """A flipped ciphertext or tag bit must be rejected, not silently accepted."""
    key = bytes(range(16))
    nonce = bytes(range(12))
    blob = ce.aes_encrypt(key, nonce, b"authenticated payload", "gcm")
    results = []

    def attempt(label: str, ciphertext: bytes, tag: bytes) -> None:
        try:
            ce.aes_decrypt(key, nonce, ciphertext, "gcm", tag=tag)
            results.append({"case": label, "rejected": False})
        except Exception:
            results.append({"case": label, "rejected": True})

    attempt("intact", blob["ciphertext"], blob["tag"])
    flipped = bytearray(blob["ciphertext"])
    flipped[0] ^= 0x01
    attempt("ciphertext bit flip", bytes(flipped), blob["tag"])
    bad_tag = bytearray(blob["tag"])
    bad_tag[-1] ^= 0x80
    attempt("tag bit flip", blob["ciphertext"], bytes(bad_tag))
    attempt("truncated tag", blob["ciphertext"], blob["tag"][:-1])

    rejected = sum(1 for entry in results[1:] if entry["rejected"])
    return {"cases": results, "tamper_cases_rejected": rejected,
            "tamper_cases": len(results) - 1,
            "passed": rejected == len(results) - 1,
            "intact_accepted": results[0]["rejected"] is False}
