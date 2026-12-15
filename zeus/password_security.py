"""Password and credential security analysis.

Scope and honesty
-----------------
This module *identifies and assesses* password-hash storage. It verifies hashes
only for algorithms this installation can actually compute:

* Argon2id/i/d via ``cryptography`` (verification supported for Argon2id).
* PBKDF2 (any ``hashlib`` digest).
* scrypt via ``hashlib``.
* Legacy ``crypt(3)`` schemes (md5crypt/sha256crypt/sha512crypt) are parsed and
  assessed, never cracked.
* bcrypt (``$2a$``/``$2b$``/``$2y$``, legacy ``$2x$``) is parsed, assessed and
  verified with the ``bcrypt`` package when installed. Cost bounds, the 72-byte
  password limit and malformed strings are reported explicitly; passwords are
  never silently truncated.

Entropy estimates are heuristics. They are reported with their assumptions and
an explicit confidence, never as a guarantee of crack time.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import secrets as pysecrets
from dataclasses import dataclass, field
from typing import Iterable, Sequence

try:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    HAVE_ARGON2 = True
except Exception:  # pragma: no cover - host dependent
    HAVE_ARGON2 = False

try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.hazmat.primitives import hashes
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover - host dependent
    HAVE_CRYPTO = False

try:
    import bcrypt as _bcrypt
    HAVE_BCRYPT = True
    BCRYPT_VERSION = getattr(_bcrypt, "__version__", "unknown")
except Exception:  # pragma: no cover - host dependent
    _bcrypt = None
    HAVE_BCRYPT = False
    BCRYPT_VERSION = "unavailable"

BCRYPT_MIN_COST = 4
BCRYPT_MAX_COST = 31
BCRYPT_MAX_PASSWORD_BYTES = 72
BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


# OWASP Password Storage Cheat Sheet (2023) minimums, kept as named constants so
# the assessment can cite exactly what it compares against.
OWASP_ARGON2_MEMORY_KIB = 19_456
OWASP_ARGON2_ITERATIONS = 2
OWASP_BCRYPT_COST = 10
RECOMMENDED_BCRYPT_COST = 12
OWASP_PBKDF2_SHA256_ITERATIONS = 600_000
OWASP_PBKDF2_SHA1_ITERATIONS = 1_300_000
OWASP_SCRYPT_N = 2 ** 17
OWASP_SCRYPT_R = 8
OWASP_SCRYPT_P = 1
MIN_SALT_BYTES = 16

COMMON_PASSWORDS = frozenset("""
123456 password 123456789 12345678 12345 qwerty abc123 111111 1234567 dragon
123123 baseball iloveyou trustno1 sunshine master welcome shadow ashley
football jesus michael ninja mustang password1 admin letmein 1234 12345
monkey charlie donald secret summer internet service computer whatever
qwerty123 qazwsx 1q2w3e4r zxcvbnm asdfgh jkl; qwertyuiop 1qaz2wsx
passw0rd p@ssw0rd p@ssword password123 admin123 root toor guest changeme
default test testing demo sample temp temporaly pass pass123 654321 987654321
superman batman starwars pokemon minecraft hello world helloworld
""".split())

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
                 "!@#$%^&*()", "qazwsxedcrfvtgbyhnujmikolp")

SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789",
             "abcdefghijklmnopqrstuvwxyz0123456789")


@dataclass(frozen=True)
class HashAnalysis:
    """What a stored password hash string actually is."""

    algorithm: str
    variant: str = ""
    parameters: dict[str, int] = field(default_factory=dict)
    salt: bytes = b""
    digest_length: int = 0
    confidence: float = 1.0
    weaknesses: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def is_password_hash(self) -> bool:
        return self.algorithm not in {"raw-hash", "unknown"}

    def summary(self) -> str:
        bits = ", ".join(f"{k}={v}" for k, v in sorted(self.parameters.items()))
        return f"{self.algorithm}{('-' + self.variant) if self.variant else ''}" + (
            f" ({bits})" if bits else "")


@dataclass(frozen=True)
class StrengthReport:
    length: int
    charset_size: int
    raw_entropy_bits: float
    effective_entropy_bits: float
    label: str
    findings: tuple[str, ...]
    confidence: float
    limitations: str = (
        "Entropy is estimated from character classes and detected patterns, not "
        "from a probabilistic cracking model. Treat it as a comparative signal."
    )


@dataclass(frozen=True)
class StorageFinding:
    severity: str
    algorithm: str
    code: str
    detail: str
    recommendation: str = ""


# ---------------------------------------------------------------------------
# identification
# ---------------------------------------------------------------------------

_ARGON2 = re.compile(
    r"^\$(argon2(?:id|i|d))\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$")
_BCRYPT = re.compile(r"^\$(2[abxy]?)\$(\d{2})\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$")
_SCRYPT = re.compile(
    r"^\$?scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$([^$]+)$")
_PBKDF2_DJANGO = re.compile(r"^pbkdf2_([a-z0-9]+)\$(\d+)\$([^$]+)\$([^$]+)$")
_PBKDF2_PASSLIB = re.compile(r"^\$pbkdf2-([a-z0-9]+)\$(\d+)\$([^$]+)\$([^$]+)$")
_CRYPT_MD5 = re.compile(r"^\$1\$([^$]{0,8})\$([./A-Za-z0-9]{22})$")
_CRYPT_SHA256 = re.compile(r"^\$5\$(rounds=(\d+)\$)?([^$]{0,16})\$([./A-Za-z0-9]{43})$")
_CRYPT_SHA512 = re.compile(r"^\$6\$(rounds=(\d+)\$)?([^$]{0,16})\$([./A-Za-z0-9]{86})$")
_LDAP = re.compile(r"^\{([A-Z0-9-]+)\}(.+)$")
_HEX = re.compile(r"^[0-9a-fA-F]+$")


def _bcrypt_b64decode(text: str) -> bytes:
    """Decode bcrypt's base64 variant (alphabet ``./A-Za-z0-9``)."""
    bits = 0
    value = 0
    output = bytearray()
    for char in text.rstrip("="):
        index = BCRYPT_ALPHABET.find(char)
        if index < 0:
            raise ValueError(f"invalid bcrypt base64 character {char!r}")
        value = (value << 6) | index
        bits += 6
        if bits >= 8:
            bits -= 8
            output.append((value >> bits) & 0xFF)
    return bytes(output)


@dataclass(frozen=True)
class BcryptCheck:
    """Structural validation of a bcrypt string, independent of verification."""

    valid: bool
    variant: str
    cost: int
    salt: bytes
    problems: tuple[str, ...]
    backend: str

    def describe(self) -> str:
        if self.valid:
            return (f"bcrypt {self.variant} cost {self.cost}, "
                    f"{len(self.salt)}-byte salt, backend {self.backend}")
        return "malformed bcrypt hash: " + "; ".join(self.problems)


def bcrypt_status() -> dict[str, object]:
    """Describe the installed bcrypt backend and its enforced bounds."""
    return {"available": HAVE_BCRYPT, "version": BCRYPT_VERSION,
            "min_cost": BCRYPT_MIN_COST, "max_cost": BCRYPT_MAX_COST,
            "max_password_bytes": BCRYPT_MAX_PASSWORD_BYTES,
            "variants": ("2", "2a", "2b", "2x", "2y")}


def validate_bcrypt(stored: str) -> BcryptCheck:
    """Recognise and structurally validate a bcrypt hash. Never raises."""
    text = (stored or "").strip()
    match = _BCRYPT.match(text)
    if match is None:
        return BcryptCheck(False, "", 0, b"", ("does not match the bcrypt format",),
                           BCRYPT_VERSION)
    variant_text, cost_text, salt_text, _digest = match.groups()
    variant = variant_text or "2"
    cost = int(cost_text)
    problems: list[str] = []
    try:
        salt = _bcrypt_b64decode(salt_text)
    except ValueError as exc:
        salt = b""
        problems.append(str(exc))
    if len(salt) != 16:
        problems.append(f"salt decodes to {len(salt)} bytes, bcrypt requires 16")
    if not BCRYPT_MIN_COST <= cost <= BCRYPT_MAX_COST:
        problems.append(f"cost {cost} outside the valid range "
                        f"{BCRYPT_MIN_COST}-{BCRYPT_MAX_COST}")
    return BcryptCheck(not problems, variant, cost, salt, tuple(problems),
                       BCRYPT_VERSION)


def _b64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    # validate=True: without it Python silently discards non-alphabet characters,
    # which would turn a corrupt hash into a plausible-looking empty salt.
    return base64.b64decode(value + padding, validate=True)


def _argon2_weaknesses(memory: int, iterations: int, parallelism: int,
                       salt: bytes) -> list[str]:
    issues = []
    if memory < OWASP_ARGON2_MEMORY_KIB:
        issues.append(f"memory cost {memory} KiB below OWASP minimum "
                      f"{OWASP_ARGON2_MEMORY_KIB} KiB")
    if iterations < OWASP_ARGON2_ITERATIONS:
        issues.append(f"iteration count {iterations} below OWASP minimum "
                      f"{OWASP_ARGON2_ITERATIONS}")
    if parallelism < 1:
        issues.append("parallelism must be at least 1")
    if len(salt) < MIN_SALT_BYTES:
        issues.append(f"salt is {len(salt)} bytes; at least {MIN_SALT_BYTES} recommended")
    return issues


def identify_hash(value: str) -> HashAnalysis:
    """Classify a stored hash string. Never raises on malformed input."""
    text = (value or "").strip()
    if not text:
        return HashAnalysis("unknown", notes=("empty value",), confidence=0.0)

    match = _ARGON2.match(text)
    if match:
        algorithm, version, memory, iterations, parallelism, salt, digest = match.groups()
        try:
            salt_bytes = _b64(salt)
            digest_length = len(_b64(digest))
        except (binascii.Error, ValueError):
            return HashAnalysis(algorithm, notes=("invalid base64",), confidence=0.4)
        weaknesses = _argon2_weaknesses(int(memory), int(iterations),
                                        int(parallelism), salt_bytes)
        return HashAnalysis(
            algorithm=algorithm,
            variant=f"v={version}",
            parameters={"version": int(version), "memory_kib": int(memory),
                        "iterations": int(iterations), "parallelism": int(parallelism)},
            salt=salt_bytes, digest_length=digest_length,
            weaknesses=tuple(weaknesses),
            notes=(("verification available" if algorithm == "argon2id" and HAVE_ARGON2
                    else "verification not available for this variant"),))

    match = _BCRYPT.match(text)
    if match:
        variant, cost_text, _salt_text, _digest = match.groups()
        check = validate_bcrypt(text)
        variant_name = variant or "2"
        weaknesses = []
        if check.cost < OWASP_BCRYPT_COST:
            weaknesses.append(f"cost {check.cost} below OWASP minimum {OWASP_BCRYPT_COST}")
        elif check.cost < RECOMMENDED_BCRYPT_COST:
            weaknesses.append(f"cost {check.cost} below recommended {RECOMMENDED_BCRYPT_COST}")
        if variant_name in {"2", "2a"}:
            weaknesses.append("legacy bcrypt variant; prefer $2b$")
        if variant_name == "2x":
            weaknesses.append("historic buggy variant ($2x$); migrate to $2b$")
        if HAVE_BCRYPT:
            note = (f"verification available (bcrypt {BCRYPT_VERSION})" if check.valid
                    else "malformed bcrypt hash; verification will fail")
        else:
            note = "bcrypt package is not installed; hash cannot be verified"
        return HashAnalysis(
            "bcrypt", variant=variant_name,
            parameters={"cost": check.cost}, salt=check.salt,
            digest_length=23, weaknesses=tuple(weaknesses),
            notes=(note,), confidence=0.95 if check.valid else 0.4)

    match = _SCRYPT.match(text)
    if match:
        log_n, r, p, salt, digest = match.groups()
        try:
            salt_bytes = _b64(salt)
            digest_length = len(_b64(digest))
        except (binascii.Error, ValueError):
            return HashAnalysis("scrypt", notes=("invalid base64",), confidence=0.4)
        n = 1 << int(log_n)
        weaknesses = []
        if n < OWASP_SCRYPT_N:
            weaknesses.append(f"N={n} below OWASP minimum {OWASP_SCRYPT_N}")
        if int(r) < OWASP_SCRYPT_R:
            weaknesses.append(f"r={r} below OWASP minimum {OWASP_SCRYPT_R}")
        if int(p) < OWASP_SCRYPT_P:
            weaknesses.append(f"p={p} below OWASP minimum {OWASP_SCRYPT_P}")
        if len(salt_bytes) < MIN_SALT_BYTES:
            weaknesses.append("salt shorter than 16 bytes")
        return HashAnalysis("scrypt", parameters={"ln": int(log_n), "n": n,
                                                  "r": int(r), "p": int(p)},
                            salt=salt_bytes, digest_length=digest_length,
                            weaknesses=tuple(weaknesses))

    for pattern, algorithm in ((_PBKDF2_DJANGO, "pbkdf2"),
                               (_PBKDF2_PASSLIB, "pbkdf2")):
        match = pattern.match(text)
        if match:
            digest_name, iterations, salt, digest = match.groups()
            try:
                salt_bytes = _b64(salt)
                digest_length = len(_b64(digest))
            except (binascii.Error, ValueError):
                return HashAnalysis("pbkdf2", variant=digest_name,
                                    notes=("invalid base64",), confidence=0.4)
            iterations_value = int(iterations)
            minimum = (OWASP_PBKDF2_SHA1_ITERATIONS if digest_name in {"sha1", "sha"}
                       else OWASP_PBKDF2_SHA256_ITERATIONS)
            weaknesses = []
            if iterations_value < minimum:
                weaknesses.append(f"{iterations_value} iterations below OWASP "
                                  f"minimum {minimum} for {digest_name}")
            if len(salt_bytes) < MIN_SALT_BYTES:
                weaknesses.append("salt shorter than 16 bytes")
            return HashAnalysis("pbkdf2", variant=digest_name,
                                parameters={"iterations": iterations_value},
                                salt=salt_bytes, digest_length=digest_length,
                                weaknesses=tuple(weaknesses))

    match = _CRYPT_MD5.match(text)
    if match:
        salt, _digest = match.groups()
        return HashAnalysis("md5crypt", parameters={"rounds": 1000},
                            salt=salt.encode(), digest_length=16,
                            weaknesses=("MD5-based crypt is obsolete",),
                            confidence=0.95)
    match = _CRYPT_SHA256.match(text)
    if match:
        _group, rounds, salt, _digest = match.groups()
        return HashAnalysis("sha256crypt",
                            parameters={"rounds": int(rounds) if rounds else 5000},
                            salt=salt.encode(), digest_length=32,
                            weaknesses=("SHA-crypt is not a memory-hard KDF",))
    match = _CRYPT_SHA512.match(text)
    if match:
        _group, rounds, salt, _digest = match.groups()
        return HashAnalysis("sha512crypt",
                            parameters={"rounds": int(rounds) if rounds else 5000},
                            salt=salt.encode(), digest_length=64,
                            weaknesses=("SHA-crypt is not a memory-hard KDF",))

    match = _LDAP.match(text)
    if match:
        scheme, payload = match.groups()
        try:
            raw = _b64(payload)
        except (binascii.Error, ValueError):
            raw = b""
        digest = {"SSHA": 20, "SSHA256": 32, "SSHA512": 64, "SHA": 20,
                  "MD5": 16}.get(scheme)
        if digest:
            salt = raw[digest:] if scheme.startswith("SSHA") else b""
            weaknesses = []
            if scheme in {"SHA", "MD5"}:
                weaknesses.append("unsalted LDAP hash")
            if scheme == "MD5":
                weaknesses.append("MD5 is obsolete for password storage")
            return HashAnalysis(scheme.lower(), salt=salt, digest_length=digest,
                                weaknesses=tuple(weaknesses))

    if _HEX.match(text):
        length = len(text)
        mapping = {32: ("md5", 16), 40: ("sha1", 20), 56: ("sha224", 28),
                   64: ("sha256", 32), 96: ("sha384", 48), 128: ("sha512", 64)}
        if length in mapping:
            name, digest = mapping[length]
            return HashAnalysis("raw-hash", variant=name, digest_length=digest,
                                confidence=0.6,
                                weaknesses=("unsalted general-purpose hash; not a "
                                            "password KDF",),
                                notes=("could also be a non-password digest",))
    if text.startswith(("$2a$", "$2b$", "$2x$", "$2y$", "$2$")):
        return HashAnalysis(
            "bcrypt", variant=text[1:3],
            confidence=0.3,
            notes=("malformed bcrypt hash: expected $2b$CC$<22 salt><31 digest> "
                   f"but got {len(text)} characters",),
            weaknesses=("truncated or corrupt bcrypt string",))
    return HashAnalysis("unknown", confidence=0.0)


# ---------------------------------------------------------------------------
# strength
# ---------------------------------------------------------------------------

def _charset_size(password: str) -> int:
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(not c.isalnum() for c in password):
        size += 33
    return max(size, 1)


def _pattern_findings(password: str) -> list[str]:
    lowered = password.lower()
    findings: list[str] = []
    if lowered in COMMON_PASSWORDS:
        findings.append("exact match in the built-in common-password list")
    for word in COMMON_PASSWORDS:
        if len(word) >= 6 and word in lowered:
            findings.append(f"contains the common word {word!r}")
            break
    if re.search(r"(.)\1{2,}", lowered):
        findings.append("contains a repeated character run")
    for row in KEYBOARD_ROWS:
        for width in (4, 5):
            for start in range(0, len(row) - width + 1):
                chunk = row[start:start + width]
                if chunk in lowered or chunk[::-1] in lowered:
                    findings.append(f"contains a keyboard walk ({chunk!r})")
                    break
            else:
                continue
            break
    if re.search(r"(19|20)\d{2}", lowered):
        findings.append("contains what looks like a year")
    if re.search(r"(?:0[1-9]|[12]\d|3[01])[/-](?:0[1-9]|1[0-2])[/-]\d{2,4}", lowered):
        findings.append("contains what looks like a date")
    for sequence in SEQUENCES:
        for width in (4,):
            for start in range(0, len(sequence) - width + 1):
                chunk = sequence[start:start + width]
                if chunk in lowered or chunk[::-1] in lowered:
                    findings.append("contains a sequential run")
                    break
            else:
                continue
            break
    if len(password) < 8:
        findings.append("shorter than 8 characters")
    return findings


def evaluate_strength(password: str) -> StrengthReport:
    """Heuristic strength estimate with explicit assumptions."""
    if password is None:
        password = ""
    length = len(password)
    charset = _charset_size(password)
    raw_bits = length * math.log2(charset) if length else 0.0
    findings = _pattern_findings(password)
    penalty = 0.0
    for finding in findings:
        if "exact match" in finding:
            penalty += min(raw_bits, 30.0)
        elif "common word" in finding:
            penalty += 8.0
        elif "repeated" in finding:
            penalty += 6.0
        elif "keyboard" in finding:
            penalty += 7.0
        elif "sequential" in finding:
            penalty += 6.0
        elif "year" in finding or "date" in finding:
            penalty += 4.0
        elif "shorter" in finding:
            penalty += 4.0
    effective = max(0.0, raw_bits - penalty)
    if effective >= 80:
        label = "strong"
    elif effective >= 60:
        label = "reasonable"
    elif effective >= 40:
        label = "weak"
    else:
        label = "very weak"
    return StrengthReport(length=length, charset_size=charset,
                          raw_entropy_bits=round(raw_bits, 2),
                          effective_entropy_bits=round(effective, 2),
                          label=label, findings=tuple(findings), confidence=0.6)


def evaluate_policy(password: str, *, minimum_length: int = 12,
                    require_classes: int = 3) -> tuple[bool, list[str]]:
    problems: list[str] = []
    if len(password) < minimum_length:
        problems.append(f"shorter than policy minimum {minimum_length}")
    classes = sum((any(c.islower() for c in password),
                   any(c.isupper() for c in password),
                   any(c.isdigit() for c in password),
                   any(not c.isalnum() for c in password)))
    if classes < require_classes:
        problems.append(f"uses {classes} character classes; policy requires "
                        f"{require_classes}")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("is a common password")
    return (not problems, problems)


# ---------------------------------------------------------------------------
# storage auditing
# ---------------------------------------------------------------------------

def audit_storage(records: Iterable[tuple[str, str]]) -> list[StorageFinding]:
    """Audit ``(account_label, stored_hash)`` pairs.

    Account labels are echoed; hash material is never included in findings.
    """
    findings: list[StorageFinding] = []
    salts: dict[bytes, str] = {}
    for label, stored in records:
        analysis = identify_hash(stored)
        if analysis.algorithm in {"unknown", "raw-hash"}:
            findings.append(StorageFinding(
                "high", analysis.algorithm, "not-a-password-hash",
                f"{label}: value is not a recognised password-hash format",
                "store passwords with Argon2id, scrypt or bcrypt"))
            continue
        for weakness in analysis.weaknesses:
            severity = "high" if ("obsolete" in weakness or "unsalted" in weakness
                                  or "below OWASP" in weakness) else "medium"
            findings.append(StorageFinding(
                severity, analysis.algorithm, "weak-configuration",
                f"{label}: {weakness}", _recommendation(analysis.algorithm)))
        if not analysis.salt:
            findings.append(StorageFinding(
                "critical", analysis.algorithm, "missing-salt",
                f"{label}: no salt present", "use a unique random salt per password"))
        elif len(analysis.salt) < MIN_SALT_BYTES:
            findings.append(StorageFinding(
                "medium", analysis.algorithm, "short-salt",
                f"{label}: salt is {len(analysis.salt)} bytes",
                f"use at least {MIN_SALT_BYTES} random bytes"))
        if analysis.salt:
            if analysis.salt in salts:
                findings.append(StorageFinding(
                    "critical", analysis.algorithm, "duplicate-salt",
                    f"{label}: salt is reused by {salts[analysis.salt]}",
                    "generate a fresh random salt for every password"))
            else:
                salts[analysis.salt] = label
    return findings


def _recommendation(algorithm: str) -> str:
    if algorithm.startswith("argon2"):
        return (f"Argon2id with >= {OWASP_ARGON2_MEMORY_KIB} KiB memory, "
                f">= {OWASP_ARGON2_ITERATIONS} iterations, p=1")
    if algorithm == "bcrypt":
        return f"bcrypt with cost >= {RECOMMENDED_BCRYPT_COST} ($2b$)"
    if algorithm == "scrypt":
        return (f"scrypt N=2^17, r=8, p=1 or stronger")
    if algorithm == "pbkdf2":
        return (f"PBKDF2-HMAC-SHA256 with >= {OWASP_PBKDF2_SHA256_ITERATIONS} "
                "iterations, or migrate to Argon2id")
    return "migrate to Argon2id"


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

def _constant_time(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)


def verify_hash(password: str, stored: str) -> tuple[bool | None, str]:
    """Verify a password against a stored hash.

    Returns ``(None, reason)`` when this installation cannot compute the
    algorithm. Never raises for malformed input.
    """
    analysis = identify_hash(stored)
    text = stored.strip()
    try:
        if analysis.algorithm == "bcrypt":
            if not HAVE_BCRYPT:
                return None, "bcrypt package is not installed"
            check = validate_bcrypt(text)
            if not check.valid:
                return False, check.describe()
            encoded = password.encode("utf-8")
            if b"\x00" in encoded:
                return False, "bcrypt rejects NUL bytes in passwords"
            if len(encoded) > BCRYPT_MAX_PASSWORD_BYTES:
                return False, (f"password is {len(encoded)} bytes; bcrypt only covers "
                               f"{BCRYPT_MAX_PASSWORD_BYTES} and ZEUS will not truncate "
                               "it silently")
            matched = _bcrypt.checkpw(encoded, text.encode("ascii"))
            return matched, (f"bcrypt {check.variant} cost {check.cost} "
                             f"{'verified' if matched else 'did not match'}")
        if analysis.algorithm == "argon2id" and HAVE_ARGON2:
            match = _ARGON2.match(text)
            assert match is not None
            _, _, memory, iterations, parallelism, salt, digest = match.groups()
            derived = Argon2id(salt=_b64(salt), length=len(_b64(digest)),
                               iterations=int(iterations),
                               lanes=int(parallelism),
                               memory_cost=int(memory)).derive(password.encode())
            return _constant_time(derived, _b64(digest)), "argon2id verified"
        if analysis.algorithm == "pbkdf2":
            pattern = (_PBKDF2_DJANGO if _PBKDF2_DJANGO.match(text)
                       else _PBKDF2_PASSLIB)
            match = pattern.match(text)
            assert match is not None
            digest_name, iterations, salt, digest = match.groups()
            name = {"sha": "sha1"}.get(digest_name, digest_name)
            derived = hashlib.pbkdf2_hmac(name, password.encode(), _b64(salt),
                                          int(iterations), dklen=len(_b64(digest)))
            return _constant_time(derived, _b64(digest)), "pbkdf2 verified"
        if analysis.algorithm == "scrypt":
            match = _SCRYPT.match(text)
            assert match is not None
            log_n, r, p, salt, digest = match.groups()
            derived = hashlib.scrypt(password.encode(), salt=_b64(salt),
                                     n=1 << int(log_n), r=int(r), p=int(p),
                                     dklen=len(_b64(digest)),
                                     maxmem=256 * 1024 * 1024)
            return _constant_time(derived, _b64(digest)), "scrypt verified"
    except (ValueError, binascii.Error) as exc:
        return False, f"malformed hash: {exc}"
    except Exception as exc:  # pragma: no cover - backend specific
        return None, f"verification unavailable: {exc}"
    return None, f"no verifier for {analysis.algorithm}{analysis.variant and '-' + analysis.variant}"


# ---------------------------------------------------------------------------
# known-answer tests
# ---------------------------------------------------------------------------

# RFC 6070 PBKDF2-HMAC-SHA1 vectors (password, salt, iterations, expected hex).
PBKDF2_VECTORS = (
    ("password", "salt", 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
    ("password", "salt", 2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
    ("password", "salt", 4096, "4b007901b765489abead49d926f721d065a429c1"),
    ("passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt",
     4096, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
)

# RFC 7914 scrypt vector: scrypt("", "", 16, 1, 1, 64).
SCRYPT_VECTOR = ("", "", 16, 1, 1, 64,
                 "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
                 "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")


@dataclass(frozen=True)
class PasswordKAT:
    name: str
    passed: bool
    detail: str


def run_known_answer_tests() -> list[PasswordKAT]:
    results: list[PasswordKAT] = []
    for index, (password, salt, iterations, expected) in enumerate(PBKDF2_VECTORS):
        derived = hashlib.pbkdf2_hmac("sha1", password.encode(), salt.encode(),
                                      iterations, dklen=len(expected) // 2)
        results.append(PasswordKAT(
            f"pbkdf2-sha1-rfc6070-{index + 1}",
            derived.hex() == expected,
            f"iterations={iterations}"))
    password, salt, n, r, p, length, expected = SCRYPT_VECTOR
    derived = hashlib.scrypt(password.encode(), salt=salt.encode(), n=n, r=r, p=p,
                             dklen=length)
    results.append(PasswordKAT("scrypt-rfc7914", derived.hex() == expected,
                               f"n={n},r={r},p={p}"))
    if HAVE_ARGON2:
        # Cross-check cryptography's Argon2id against a second independent
        # derivation with the same parameters (determinism) and confirm a wrong
        # password fails. A published external vector is not bundled, so this is
        # labelled as a determinism check, not a KAT.
        first = Argon2id(salt=b"s" * 16, length=32, iterations=2,
                         lanes=1, memory_cost=19_456).derive(b"correct horse")
        second = Argon2id(salt=b"s" * 16, length=32, iterations=2,
                          lanes=1, memory_cost=19_456).derive(b"correct horse")
        wrong = Argon2id(salt=b"s" * 16, length=32, iterations=2,
                         lanes=1, memory_cost=19_456).derive(b"wrong horse")
        results.append(PasswordKAT(
            "argon2id-determinism",
            first == second and first != wrong,
            "same input reproduces, different input diverges"))
    return results


# ---------------------------------------------------------------------------
# synthetic dataset
# ---------------------------------------------------------------------------

def synthesize_dataset(count: int = 24, seed: int = 0) -> list[dict[str, str]]:
    """Deterministic synthetic credential fixtures. No real secrets."""
    import random

    rng = random.Random(seed)
    strong = ["Vq7#Kp2!mZx9", "Tundra!42*Ridge", "9?Lumen#Delta_77",
              "Cobalt&Fjord^31", "Nimbus$Quartz!8"]
    weak = ["password", "123456", "qwerty123", "Summer2024", "admin",
            "letmein", "P@ssw0rd", "dragon99"]
    dataset: list[dict[str, str]] = []
    for index in range(count):
        use_weak = index % 2 == 0
        pool = weak if use_weak else strong
        password = pool[(index // 2) % len(pool)]
        stored = _synthesise_hash(password, rng)
        dataset.append({"label": f"synthetic-{index:03d}",
                        "password": password, "stored": stored})
    return dataset


def _synthesise_hash(password: str, rng) -> str:
    choice = rng.randrange(4)
    salt = bytes(rng.randrange(256) for _ in range(16))
    if choice == 0:
        iterations = rng.choice((1_000, 600_000))
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
        return (f"pbkdf2_sha256${iterations}$"
                f"{base64.b64encode(salt).decode().rstrip('=')}$"
                f"{base64.b64encode(digest).decode().rstrip('=')}")
    if choice == 1:
        n = rng.choice((2 ** 14, 2 ** 17))
        digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32,
                                maxmem=256 * 1024 * 1024)
        return (f"scrypt$ln={n.bit_length() - 1},r=8,p=1$"
                f"{base64.b64encode(salt).decode().rstrip('=')}$"
                f"{base64.b64encode(digest).decode().rstrip('=')}")
    if choice == 2 and HAVE_ARGON2:
        memory = rng.choice((8_192, 19_456))
        digest = Argon2id(salt=salt, length=32, iterations=2, lanes=1,
                          memory_cost=memory).derive(password.encode())
        return (f"$argon2id$v=19$m={memory},t=2,p=1$"
                f"{base64.b64encode(salt).decode().rstrip('=')}$"
                f"{base64.b64encode(digest).decode().rstrip('=')}")
    digest = hashlib.sha256(password.encode()).hexdigest()
    return digest


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------

def sanitized_report(findings: Sequence[StorageFinding]) -> str:
    lines = ["PASSWORD STORAGE ASSESSMENT", ""]
    if not findings:
        lines.append("No storage weaknesses detected in the supplied records.")
    for finding in findings:
        lines.append(f"[{finding.severity.upper()}] {finding.code}: {finding.detail}")
        if finding.recommendation:
            lines.append(f"    recommendation: {finding.recommendation}")
    lines.append("")
    lines.append("No plaintext password or hash material is included in this report.")
    return "\n".join(lines)


class PasswordSecurityEngine:
    """Facade used by the UI and tests."""

    def identify(self, stored: str) -> HashAnalysis:
        return identify_hash(stored)

    def strength(self, password: str) -> StrengthReport:
        return evaluate_strength(password)

    def policy(self, password: str, **kwargs) -> tuple[bool, list[str]]:
        return evaluate_policy(password, **kwargs)

    def audit(self, records: Iterable[tuple[str, str]]) -> list[StorageFinding]:
        return audit_storage(records)

    def verify(self, password: str, stored: str) -> tuple[bool | None, str]:
        return verify_hash(password, stored)

    def kats(self) -> list[PasswordKAT]:
        return run_known_answer_tests()

    def dataset(self, count: int = 24, seed: int = 0) -> list[dict[str, str]]:
        return synthesize_dataset(count, seed)

    def report(self, findings: Sequence[StorageFinding]) -> str:
        return sanitized_report(findings)

    def random_password(self, length: int = 20) -> str:
        if length < 8:
            raise ValueError("length must be at least 8")
        lower = "abcdefghijkmnopqrstuvwxyz"
        upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        digits = "23456789"
        symbols = "!@#$%^&*-_=+?"
        alphabet = lower + upper + digits + symbols
        # Guarantee every class is present, then fill and shuffle. Without this
        # a 20-character draw occasionally lacked a digit entirely.
        required = [pysecrets.choice(lower), pysecrets.choice(upper),
                    pysecrets.choice(digits), pysecrets.choice(symbols)]
        remainder = [pysecrets.choice(alphabet) for _ in range(length - 4)]
        characters = required + remainder
        pysecrets.SystemRandom().shuffle(characters)
        return "".join(characters)
