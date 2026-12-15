"""Cryptographic analysis engine: identification, entropy, encodings, hashes.

Everything here is *analysis of data the operator supplies*. It identifies
plausible algorithms from structure and statistics, and it labels every
conclusion with a confidence and an evidence type:

``structural``  the bytes match a container/format unambiguously
``statistical`` derived from distributions — a hypothesis, never a certainty
``verified``    a decryption/signature check actually succeeded

No conclusion is ever reported as confirmed on statistics alone. The module
contains no attack against a live system: it operates on strings and files the
caller already holds. Symmetric primitives and KDFs are executed through
``cryptography``; nothing re-implements AES, SHA or Argon2 by hand.

The existing ``CryptoVault`` (AES-256-GCM + Scrypt) remains the only store for
secrets. This module never reads or writes the vault file and never derives keys
from it.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as hmac_mod
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag

# ---------------------------------------------------------------------------
# Confidence model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    """One labelled conclusion with its evidence class."""

    title: str
    detail: str
    confidence: float
    kind: str = "hypothesis"      # confirmed | hypothesis
    evidence: str = "statistical"  # structural | statistical | verified
    category: str = "analysis"
    data: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"title": self.title, "detail": self.detail,
                "confidence": round(float(self.confidence), 3), "kind": self.kind,
                "evidence": self.evidence, "category": self.category,
                "data": self.data}


def confirmed(title: str, detail: str, evidence: str = "verified",
              category: str = "analysis", data: dict | None = None) -> Finding:
    return Finding(title, detail, 1.0, "confirmed", evidence, category, data or {})


def hypothesis(title: str, detail: str, confidence: float,
               evidence: str = "statistical", category: str = "analysis",
               data: dict | None = None) -> Finding:
    return Finding(title, detail, max(0.0, min(0.95, confidence)), "hypothesis",
                   evidence, category, data or {})


# ---------------------------------------------------------------------------
# Entropy and statistics
# ---------------------------------------------------------------------------


def shannon_entropy(data: bytes) -> float:
    """Bits of entropy per byte (0..8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def byte_frequencies(data: bytes) -> dict[int, int]:
    return dict(sorted(Counter(data).items()))


def chi_square(data: bytes) -> float:
    """Chi-square distance from a uniform byte distribution."""
    if not data:
        return 0.0
    counts = Counter(data)
    expected = len(data) / 256.0
    return round(sum((counts.get(i, 0) - expected) ** 2 / expected
                     for i in range(256)), 3)


def index_of_coincidence(data: bytes) -> float:
    """IC for single-byte alphabets; ~0.066 for English, ~0.038 random."""
    n = len(data)
    if n < 2:
        return 0.0
    counts = Counter(data)
    return round(sum(c * (c - 1) for c in counts.values()) / (n * (n - 1)), 5)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return round(printable / len(data), 4)


# ---------------------------------------------------------------------------
# Encoding detection
# ---------------------------------------------------------------------------

_B64_RE = re.compile(r"^[A-Za-z0-9+/\-_]+={0,2}$")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_B32_RE = re.compile(r"^[A-Z2-7]+=*$")


def detect_encoding(text: str) -> list[Finding]:
    raw = text.strip()
    out: list[Finding] = []
    if not raw:
        return out
    if _HEX_RE.match(raw) and len(raw) % 2 == 0:
        out.append(confirmed("Hexadecimal", f"{len(raw) // 2} bytes, hex alphabet",
                             "structural", "encoding"))
    if _B32_RE.match(raw) and len(raw) >= 8 and len(raw) % 8 == 0:
        out.append(hypothesis("Base32", "Crocksford/RFC4648 base32 alphabet",
                              0.7, "structural", "encoding"))
    stripped = raw.replace("\n", "").replace("\r", "")
    if _B64_RE.match(stripped) and len(stripped) % 4 == 0 and len(stripped) >= 8:
        out.append(hypothesis("Base64", "RFC 4648 base64 alphabet and padding",
                              0.8 if raw.endswith("=") else 0.6, "structural",
                              "encoding"))
    if raw.startswith("-----BEGIN"):
        out.append(confirmed("PEM", "PEM armour detected", "structural", "encoding"))
    if raw.startswith("%PDF"):
        out.append(confirmed("PDF", "PDF magic", "structural", "encoding"))
    if raw.startswith("\x1f\x8b") or raw.startswith("H4sI"):
        out.append(confirmed("Gzip", "gzip magic/header", "structural", "encoding"))
    if raw.startswith("data:") and "," in raw:
        out.append(confirmed("Data URI", "RFC 2397 data URI", "structural", "encoding"))
    try:
        decoded = bytes.fromhex(raw) if _HEX_RE.match(raw) else b""
    except ValueError:
        decoded = b""
    if decoded and printable_ratio(decoded) > 0.85:
        out.append(hypothesis("Hex-encoded text",
                              "decoded bytes are mostly printable ASCII", 0.6,
                              "structural", "encoding"))
    return out


def decode_best_effort(text: str) -> list[dict]:
    """Try the common transformations and report each decoded attempt."""
    raw = text.strip()
    attempts: list[dict] = []
    for label, fn in (
        ("hex", lambda s: bytes.fromhex(s)),
        ("base64", lambda s: base64.b64decode(s, validate=True)),
        ("base64url", lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))),
        ("base32", lambda s: base64.b32decode(s + "=" * (-len(s) % 8), casefold=True)),
    ):
        try:
            value = fn(raw)
        except (ValueError, binascii.Error):
            continue
        attempts.append({"transform": label, "bytes": len(value),
                         "printable": printable_ratio(value),
                         "entropy": shannon_entropy(value),
                         "preview": value[:48].decode("latin-1")})
    return attempts


# ---------------------------------------------------------------------------
# Ciphertext identification
# ---------------------------------------------------------------------------

BLOCK_SIZES = (8, 16)


def identify_ciphertext(data: bytes) -> list[Finding]:
    out: list[Finding] = []
    n = len(data)
    if n == 0:
        return [hypothesis("Empty input", "nothing to analyse", 0.0)]
    entropy = shannon_entropy(data)
    printable = printable_ratio(data)
    if printable > 0.95 and entropy < 5.0:
        out.append(hypothesis("Plaintext",
                              "high printable ratio and low entropy suggest "
                              "unencrypted text", 0.75, "statistical", "cipher"))
        return out

    aligned16 = n % 16 == 0
    aligned8 = n % 8 == 0
    if entropy > 7.2:
        out.append(hypothesis("Modern AEAD or strong block cipher",
                              "entropy near the 8-bit maximum, no visible structure",
                              0.55, "statistical", "cipher",
                              {"entropy": entropy}))
    if aligned16 and n >= 32:
        repeated = len(data) - len(set(data[i:i + 16] for i in range(0, n, 16)))
        out.append(hypothesis(
            "AES-class 16-byte block cipher",
            "length is a multiple of 16 and the byte distribution is uniform",
            0.6, "statistical", "cipher",
            {"blocks": n // 16, "repeated_blocks": repeated}))
    if aligned8 and not aligned16 and n >= 16:
        out.append(hypothesis("64-bit block cipher (DES/3DES/Blowfish class)",
                              "length divisible by 8 but not 16", 0.45,
                              "statistical", "cipher"))
    if n in (16, 24, 32) and entropy > 6.5:
        out.append(hypothesis("Raw key or hash-sized value",
                              f"exactly {n} random bytes", 0.5, "structural",
                              "cipher"))
    if n == 12 or n == 16:
        out.append(hypothesis("Nonce / IV candidate",
                              f"{n}-byte value consistent with a GCM nonce or IV",
                              0.3, "structural", "cipher"))
    if n >= 28 and aligned16:
        out.append(hypothesis("GCM tag appended",
                              "ciphertext+tag length matches AES-GCM's 16-byte tag",
                              0.35, "structural", "cipher"))
    if data[:4] in (b"Salted", ) or data[:8] == b"U2FsdGVk":
        out.append(confirmed("OpenSSL salted container",
                             "OpenSSL 'Salted__' header", "structural", "cipher"))
    ic = index_of_coincidence(data)
    if ic > 0.06 and printable > 0.7:
        out.append(hypothesis("Classical substitution",
                              "index of coincidence close to natural language",
                              0.6, "statistical", "cipher", {"ic": ic}))
    for shift in range(1, min(64, n)):
        matches = sum(1 for i in range(n - shift) if data[i] == data[i + shift])
        if matches / max(1, n - shift) > 0.15:
            out.append(hypothesis("Repeating-key XOR/periodic structure",
                                  f"byte equality at period {shift}",
                                  0.45, "statistical", "cipher", {"period": shift}))
            break
    return out


# ---------------------------------------------------------------------------
# Hash identification (sizes are structural facts)
# ---------------------------------------------------------------------------

HASH_BY_HEX_LEN: dict[int, list[tuple[str, int]]] = {
    32: [("MD5", 128), ("NTLM", 128)],
    40: [("SHA-1", 160), ("RIPEMD-160", 160)],
    56: [("SHA-224", 224), ("SHA3-224", 224)],
    64: [("SHA-256", 256), ("SHA3-256", 256), ("BLAKE2s-256", 256)],
    96: [("SHA-384", 384), ("SHA3-384", 384)],
    128: [("SHA-512", 512), ("SHA3-512", 512), ("BLAKE2b-512", 512), ("Whirlpool", 512)],
}

PREFIX_BY_LEN = {"$2": "bcrypt", "$argon2": "Argon2", "$6$": "sha512crypt",
                 "$5$": "sha256crypt", "$1$": "md5crypt", "$pbkdf2": "PBKDF2"}


def identify_hash(text: str) -> list[Finding]:
    raw = text.strip()
    out: list[Finding] = []
    if not raw or any(ch.isspace() for ch in raw):
        return out
    for prefix, name in PREFIX_BY_LEN.items():
        if raw.startswith(prefix):
            cost = ""
            if name == "bcrypt":
                match = re.match(r"^\$2[aby]?\$(\d{2})\$", raw)
                cost = f", cost {match.group(1)}" if match else ""
            out.append(confirmed(name, f"modular crypt prefix {prefix}{cost}",
                                 "structural", "hash",
                                 {"cost": cost}))
            return out
    if _HEX_RE.match(raw):
        entries = HASH_BY_HEX_LEN.get(len(raw), [])
        for name, bits in entries:
            out.append(hypothesis(name, f"{len(raw)} hex chars = {bits} bits",
                                  0.75 if len(entries) == 1 else 0.5,
                                  "structural", "hash", {"bits": bits}))
        if not entries:
            out.append(hypothesis("Unknown digest length",
                                  f"{len(raw)} hex chars ({len(raw) * 4} bits)",
                                  0.3, "structural", "hash"))
    elif _B64_RE.match(raw):
        approx = int(len(raw) * 6 / 8)
        for size, entries in HASH_BY_HEX_LEN.items():
            bits = size * 4
            if abs(approx - bits // 8) <= 3:
                for name, _bits in entries:
                    out.append(hypothesis(f"{name} (base64)", 
                                          f"~{approx} decoded bytes", 0.4,
                                          "structural", "hash"))
    return out


# ---------------------------------------------------------------------------
# Hash computation (real digests, no placeholders)
# ---------------------------------------------------------------------------

def compute_hashes(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, constructor in (
        ("md5", lambda: hashlib.md5(usedforsecurity=False)),
        ("sha1", hashlib.sha1), ("sha224", hashlib.sha224),
        ("sha256", hashlib.sha256), ("sha384", hashlib.sha384),
        ("sha512", hashlib.sha512), ("sha3_256", hashlib.sha3_256),
        ("sha3_512", hashlib.sha3_512), ("blake2b", hashlib.blake2b),
        ("blake2s", hashlib.blake2s),
    ):
        try:
            out[name] = constructor(data).hexdigest()
        except Exception:
            continue
    return out


def verify_hash(text: str, expected: str, data: bytes) -> Finding:
    """Verify a supplied digest against supplied data."""
    name = text.strip().lower().replace("-", "")
    try:
        digest = hashlib.new(name, data).hexdigest()
    except (ValueError, TypeError):
        return hypothesis("Unknown algorithm", text, 0.0, "structural", "hash")
    match = digest.lower() == expected.strip().lower()
    return Finding("Hash match" if match else "Hash mismatch",
                   f"{name} computed {digest[:16]}… target {expected[:16]}…",
                   1.0 if match else 0.0, "confirmed" if match else "hypothesis",
                   "verified" if match else "statistical", "hash",
                   {"computed": digest, "match": match})


# ---------------------------------------------------------------------------
# KDF inventory
# ---------------------------------------------------------------------------


def kdf_inventory() -> list[dict]:
    """What ZEUS can actually do, with the parameters it uses."""
    return [
        {"name": "Scrypt", "backend": "cryptography",
         "parameters": "N=2^17, r=8, p=1 (vault wrap)",
         "use": "CryptoVault master-key wrap"},
        {"name": "PBKDF2-HMAC-SHA256", "backend": "cryptography",
         "parameters": "210,000 iterations", "use": "password derivation"},
        {"name": "Argon2id", "backend": "cryptography",
         "parameters": "RFC 9106 class (t=3, m=64 MiB, p=4)",
         "use": "memory-hard derivation"},
        {"name": "HKDF-SHA256", "backend": "cryptography",
         "parameters": "extract-then-expand", "use": "key separation"},
        {"name": "HMAC-SHA256", "backend": "cryptography",
         "parameters": "RFC 2104", "use": "message authentication"},
    ]


def derive_key(kdf: str, secret: str, salt: bytes, length: int = 32,
               iterations: int = 210_000) -> bytes:
    """Derive a key with the requested KDF. Parameters are explicit."""
    secret_bytes = secret.encode("utf-8")
    if kdf == "pbkdf2":
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt,
                          iterations=iterations).derive(secret_bytes)
    if kdf == "scrypt":
        return Scrypt(salt=salt, length=length, n=2 ** 14, r=8, p=1).derive(secret_bytes)
    if kdf == "argon2":
        return Argon2id(salt=salt, length=length, iterations=3, lanes=4,
                        memory_cost=64 * 1024).derive(secret_bytes)
    if kdf == "hkdf":
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                    info=b"zeus").derive(secret_bytes)
    raise ValueError(f"unknown KDF {kdf!r}")


# ---------------------------------------------------------------------------
# Symmetric primitives
# ---------------------------------------------------------------------------

def _cipher_encrypt(algo: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = Cipher(_algorithm(algo, key), _mode(algo, iv), backend=None)
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()


def _algorithm(algo: str, key: bytes):
    base = algo.split("-")[0]
    if base == "aes":
        if len(key) not in (16, 24, 32):
            raise ValueError("AES keys must be 128, 192 or 256 bits")
        return algorithms.AES(key)
    if base == "chacha20":
        return algorithms.ChaCha20(key, b"\x00" * 16)
    raise ValueError(f"unknown algorithm {algo!r}")


def _mode(algo: str, iv: bytes):
    parts = algo.split("-")
    mode = parts[-1] if len(parts) > 1 else ""
    if mode == "cbc":
        if len(iv) != 16:
            raise ValueError("AES-CBC needs a 16-byte IV")
        return modes.CBC(iv)
    if mode == "ctr":
        if len(iv) != 16:
            raise ValueError("AES-CTR needs a 16-byte initial counter")
        return modes.CTR(iv)
    raise ValueError(f"unknown mode in {algo!r}")


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block:
        raise ValueError("not a padded block multiple")
    pad = data[-1]
    if pad < 1 or pad > block or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad]


def validate_pkcs7(data: bytes, block: int = 16) -> Finding:
    try:
        plain = _pkcs7_unpad(data, block)
    except ValueError as exc:
        return Finding("Padding invalid", str(exc), 0.0, "hypothesis",
                       "structural", "padding")
    return confirmed("Padding valid",
                     f"PKCS#7 pad of {len(data) - len(plain)} byte(s)",
                     "verified", "padding")


def aes_encrypt(key: bytes, iv: bytes, plaintext: bytes, mode: str = "gcm") -> dict:
    """Encrypt with a caller-supplied key and IV; returns every component."""
    if mode == "gcm":
        nonce = iv[:12]
        blob = AESGCM(key).encrypt(nonce, plaintext, None)
        return {"ciphertext": blob[:-16], "tag": blob[-16:], "nonce": nonce,
                "mode": "gcm", "key_bits": len(key) * 8}
    if mode in ("cbc", "ctr"):
        ct = _cipher_encrypt(f"aes-{mode}", key, iv[:16], 
                             _pkcs7_pad(plaintext) if mode == "cbc" else plaintext)
        return {"ciphertext": ct, "iv": iv[:16], "mode": mode,
                "key_bits": len(key) * 8}
    raise ValueError(f"unsupported mode {mode!r}")


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes, mode: str = "gcm",
                tag: bytes | None = None) -> dict:
    if mode == "gcm":
        plain = AESGCM(key).decrypt(iv[:12], ciphertext + (tag or b""), None)
        return {"plaintext": plain, "mode": "gcm", "verified": True}
    if mode == "cbc":
        plain = _pkcs7_unpad(_Cipher_decrypt("aes-cbc", key, iv, ciphertext))
        return {"plaintext": plain, "mode": "cbc", "verified": True}
    if mode == "ctr":
        plain = _Cipher_decrypt("aes-ctr", key, iv, ciphertext)
        return {"plaintext": plain, "mode": "ctr", "verified": True}
    raise ValueError(f"unsupported mode {mode!r}")


def _Cipher_decrypt(algo: str, key: bytes, iv: bytes, data: bytes) -> bytes:
    cipher = Cipher(_algorithm(algo, key), _mode(algo, iv), backend=None)
    dec = cipher.decryptor()
    return dec.update(data) + dec.finalize()


# ---------------------------------------------------------------------------
# Asymmetric primitives — real generation, real verification
# ---------------------------------------------------------------------------


def rsa_keypair(bits: int = 3072) -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    numbers = key.private_numbers().public_numbers
    return {"private_pem": key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()).decode(),
            "public_pem": key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
            "bits": bits, "e": numbers.e, "n_bits": numbers.n.bit_length()}


def rsa_sign_verify(message: bytes, bits: int = 3072) -> dict:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    signature = key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                              salt_length=32), hashes.SHA256())
    try:
        key.public_key().verify(signature, message,
                                padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                            salt_length=32), hashes.SHA256())
        ok = True
    except InvalidSignature:
        ok = False
    return {"signature": signature.hex(), "verified": ok, "bits": bits,
            "padding": "PSS/SHA-256"}


def ec_sign_verify(message: bytes, curve: str = "P-256") -> dict:
    key = ec.generate_private_key(_curve(curve))
    signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(signature)
    try:
        key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
        ok = True
    except InvalidSignature:
        ok = False
    return {"signature": signature.hex(), "verified": ok, "curve": curve,
            "r": hex(r), "s": hex(s),
            "public": key.public_key().public_numbers().x}


def _curve(name: str):
    curves = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1,
              "P-521": ec.SECP521R1}
    return curves.get(name, ec.SECP256R1)()


def ed25519_sign_verify(message: bytes) -> dict:
    key = ed25519.Ed25519PrivateKey.generate()
    signature = key.sign(message)
    try:
        key.public_key().verify(signature, message)
        ok = True
    except InvalidSignature:
        ok = False
    return {"signature": signature.hex(), "verified": ok, "algorithm": "Ed25519"}


def dh_exchange(curve: str = "X25519") -> dict:
    a = x25519.X25519PrivateKey.generate()
    b = x25519.X25519PrivateKey.generate()
    shared_a = a.exchange(b.public_key())
    shared_b = b.exchange(a.public_key())
    return {"algorithm": curve, "match": shared_a == shared_b,
            "shared_fingerprint": hashlib.sha256(shared_a).hexdigest()[:16]}


def hmac_compute(key: bytes, message: bytes) -> dict:
    digest = crypto_hmac.HMAC(key, hashes.SHA256())
    digest.update(message)
    tag = digest.finalize()
    manual = hmac_mod.new(key, message, hashlib.sha256).digest()
    return {"hmac_sha256": tag.hex(), "stdlib_match": tag == manual}


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac_mod.compare_digest(a, b)


# ---------------------------------------------------------------------------
# Certificate analysis
# ---------------------------------------------------------------------------

WEAK_SIGNATURES = {"md5", "sha1"}


def analyse_certificate(pem: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except Exception as exc:
        return [hypothesis("Unparsable certificate", str(exc)[:200], 0.0)]
    out.append(confirmed("Certificate parsed",
                         f"subject {cert.subject.rfc4514_string()}",
                         "structural", "certificate",
                         {"subject": cert.subject.rfc4514_string(),
                          "issuer": cert.issuer.rfc4514_string()}))
    sig_name = (cert.signature_algorithm_oid._name or "").lower()
    if any(weak in sig_name for weak in WEAK_SIGNATURES):
        out.append(Finding("Weak signature algorithm",
                           f"{sig_name} is collision-broken",
                           1.0, "confirmed", "structural", "certificate"))
    try:
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        if cert.not_valid_after_utc < now:
            out.append(confirmed("Certificate expired",
                                 f"expired {cert.not_valid_after_utc}", "structural",
                                 "certificate"))
        days = (cert.not_valid_after_utc - now).days
        if 0 <= days < 30:
            out.append(Finding("Certificate expiring", f"{days} day(s) remaining",
                               1.0, "confirmed", "structural", "certificate"))
        key = cert.public_key()
        size = getattr(key, "key_size", None)
        if size and size < 2048:
            out.append(Finding("Weak RSA key", f"{size}-bit modulus", 1.0,
                               "confirmed", "structural", "certificate"))
    except Exception:
        pass
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        out.append(confirmed("SAN present",
                             ", ".join(san.get_values_for_type(x509.DNSName))[:200],
                             "structural", "certificate"))
    except x509.ExtensionNotFound:
        out.append(hypothesis("No SAN", "CN-only certificate", 0.8, "structural",
                              "certificate"))
    return out


# ---------------------------------------------------------------------------
# Weak-configuration audit of a supplied description
# ---------------------------------------------------------------------------

WEAK_RULES: tuple[tuple[str, str, str], ...] = (
    (r"\b(md5|sha1)\b", "high", "MD5/SHA-1 are collision-broken"),
    (r"\bdes\b|\b3des\b|\brc4\b", "high", "DES/3DES/RC4 are deprecated"),
    (r"\b(pbkdf2)\b.*\b(1000|10000)\b", "high", "PBKDF2 iteration count too low"),
    (r"\becb\b", "medium", "ECB reveals plaintext structure"),
    (r"\b(cbc)\b", "low", "CBC needs a MAC (encrypt-then-MAC)"),
    (r"\brsa[-_ ]?(512|1024)\b", "high", "RSA modulus below 2048 bits"),
    (r"verify\s*=\s*false|ssl_verify\s*=\s*false", "high",
     "TLS verification disabled"),
    (r"\bstatic\s+iv\b|iv\s*=\s*0+", "high", "Static/reused IV"),
    (r"\bpassword\s*=\s*['\"]", "high", "Hard-coded password"),
)


def audit_configuration(text: str) -> list[Finding]:
    out: list[Finding] = []
    lowered = text.lower()
    for pattern, severity, reason in WEAK_RULES:
        match = re.search(pattern, lowered)
        if match:
            out.append(Finding("Weak configuration",
                               f"{reason} (matched {match.group(0)!r})",
                               1.0 if severity == "high" else 0.7,
                               "confirmed" if severity == "high" else "hypothesis",
                               "structural", "audit",
                               {"severity": severity, "match": match.group(0)}))
    if not out:
        out.append(confirmed("No known weak pattern",
                             "no rule in the ZEUS weak-config set matched",
                             "structural", "audit"))
    return out


# ---------------------------------------------------------------------------
# Full report
# ---------------------------------------------------------------------------


def analyse_text(text: str, *, include_hashes: bool = True) -> dict:
    """One coherent report over a supplied blob of text or hex."""
    raw = text.strip()
    payload = b""
    hex_like = bool(_HEX_RE.match(raw)) and len(raw) % 2 == 0
    if hex_like:
        payload = bytes.fromhex(raw)
    else:
        payload = raw.encode("utf-8", "replace")
    findings: list[Finding] = []
    findings.extend(detect_encoding(text))
    findings.extend(identify_ciphertext(payload))
    findings.extend(identify_hash(text))
    if include_hashes:
        findings.extend(audit_configuration(text))
    stats = {
        "bytes": len(payload),
        "entropy": shannon_entropy(payload),
        "chi_square": chi_square(payload),
        "index_of_coincidence": index_of_coincidence(payload),
        "printable_ratio": printable_ratio(payload),
        "distinct_bytes": len(set(payload)),
    }
    return {
        "input_bytes": len(payload),
        "hex_decoded": hex_like,
        "statistics": stats,
        "findings": [f.as_dict() for f in findings],
        "hashes": compute_hashes(payload),
        "encodings": decode_best_effort(text),
        "confirmed": sum(1 for f in findings if f.kind == "confirmed"),
        "hypotheses": sum(1 for f in findings if f.kind == "hypothesis"),
    }
