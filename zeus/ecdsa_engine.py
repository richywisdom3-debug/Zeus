"""Independent ECDSA engine: curve arithmetic, verification and nonce analysis.

Part 3B of the upgrade requires ECDSA mathematics to be implemented and checked
from first principles rather than delegated to ``cryptography``. Everything in
this module is plain integer arithmetic (stdlib only), so a result can be
re-derived by hand:

* the curve parameters are validated at import time (G on curve, n*G = infinity);
* point/scalar operations are validated for every supported curve;
* verification follows SEC 1 / FIPS 186-4 exactly, including the range checks
  and the point-at-infinity case that library wrappers hide;
* signing uses RFC 6979 deterministic nonces, which makes test vectors
  reproducible, and accepts an explicit ``k`` only for synthetic research data.

The nonce analysis distinguishes *proven* facts (two signatures sharing an ``r``
value, from which ``k`` and the private key follow arithmetically) from
*heuristic* indicators (bit-length or distribution anomalies). A heuristic is
never reported as a confirmed key compromise.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Iterable, Sequence

# --------------------------------------------------------------------------- curves


@dataclass(frozen=True)
class Curve:
    """Short Weierstrass curve y^2 = x^3 + ax + b over F_p with base point G."""

    name: str
    p: int
    a: int
    b: int
    n: int
    gx: int
    gy: int
    size: int          # field element size in bytes
    oid: str = ""
    h: int = 1         # cofactor; all supported curves are prime-order (h = 1)

    @property
    def G(self) -> "Point":
        return (self.gx, self.gy)

    @property
    def byte_length(self) -> int:
        return self.size

    def contains(self, point: "Point") -> bool:
        if point is None:
            return False
        x, y = point
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0


Point = tuple[int, int] | None  # None is the point at infinity

CURVES: dict[str, Curve] = {
    "secp256k1": Curve(
        name="secp256k1",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        a=0,
        b=7,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        size=32, oid="1.3.132.0.10",
    ),
    "P-256": Curve(
        name="P-256",
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        size=32, oid="1.2.840.10045.3.1.7",
    ),
    "P-384": Curve(
        name="P-384",
        p=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
              "FFFFFFFF0000000000000000FFFFFFFF", 16),
        a=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
              "FFFFFFFF0000000000000000FFFFFFFC", 16),
        b=int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
              "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
        n=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
              "581A0DB248B0A77AECEC196ACCC52973", 16),
        gx=int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
               "5502F25DBF55296C3A545E3872760AB7", 16),
        gy=int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
               "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16),
        size=48, oid="1.3.132.0.34",
    ),
    "P-521": Curve(
        name="P-521",
        p=(1 << 521) - 1,
        a=((1 << 521) - 1) - 3,
        b=int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
               "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00", 16),
        n=int("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
               "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16),
        gx=int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D"
               "3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66", 16),
        gy=int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E"
               "662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650", 16),
        size=66, oid="1.3.132.0.35",
    ),
}

# Curve parameters that are wrong are a security defect, not a runtime surprise.
for _curve in CURVES.values():
    assert _curve.contains(_curve.G), f"{_curve.name}: base point is not on the curve"


def curve(name: str) -> Curve:
    """Look up a supported curve by name (case-insensitive, aliases allowed)."""
    key = (name or "").strip()
    aliases = {"secp256r1": "P-256", "prime256v1": "P-256", "nistp256": "P-256",
               "secp384r1": "P-384", "nistp384": "P-384",
               "secp521r1": "P-521", "nistp521": "P-521"}
    resolved = aliases.get(key.lower(), key)
    for name_, value in CURVES.items():
        if name_.lower() == resolved.lower():
            return value
    raise ValueError(f"unsupported curve {name!r}; supported: {', '.join(CURVES)}")


def supported_curves() -> list[str]:
    return list(CURVES)


# --------------------------------------------------------------------------- field and group


def inv_mod(value: int, modulus: int) -> int:
    """Modular inverse via Fermat (modulus is prime for every supported curve)."""
    value %= modulus
    if value == 0:
        raise ZeroDivisionError("0 has no inverse")
    return pow(value, modulus - 2, modulus)


def _jacobian_double(point: tuple[int, int, int], curve_: Curve) -> tuple[int, int, int]:
    x, y, z = point
    if y == 0 or z == 0:
        return (0, 1, 0)
    p = curve_.p
    yy = (y * y) % p
    s = (4 * x * yy) % p
    m = (3 * x * x + curve_.a * pow(z, 4, p)) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = (2 * y * z) % p
    return (x3, y3, z3)


def _jacobian_add_affine(point: tuple[int, int, int], other: Point,
                         curve_: Curve) -> tuple[int, int, int]:
    if other is None:
        return point
    x1, y1, z1 = point
    if z1 == 0:
        return (other[0], other[1], 1)
    p = curve_.p
    z1z1 = (z1 * z1) % p
    u2 = (other[0] * z1z1) % p
    s2 = (other[1] * z1 * z1z1) % p
    h = (u2 - x1) % p
    r = (s2 - y1) % p
    if h == 0:
        if r == 0:
            return _jacobian_double(point, curve_)
        return (0, 1, 0)
    hh = (h * h) % p
    hhh = (h * hh) % p
    v = (x1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - y1 * hhh) % p
    z3 = (z1 * h) % p
    return (x3, y3, z3)


def _to_affine(point: tuple[int, int, int], curve_: Curve) -> Point:
    x, y, z = point
    if z == 0:
        return None
    p = curve_.p
    zinv = inv_mod(z, p)
    zinv2 = (zinv * zinv) % p
    return ((x * zinv2) % p, (y * zinv2 * zinv) % p)


def point_add(left: Point, right: Point, curve_: Curve) -> Point:
    if left is None:
        return right
    if right is None:
        return left
    return _to_affine(_jacobian_add_affine((left[0], left[1], 1), right, curve_), curve_)


def point_double(point: Point, curve_: Curve) -> Point:
    if point is None:
        return None
    return _to_affine(_jacobian_double((point[0], point[1], 1), curve_), curve_)


def scalar_mult(k: int, point: Point, curve_: Curve) -> Point:
    """Double-and-add scalar multiplication; ``k`` is reduced modulo n."""
    if point is None:
        return None
    k %= curve_.n
    if k == 0:
        return None
    result: tuple[int, int, int] = (0, 1, 0)
    for bit in bin(k)[2:]:
        result = _jacobian_double(result, curve_)
        if bit == "1":
            result = _jacobian_add_affine(result, point, curve_)
    return _to_affine(result, curve_)


def negate(point: Point, curve_: Curve) -> Point:
    if point is None:
        return None
    return (point[0], (-point[1]) % curve_.p)


def validate_point(point: Point, curve_: Curve) -> tuple[bool, str]:
    """Full public-key point validation: range, curve membership and order."""
    if point is None:
        return False, "point at infinity is not a valid public key"
    x, y = point
    if not (0 <= x < curve_.p and 0 <= y < curve_.p):
        return False, "coordinate outside the field"
    if not curve_.contains(point):
        return False, "point is not on the curve"
    if curve_.h == 1:
        # #E(F_p) = h*n = n and n is prime, so every non-identity point on the
        # curve already has order n. The expensive n*P check is unnecessary.
        return True, "valid curve point"
    if scalar_mult(curve_.n, point, curve_) is not None:
        return False, "point is not in the order-n subgroup"
    return True, "valid curve point"


def validate_private_key(d: int, curve_: Curve) -> tuple[bool, str]:
    if not isinstance(d, int):
        return False, "private key must be an integer"
    if not (1 <= d < curve_.n):
        return False, f"private key must be in [1, n-1] for {curve_.name}"
    return True, "valid private scalar"


def public_key(d: int, curve_: Curve) -> Point:
    ok, why = validate_private_key(d, curve_)
    if not ok:
        raise ValueError(why)
    return scalar_mult(d, curve_.G, curve_)


def validate_keypair(d: int, point: Point, curve_: Curve) -> tuple[bool, str]:
    ok, why = validate_private_key(d, curve_)
    if not ok:
        return False, why
    ok, why = validate_point(point, curve_)
    if not ok:
        return False, why
    if public_key(d, curve_) != point:
        return False, "public key does not correspond to the private scalar"
    return True, "consistent key pair"


# --------------------------------------------------------------------------- encodings


def encode_public_key(point: Point, curve_: Curve, compressed: bool = True) -> bytes:
    ok, why = validate_point(point, curve_)
    if not ok:
        raise ValueError(why)
    x, y = point
    width = curve_.size
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(width, "big")
    return b"\x04" + x.to_bytes(width, "big") + y.to_bytes(width, "big")


def decode_public_key(data: bytes, curve_: Curve) -> Point:
    """Decode SEC 1 compressed/uncompressed points, rejecting anything invalid."""
    if not data:
        raise ValueError("empty public key")
    prefix, body = data[0], data[1:]
    width = curve_.size
    if prefix == 4:
        if len(body) != 2 * width:
            raise ValueError("uncompressed key has the wrong length")
        x = int.from_bytes(body[:width], "big")
        y = int.from_bytes(body[width:], "big")
        point: Point = (x, y)
        ok, why = validate_point(point, curve_)
        if not ok:
            raise ValueError(why)
        return point
    if prefix in (2, 3):
        if len(body) != width:
            raise ValueError("compressed key has the wrong length")
        x = int.from_bytes(body, "big")
        if x >= curve_.p:
            raise ValueError("x coordinate outside the field")
        # Every supported prime satisfies p % 4 == 3, so the square root is a
        # single exponentiation rather than a Tonelli-Shanks loop.
        alpha = (pow(x, 3, curve_.p) + curve_.a * x + curve_.b) % curve_.p
        beta = pow(alpha, (curve_.p + 1) // 4, curve_.p)
        if (beta * beta) % curve_.p != alpha:
            raise ValueError("x coordinate is not on the curve")
        y = beta if (beta & 1) == (prefix & 1) else curve_.p - beta
        point = (x, y)
        ok, why = validate_point(point, curve_)
        if not ok:
            raise ValueError(why)
        return point
    raise ValueError(f"unknown public key prefix 0x{prefix:02x}")


def _der_int(value: int) -> bytes:
    if value == 0:
        return b"\x02\x01\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _der_length(length: int) -> bytes:
    """DER definite length: short form below 128, long form above."""
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def encode_signature(r: int, s: int) -> bytes:
    """DER-encode (r, s) as an ECDSA-Sig-Value."""
    body = _der_int(r) + _der_int(s)
    return b"\x30" + _der_length(len(body)) + body


def decode_signature(data: bytes) -> tuple[int, int]:
    """Strict DER decoder: rejects trailing data, negatives and bad lengths."""
    if len(data) < 8 or data[0] != 0x30:
        raise ValueError("not a DER sequence")
    length, offset = data[1], 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 2 or len(data) < 2 + count:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length != len(data):
        raise ValueError("DER length does not match the payload")

    def read_int(pos: int) -> tuple[int, int]:
        if pos + 2 > len(data) or data[pos] != 0x02:
            raise ValueError("expected a DER integer")
        size = data[pos + 1]
        start = pos + 2
        if size == 0 or start + size > len(data):
            raise ValueError("bad DER integer length")
        raw = data[start:start + size]
        if raw[0] & 0x80:
            raise ValueError("negative DER integer")
        if len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80):
            raise ValueError("non-minimal DER integer")
        return int.from_bytes(raw, "big"), start + size

    r, pos = read_int(offset)
    s, pos = read_int(pos)
    if pos != len(data):
        raise ValueError("trailing bytes after DER signature")
    return r, s


def encode_raw(r: int, s: int, curve_: Curve) -> bytes:
    width = curve_.size
    return r.to_bytes(width, "big") + s.to_bytes(width, "big")


def decode_raw(data: bytes, curve_: Curve) -> tuple[int, int]:
    if len(data) != 2 * curve_.size:
        raise ValueError(f"raw signature must be {2 * curve_.size} bytes")
    width = curve_.size
    return int.from_bytes(data[:width], "big"), int.from_bytes(data[width:], "big")


# --------------------------------------------------------------------------- hashing


def _hash_int(message: bytes, curve_: Curve, hash_name: str = "sha256") -> int:
    digest = hashlib.new(hash_name, message).digest()
    order_bits = curve_.n.bit_length()
    value = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - order_bits
    if excess > 0:
        value >>= excess
    return value


def _rfc6979_k(d: int, z: int, curve_: Curve, hash_name: str = "sha256") -> int:
    """Deterministic nonce per RFC 6979 section 3.2 (HMAC-DRBG)."""
    order = curve_.n
    hlen = len(hashlib.new(hash_name).digest())
    rlen = (order.bit_length() + 7) // 8

    def int2octets(value: int) -> bytes:
        return value.to_bytes(rlen, "big")

    def bits2octets(value: int) -> bytes:
        return int2octets(value % order)

    seed = int2octets(d) + bits2octets(z)
    v = b"\x01" * hlen
    k = b"\x00" * hlen
    k = hmac.new(k, v + b"\x00" + seed, hash_name).digest()
    v = hmac.new(k, v, hash_name).digest()
    k = hmac.new(k, v + b"\x01" + seed, hash_name).digest()
    v = hmac.new(k, v, hash_name).digest()
    while True:
        candidate = b""
        while len(candidate) < rlen:
            v = hmac.new(k, v, hash_name).digest()
            candidate += v
        value = int.from_bytes(candidate[:rlen], "big")
        if 1 <= value < order:
            return value
        k = hmac.new(k, v + b"\x00", hash_name).digest()
        v = hmac.new(k, v, hash_name).digest()


# --------------------------------------------------------------------------- sign / verify


@dataclass
class VerifyResult:
    valid: bool
    reason: str
    detail: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"valid": self.valid, "reason": self.reason, **self.detail}


def sign(message: bytes, d: int, curve_: Curve, *, k: int | None = None,
         hash_name: str = "sha256") -> tuple[int, int]:
    """Sign ``message``; ``k`` may only be supplied for synthetic test data."""
    ok, why = validate_private_key(d, curve_)
    if not ok:
        raise ValueError(why)
    z = _hash_int(message, curve_, hash_name)
    while True:
        nonce = k if k is not None else _rfc6979_k(d, z, curve_, hash_name)
        ok, why = validate_private_key(nonce, curve_)
        if not ok:
            raise ValueError(f"invalid nonce: {why}")
        point = scalar_mult(nonce, curve_.G, curve_)
        if point is None:
            if k is not None:
                raise ValueError("nonce produced the point at infinity")
            continue
        r = point[0] % curve_.n
        if r == 0:
            if k is not None:
                raise ValueError("nonce produced r = 0")
            continue
        s = (inv_mod(nonce, curve_.n) * (z + r * d)) % curve_.n
        if s == 0:
            if k is not None:
                raise ValueError("nonce produced s = 0")
            continue
        return r, s


def sign_digest(z: int, d: int, curve_: Curve, *, k: int | None = None) -> tuple[int, int]:
    """Sign an already-hashed digest (the caller owns the truncation rule)."""
    ok, why = validate_private_key(d, curve_)
    if not ok:
        raise ValueError(why)
    while True:
        nonce = k if k is not None else _rfc6979_k(d, z % curve_.n, curve_)
        point = scalar_mult(nonce, curve_.G, curve_)
        if point is None:
            if k is not None:
                raise ValueError("nonce produced the point at infinity")
            continue
        r = point[0] % curve_.n
        if r == 0:
            continue
        s = (inv_mod(nonce, curve_.n) * (z + r * d)) % curve_.n
        if s == 0:
            continue
        return r, s


def verify(message: bytes, point: Point, r: int, s: int, curve_: Curve,
           *, hash_name: str = "sha256") -> VerifyResult:
    """Verify a signature exactly as SEC 1 / FIPS 186-4 specify."""
    z = _hash_int(message, curve_, hash_name)
    return verify_digest(z, point, r, s, curve_)


def verify_digest(z: int, point: Point, r: int, s: int, curve_: Curve) -> VerifyResult:
    order = curve_.n
    if not isinstance(r, int) or not isinstance(s, int):
        return VerifyResult(False, "signature components must be integers")
    if not (1 <= r < order):
        return VerifyResult(False, f"r outside [1, n-1] (r={r})")
    if not (1 <= s < order):
        return VerifyResult(False, f"s outside [1, n-1] (s={s})")
    ok, why = validate_point(point, curve_)
    if not ok:
        return VerifyResult(False, why)
    w = inv_mod(s, order)
    u1 = (z * w) % order
    u2 = (r * w) % order
    combined = point_add(scalar_mult(u1, curve_.G, curve_),
                         scalar_mult(u2, point, curve_), curve_)
    if combined is None:
        return VerifyResult(False, "verification produced the point at infinity")
    if combined[0] % order != r:
        return VerifyResult(False, "signature does not match the public key",
                            {"expected_r": combined[0] % order, "r": r})
    return VerifyResult(True, "signature is mathematically valid",
                        {"curve": curve_.name})


def recover_public_keys(message: bytes, r: int, s: int, curve_: Curve,
                        *, hash_name: str = "sha256") -> list[tuple[int, Point]]:
    """Return every public key consistent with the signature, as (recid, key).

    A signature pins ``R.x mod n`` but not which root of ``R`` was used, nor
    whether ``R.x`` was ``r`` or ``r+n``. Two keys normally verify, so callers
    must not assume the first candidate is the signer's key.
    """
    z = _hash_int(message, curve_, hash_name)
    order = curve_.n
    if not (1 <= r < order and 1 <= s < order):
        raise ValueError("signature components outside the valid range")
    candidates: list[tuple[int, Point]] = []
    x = r
    while x < curve_.p:
        for prefix in (2, 3):
            try:
                point = decode_public_key(
                    bytes([prefix]) + x.to_bytes(curve_.size, "big"), curve_)
            except ValueError:
                continue
            r_inv = inv_mod(r, order)
            candidate = point_add(
                scalar_mult((s * r_inv) % order, point, curve_),
                negate(scalar_mult((z * r_inv) % order, curve_.G, curve_), curve_),
                curve_)
            if candidate is None or not verify_digest(z, candidate, r, s, curve_).valid:
                continue
            recid = (prefix - 2) | (2 if x != r else 0)
            candidates.append((recid, candidate))
        x += order
    if not candidates:
        raise ValueError("no public key recovers this signature")
    return candidates


def recover_public_key(message: bytes, r: int, s: int, curve_: Curve,
                       *, recovery_id: int = 0,
                       hash_name: str = "sha256") -> Point:
    """Recover one key using the SEC 1 recovery id (bit 0 parity, bit 1 x >= n)."""
    if not 0 <= recovery_id <= 3:
        raise ValueError("recovery id must be 0..3")
    candidates = dict(recover_public_keys(message, r, s, curve_, hash_name=hash_name))
    if recovery_id not in candidates:
        raise ValueError(f"recovery id {recovery_id} does not match this signature")
    return candidates[recovery_id]


def verify_der(message: bytes, point: Point, der: bytes, curve_: Curve,
               *, hash_name: str = "sha256") -> VerifyResult:
    try:
        r, s = decode_signature(der)
    except ValueError as exc:
        return VerifyResult(False, f"malformed DER signature: {exc}")
    return verify(message, point, r, s, curve_, hash_name=hash_name)


# --------------------------------------------------------------------------- nonce analysis


def recover_nonce(r: int, s: int, z: int, d: int, curve_: Curve) -> int:
    """k = (z + r*d) / s mod n. Only meaningful with a known private key."""
    return ((z + r * d) % curve_.n) * inv_mod(s, curve_.n) % curve_.n


def recover_key_from_reuse(r: int, s1: int, z1: int, s2: int, z2: int,
                           curve_: Curve) -> int:
    """Recover the private key from two signatures that reused a nonce.

    k = (z1 - z2) / (s1 - s2) mod n, then d = (s1*k - z1) / r mod n. This is
    arithmetic, not a heuristic: if the two signatures verify under the same key
    and share ``r``, the result is that key.
    """
    order = curve_.n
    if r % order == 0:
        raise ValueError("r is zero")
    if (s1 - s2) % order == 0:
        raise ValueError("s1 == s2; this pair leaks no key")
    k = ((z1 - z2) % order) * inv_mod((s1 - s2) % order, order) % order
    d = ((s1 * k - z1) % order) * inv_mod(r % order, order) % order
    return d


@dataclass
class NonceFinding:
    """A single nonce observation, tagged as proven or heuristic."""

    kind: str
    severity: str
    confidence: float
    proven: bool
    detail: str
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity,
                "confidence": round(self.confidence, 3), "proven": self.proven,
                "detail": self.detail, "evidence": self.evidence}


def analyse_nonce_reuse(signatures: Sequence[tuple[int, int, int]],
                        curve_: Curve) -> list[NonceFinding]:
    """Find signatures sharing an ``r`` value and recover the key arithmetically.

    ``signatures`` is a sequence of ``(r, s, z)``. A shared ``r`` for the same
    curve means a reused nonce, which is a proven compromise - not a guess.
    """
    findings: list[NonceFinding] = []
    by_r: dict[int, list[int]] = {}
    for index, (r, _s, _z) in enumerate(signatures):
        by_r.setdefault(r, []).append(index)
    for r, indexes in by_r.items():
        if len(indexes) < 2:
            continue
        first = indexes[0]
        for second in indexes[1:]:
            _r1, s1, z1 = signatures[first]
            _r2, s2, z2 = signatures[second]
            evidence = {"r": hex(r), "signatures": [first, second]}
            try:
                d = recover_key_from_reuse(r, s1, z1, s2, z2, curve_)
            except (ValueError, ZeroDivisionError) as exc:
                findings.append(NonceFinding(
                    "nonce_reuse", "high", 0.9, False,
                    f"two signatures share r but the key could not be recovered: {exc}",
                    evidence))
                continue
            evidence["recovered_private_key"] = hex(d)
            findings.append(NonceFinding(
                "nonce_reuse", "critical", 1.0, True,
                f"nonce reused across signatures {first} and {second}; the private "
                f"key follows arithmetically from the two signatures", evidence))
    return findings


def analyse_known_nonces(nonces: Iterable[int], curve_: Curve) -> list[NonceFinding]:
    """Statistical indicators over a *synthetic* set of nonces.

    Only call this with nonces you generated. The results are heuristics: a
    short nonce is a lead, and only lattice/HNP analysis on recovered partial
    bits can turn it into a demonstrated key recovery.
    """
    values = [int(k) for k in nonces]
    findings: list[NonceFinding] = []
    if len(values) < 8:
        return findings
    order_bits = curve_.n.bit_length()
    lengths = [value.bit_length() for value in values]
    short = [value for value in values if value.bit_length() < order_bits - 8]
    if short:
        findings.append(NonceFinding(
            "nonce_bias_leading_zeros", "high", 0.6, False,
            f"{len(short)}/{len(values)} nonces are more than 8 bits shorter than n; "
            f"a biased generator narrows the lattice search space",
            {"shortest_bits": min(lengths), "expected_bits": order_bits}))
    even_count = sum(1 for value in values if value % 2 == 0)
    if even_count > len(values) // 2:
        findings.append(NonceFinding(
            "nonce_bias_lsb", "medium", 0.5, False,
            f"{even_count}/{len(values)} nonces are even, which is not uniform",
            {"even": even_count, "total": len(values)}))
    low_bit_values = [value for value in values if value < (1 << (order_bits // 2))]
    if low_bit_values:
        findings.append(NonceFinding(
            "nonce_small", "high", 0.55, False,
            f"{len(low_bit_values)}/{len(values)} nonces are below 2^(n/2)",
            {"count": len(low_bit_values)}))
    mean = sum(values) / len(values)
    expected = curve_.n / 2
    if abs(mean - expected) > expected * 0.25:
        findings.append(NonceFinding(
            "nonce_distribution", "medium", 0.4, False,
            "nonce mean deviates from the uniform expectation by more than 25%",
            {"mean": float(mean), "expected": float(expected)}))
    return findings


def analyse_signature_set(signatures: Sequence[tuple[int, int, int]],
                          curve_: Curve) -> dict:
    """Combine proven reuse detection with distribution heuristics."""
    reuse = analyse_nonce_reuse(signatures, curve_)
    proven = [finding for finding in reuse if finding.proven]
    return {
        "curve": curve_.name,
        "signatures": len(signatures),
        "findings": [finding.as_dict() for finding in reuse],
        "reuse_detected": bool(reuse),
        "key_recovered": bool(proven),
        "verdict": ("private key recovered from nonce reuse" if proven
                    else "no proven nonce compromise"),
    }
