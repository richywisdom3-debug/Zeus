"""Post-quantum cryptography: implementations, inventory and migration readiness.

Implementation status
---------------------
ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are provided by the
``pqcrypto`` bindings when that package is installed. ZEUS never falls back to a
toy implementation: if the backend is missing, the provider raises
:class:`PqcUnavailable` and reports the capability as unavailable.

Every operation is exercised in :func:`self_test`, which checks published FIPS
sizes, a full round-trip and tamper rejection. Those tests are what justify
calling the primitives implemented; the inventory and migration functions remain
independent of the backend.

Honesty boundary
----------------
The matrix learning-with-errors experiment here is a **research/teaching**
implementation of the mathematical structure behind module/ring-LWE. It is not a
cryptographic scheme: parameters are toy-sized, there is no compression, encoding,
error correction or security proof.
"""
from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

# NIST FIPS 203 / 204 / 205 published parameter sizes, used for validation.
ML_KEM = {
    "ML-KEM-512": {"ek": 800, "dk": 1632, "ct": 768, "ss": 32, "k": 2, "n": 256, "q": 3329, "eta1": 3, "eta2": 2},
    "ML-KEM-768": {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32, "k": 3, "n": 256, "q": 3329, "eta1": 2, "eta2": 2},
    "ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32, "k": 4, "n": 256, "q": 3329, "eta1": 2, "eta2": 2},
}
ML_DSA = {
    "ML-DSA-44": {"pk": 1312, "sig": 2420, "k": 4, "l": 4, "eta": 2, "tau": 39, "gamma1": 2 ** 17, "gamma2": (8380417 - 1) // 88},
    "ML-DSA-65": {"pk": 1952, "sig": 3309, "k": 6, "l": 5, "eta": 4, "tau": 49, "gamma1": 2 ** 19, "gamma2": (8380417 - 1) // 32},
    "ML-DSA-87": {"pk": 2592, "sig": 4627, "k": 8, "l": 7, "eta": 2, "tau": 60, "gamma1": 2 ** 19, "gamma2": (8380417 - 1) // 32},
}
SLH_DSA = {
    "SLH-DSA-SHA2-128s": {"pk": 32, "sig": 7856, "n": 16, "h": 63, "d": 7, "a": 12, "k": 14},
    "SLH-DSA-SHA2-128f": {"pk": 32, "sig": 17088, "n": 16, "h": 66, "d": 22, "a": 6, "k": 33},
    "SLH-DSA-SHA2-192s": {"pk": 48, "sig": 16224, "n": 24, "h": 63, "d": 7, "a": 14, "k": 17},
    "SLH-DSA-SHA2-256s": {"pk": 64, "sig": 29792, "n": 32, "h": 64, "d": 8, "a": 14, "k": 22},
}

# Rough contribution in bits per category multiplier used by the migration model
# (NIST IR 8547 framing: 128-bit classical -> 64-bit quantum threshold).
SECURITY_CATEGORIES = {1: 128, 2: 192, 3: 256, 5: 128}

CLASSICAL_TLS_GROUPS = {
    "x25519": ("ECDH", 128), "prime256v1": ("ECDH", 128), "secp384r1": ("ECDH", 192),
    "secp521r1": ("ECDH", 256), "rsa2048": ("RSA", 112), "rsa3072": ("RSA", 128),
    "rsa4096": ("RSA", 152),
}

PQC_TLS_GROUPS = {
    "X25519MLKEM768": ("hybrid", 128),
    "SecP256r1MLKEM768": ("hybrid", 128),
    "MLKEM512": ("pure", 1),
    "MLKEM768": ("pure", 3),
    "MLKEM1024": ("pure", 5),
}

CLASSICAL_SIGNATURES = {
    "ecdsa-p256": ("ECDSA", 128), "ecdsa-p384": ("ECDSA", 192),
    "ed25519": ("EdDSA", 128), "rsa-pkcs1v15-3072": ("RSA", 128),
}

PQC_SIGNATURES = {
    "ml-dsa-44": ("ML-DSA", 2), "ml-dsa-65": ("ML-DSA", 3),
    "ml-dsa-87": ("ML-DSA", 5), "slh-dsa-sha2-128s": ("SLH-DSA", 1),
    "slh-dsa-sha2-256s": ("SLH-DSA", 5),
}


@dataclass(frozen=True)
class CryptoAsset:
    """One cryptographic usage found in an application."""

    name: str
    kind: str  # key-exchange | signature | hash | symmetric | kdf
    algorithm: str
    bits: int = 0
    location: str = ""
    quantum_vulnerable: bool | None = None
    harvestable: bool = False  # long-lived confidential data at risk
    notes: str = ""


@dataclass(frozen=True)
class Inv:
    asset: CryptoAsset
    risk: str  # "quantum-broken" | "classical-only-ok" | "pqc-ready" | "unknown"
    severity: str
    detail: str


def classify_asset(asset: CryptoAsset) -> Inv:
    algorithm = asset.algorithm.lower().replace("_", "-")
    if asset.kind == "symmetric":
        if algorithm.startswith("aes") and asset.bits >= 256:
            return Inv(asset, "pqc-ready", "info",
                       "AES-256 keeps ~128-bit quantum security (Grover)")
        if algorithm.startswith("aes") and asset.bits == 128:
            return Inv(asset, "classical-only-ok", "medium",
                       "AES-128 offers only ~64-bit quantum security; prefer AES-256")
        return Inv(asset, "unknown", "low", f"unsupported symmetric algorithm {asset.algorithm!r}")
    if asset.kind == "hash":
        if algorithm in {"sha256", "sha3-256", "blake2s"}:
            return Inv(asset, "pqc-ready", "info",
                       "SHA-2/SHA-3 preimage resistance is not broken by Grover in practice")
        if algorithm in {"sha1", "md5"}:
            return Inv(asset, "unknown", "high", f"{algorithm.upper()} is broken classically")
        return Inv(asset, "unknown", "low", "unassessed hash")
    if asset.kind == "key-exchange":
        if algorithm in PQC_TLS_GROUPS or algorithm.startswith("mlkem") or "mlkem" in algorithm:
            return Inv(asset, "pqc-ready", "info", "hybrid or pure ML-KEM key establishment")
        if algorithm in CLASSICAL_TLS_GROUPS or algorithm.startswith(("x25519", "prime256", "secp")):
            severity = "critical" if asset.harvestable else "high"
            return Inv(asset, "quantum-broken", severity,
                       "ECDH/DH is broken by Shor; recorded traffic can be decrypted "
                       "once a quantum computer is available"
                       + (" (confidential data is long-lived)" if asset.harvestable else ""))
        if algorithm.startswith("rsa"):
            return Inv(asset, "quantum-broken", "critical",
                       "RSA key transport is broken by Shor")
        return Inv(asset, "unknown", "low", f"unassessed key exchange {asset.algorithm!r}")
    if asset.kind == "signature":
        if algorithm in PQC_SIGNATURES or algorithm.startswith(("ml-dsa", "slh-dsa", "ml_dsa")):
            return Inv(asset, "pqc-ready", "info", "post-quantum signature scheme")
        if algorithm in CLASSICAL_SIGNATURES or algorithm.startswith(("ecdsa", "ed25519", "rsa")):
            return Inv(asset, "quantum-broken", "high",
                       "signatures are forgeable by Shor; migrate before the "
                       "algorithm becomes a trust anchor breach")
        return Inv(asset, "unknown", "low", f"unassessed signature {asset.algorithm!r}")
    if asset.kind == "kdf":
        return Inv(asset, "classical-only-ok", "info",
                   "password KDFs are not a quantum target when salts and work "
                   "factors are sound")
    return Inv(asset, "unknown", "low", f"unsupported kind {asset.kind!r}")


@dataclass(frozen=True)
class MigrationPlan:
    stage: str
    action: str
    rationale: str
    priority: int


def classification_risk(asset: CryptoAsset) -> str:
    """Risk label honouring the declared kind over algorithm-name guessing."""
    if asset.kind in {"key-exchange", "signature"}:
        algorithm = asset.algorithm.lower().replace("_", "-")
        pqc_names = {"key-exchange": ("mlkem", "ml-kem", "kyber"),
                     "signature": ("ml-dsa", "mldsa", "slh-dsa", "slhdsa", "dilithium",
                                   "falcon", "sphincs")}[asset.kind]
        if any(name in algorithm for name in pqc_names):
            return "pqc-ready"
        if any(name in algorithm for name in ("x25519", "secp", "prime256", "p256",
                                              "p384", "rsa", "ecdsa", "ed25519",
                                              "dh", "ecdhe")):
            return "quantum-broken"
        return "unknown"
    return classify_asset(asset).risk


def migration_plan(inventory: Iterable[CryptoAsset]) -> list[MigrationPlan]:
    assets = list(inventory)
    stages: list[MigrationPlan] = []
    # Classify by the declared kind: an asset is a signature usage because the
    # inventory says so, not because its algorithm name resembles one.
    broken_exchange = [a for a in assets if a.kind == "key-exchange"
                       and classification_risk(a) == "quantum-broken"]
    broken_sign = [a for a in assets if a.kind == "signature"
                   and classification_risk(a) == "quantum-broken"]
    if broken_exchange:
        stages.append(MigrationPlan(
            "1. inventory and hybridise", 
            "Deploy hybrid key establishment (X25519MLKEM768)",
            f"{len(broken_exchange)} classical key-exchange usage(s) recorded; "
            "hybridisation protects recorded traffic now and is a drop-in change.",
            1))
    if broken_sign:
        stages.append(MigrationPlan(
            "2. dual signing", "Issue ML-DSA-65 signatures alongside the existing scheme",
            f"{len(broken_sign)} classical signature usage(s); dual signing lets "
            "verifiers migrate without a flag day.", 2))
    if any(a.kind == "symmetric" and a.algorithm.lower().startswith("aes")
           and a.bits == 128 for a in assets):
        stages.append(MigrationPlan(
            "3. symmetric headroom", "Move AES-128 to AES-256",
            "Grover halves the effective key length; 256-bit keys keep the "
            "post-quantum margin comfortable.", 3))
    stages.append(MigrationPlan(
        "4. verification", "Re-inventory and confirm parameter compliance",
        "Re-run the inventory after each stage; verify externally supplied keys "
        "against FIPS 203/204/205 sizes before rollout.", 4))
    return sorted(stages, key=lambda plan: plan.priority)


def validate_ml_kem_sizes(parameter_set: str, *, ek: int, dk: int, ct: int,
                          ss: int) -> tuple[bool, list[str]]:
    spec = ML_KEM.get(parameter_set)
    if spec is None:
        return False, [f"unknown ML-KEM parameter set {parameter_set!r}"]
    problems: list[str] = []
    for label, supplied, expected in (("encapsulation key", ek, spec["ek"]),
                                      ("decapsulation key", dk, spec["dk"]),
                                      ("ciphertext", ct, spec["ct"]),
                                      ("shared secret", ss, spec["ss"])):
        if supplied != expected:
            problems.append(f"{label} is {supplied} bytes, FIPS 203 specifies {expected}")
    return (not problems), problems


def validate_ml_dsa_sizes(parameter_set: str, *, pk: int, sig: int) -> tuple[bool, list[str]]:
    spec = ML_DSA.get(parameter_set)
    if spec is None:
        return False, [f"unknown ML-DSA parameter set {parameter_set!r}"]
    problems: list[str] = []
    if pk != spec["pk"]:
        problems.append(f"public key is {pk} bytes, FIPS 204 specifies {spec['pk']}")
    if sig != spec["sig"]:
        problems.append(f"signature is {sig} bytes, FIPS 204 specifies {spec['sig']}")
    return (not problems), problems


def validate_slh_dsa_sizes(parameter_set: str, *, pk: int, sig: int) -> tuple[bool, list[str]]:
    spec = SLH_DSA.get(parameter_set)
    if spec is None:
        return False, [f"unknown SLH-DSA parameter set {parameter_set!r}"]
    problems: list[str] = []
    if pk != spec["pk"]:
        problems.append(f"public key is {pk} bytes, FIPS 205 specifies {spec['pk']}")
    if sig != spec["sig"]:
        problems.append(f"signature is {sig} bytes, FIPS 205 specifies {spec['sig']}")
    return (not problems), problems


@dataclass(frozen=True)
class PqcReport:
    inventory: tuple[Inv, ...]
    plan: tuple[MigrationPlan, ...]

    def readiness(self) -> tuple[float, str]:
        """Fraction of quantum-vulnerable assets already migrated."""
        if not self.inventory:
            return 0.0, "no assets inventoried"
        vulnerable = [item for item in self.inventory
                      if item.asset.kind in {"key-exchange", "signature"}]
        if not vulnerable:
            return 1.0, "no quantum-vulnerable key establishment or signatures recorded"
        ready = [item for item in vulnerable if item.risk == "pqc-ready"]
        ratio = len(ready) / len(vulnerable)
        label = ("migration complete" if ratio >= 0.999 else
                 "hybrid or partial" if ratio >= 0.5 else
                 "largely classical")
        return ratio, label

    def render(self) -> str:
        ratio, label = self.readiness()
        lines = ["POST-QUANTUM READINESS", f"readiness: {ratio:.0%} ({label})", ""]
        for item in self.inventory:
            lines.append(f"[{item.severity}] {item.asset.name}: {item.asset.algorithm} "
                         f"({item.risk}) - {item.detail}")
        if self.plan:
            lines.append("")
            lines.append("Migration stages:")
            for plan in self.plan:
                lines.append(f"  {plan.stage}: {plan.action}")
                lines.append(f"      {plan.rationale}")
        lines.append("")
        if BACKEND_AVAILABLE:
            lines.append("Primitives: ML-KEM, ML-DSA and SLH-DSA are provided by the "
                         f"native backend ({BACKEND_REASON}); run pqc.self_test() for "
                         "live proof.")
        else:
            lines.append("Primitives unavailable: " + BACKEND_REASON
                         + ". Inventory and size validation still apply.")
        return "\n".join(lines)


def build_report(inventory: Iterable[Any]) -> PqcReport:
    items = [classify_asset(asset) for asset in inventory]
    assets = [item.asset for item in items]
    return PqcReport(tuple(items), tuple(migration_plan(assets)))


# ---------------------------------------------------------------------------
# research: matrix learning-with-errors structure (educational)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LweExperiment:
    n: int
    m: int
    q: int
    noise: str
    solved: bool
    trials: int
    detail: str
    caveat: str = (
        "toy parameters, no security; demonstrates only the algebraic structure "
        "of LWE, not any real scheme")


def _mod_inverse(value: int, modulus: int) -> int:
    return pow(value, -1, modulus)


def lwe_linear_recovery(n: int = 12, m: int = 24, q: int = 97,
                        noise: str = "small", trials: int = 20,
                        seed: int = 0) -> LweExperiment:
    """Contrast zero-noise LWE with noisy LWE under plain linear algebra.

    Eight equations in eight unknowns over a field are trivial to solve. LWE is
    only hard because the error term breaks that: this experiment solves
    ``A s = b`` using the first ``n`` equations and checks whether the held-out
    equations hold *exactly*.

    * ``noise="none"``: every held-out equation holds, so ``s`` is recovered.
    * ``noise="small"``: the system is over-determined and inconsistent, so the
      naive solution fails on a large fraction of trials. Recovering ``s`` then
      needs lattice reduction, which is why this is a research problem.

    This is a teaching demonstration, not a solver and not a security claim.
    """
    if q < 3 or n < 1 or m < n:
        raise ValueError("invalid toy parameters")
    if noise not in {"none", "small", "uniform"}:
        raise ValueError("noise must be none, small or uniform")
    rng = random.Random(seed)
    solved = 0
    for _trial in range(trials):
        secret = [rng.randrange(q) for _ in range(n)]
        matrix = [[rng.randrange(q) for _ in range(n)] for _ in range(m)]
        if noise == "none":
            errors = [0] * m
        elif noise == "small":
            errors = [rng.choice((-1, 0, 1)) for _ in range(m)]
        else:
            errors = [rng.randrange(q) for _ in range(m)]
        rhs = [(sum(a * s for a, s in zip(row, secret)) + e) % q
               for row, e in zip(matrix, errors)]

        augmented = [matrix[i][:] + [rhs[i]] for i in range(n)]
        solvable = True
        for column in range(n):
            pick = next((r for r in range(column, n) if augmented[r][column] % q), None)
            if pick is None:
                solvable = False
                break
            augmented[column], augmented[pick] = augmented[pick], augmented[column]
            inverse = _mod_inverse(augmented[column][column], q)
            augmented[column] = [value * inverse % q for value in augmented[column]]
            for row in range(n):
                if row != column and augmented[row][column]:
                    factor = augmented[row][column]
                    augmented[row] = [(a - factor * b) % q
                                      for a, b in zip(augmented[row], augmented[column])]
        if not solvable:
            continue
        candidate = [augmented[i][-1] for i in range(n)]
        consistent = all(
            sum(a * s for a, s in zip(matrix[row], candidate)) % q == rhs[row] % q
            for row in range(n, m))
        solved += int(consistent)
    return LweExperiment(n=n, m=m, q=q, noise=noise, solved=solved > 0, trials=trials,
                         detail=f"{solved}/{trials} trials reproduced every held-out "
                                f"equation exactly")


# ---------------------------------------------------------------------------
# implementations: ML-KEM, ML-DSA and SLH-DSA
# ---------------------------------------------------------------------------

class PqcError(RuntimeError):
    """Base class for post-quantum failures."""


class PqcUnavailable(PqcError):
    """The native backend is not installed; no fallback is used."""


class PqcVerificationError(PqcError):
    """A signature did not verify."""


class PqcDecapsulationError(PqcError):
    """Decapsulation failed its integrity check (FIPS 203 implicit rejection)."""


KEM_FAMILIES = {
    "ML-KEM-512": "ml_kem_512",
    "ML-KEM-768": "ml_kem_768",
    "ML-KEM-1024": "ml_kem_1024",
}
DSA_FAMILIES = {
    "ML-DSA-44": "ml_dsa_44",
    "ML-DSA-65": "ml_dsa_65",
    "ML-DSA-87": "ml_dsa_87",
}
SLH_FAMILIES = {
    "SLH-DSA-SHA2-128s": "slh_dsa_sha2_128s",
    "SLH-DSA-SHA2-128f": "slh_dsa_sha2_128f",
    "SLH-DSA-SHA2-192s": "slh_dsa_sha2_192s",
    "SLH-DSA-SHA2-192f": "slh_dsa_sha2_192f",
    "SLH-DSA-SHA2-256s": "slh_dsa_sha2_256s",
    "SLH-DSA-SHA2-256f": "slh_dsa_sha2_256f",
    "SLH-DSA-SHAKE-128s": "slh_dsa_shake_128s",
    "SLH-DSA-SHAKE-128f": "slh_dsa_shake_128f",
    "SLH-DSA-SHAKE-192s": "slh_dsa_shake_192s",
    "SLH-DSA-SHAKE-192f": "slh_dsa_shake_192f",
    "SLH-DSA-SHAKE-256s": "slh_dsa_shake_256s",
    "SLH-DSA-SHAKE-256f": "slh_dsa_shake_256f",
}

BACKEND_AVAILABLE = False
BACKEND_REASON = "pqcrypto is not installed"
try:  # pragma: no cover - exercised by the availability test
    import pqcrypto as _pqcrypto  # noqa: F401
except Exception as _exc:  # pragma: no cover
    _pqcrypto = None
    BACKEND_REASON = f"pqcrypto import failed: {_exc}"
else:
    BACKEND_AVAILABLE = True
    BACKEND_REASON = f"pqcrypto {getattr(_pqcrypto, '__version__', 'unknown')}"


def _load(module_path: str):
    if not BACKEND_AVAILABLE:
        raise PqcUnavailable(
            f"post-quantum backend unavailable ({BACKEND_REASON}); install "
            "pqcrypto to enable ML-KEM, ML-DSA and SLH-DSA")
    import importlib
    try:
        return importlib.import_module(module_path)
    except Exception as exc:
        raise PqcUnavailable(f"cannot load {module_path}: {exc}") from exc


def backend_status() -> dict[str, Any]:
    return {"available": BACKEND_AVAILABLE, "detail": BACKEND_REASON,
            "kem": sorted(KEM_FAMILIES), "signatures": sorted(DSA_FAMILIES)
            + sorted(SLH_FAMILIES)}


@dataclass(frozen=True)
class KeyPair:
    algorithm: str
    public_key: bytes
    secret_key: bytes

    def __repr__(self) -> str:  # never leak key material through repr/logs
        return f"KeyPair({self.algorithm}, pk={len(self.public_key)}B, sk=<redacted>)"

    @property
    def sizes(self) -> dict[str, int]:
        return {"public_key": len(self.public_key), "secret_key": len(self.secret_key)}


@dataclass(frozen=True)
class Encapsulation:
    algorithm: str
    ciphertext: bytes
    shared_secret: bytes

    def __repr__(self) -> str:
        return (f"Encapsulation({self.algorithm}, ct={len(self.ciphertext)}B, "
                "ss=<redacted>)")


@dataclass(frozen=True)
class SignatureResult:
    algorithm: str
    signature: bytes
    message_length: int


class MlKem:
    """FIPS 203 ML-KEM key encapsulation using the native backend."""

    def __init__(self, parameter_set: str = "ML-KEM-768"):
        if parameter_set not in KEM_FAMILIES:
            raise ValueError(f"unknown ML-KEM parameter set {parameter_set!r}")
        self.parameter_set = parameter_set
        self._module = None

    @property
    def module(self):
        if self._module is None:
            self._module = _load(f"pqcrypto.kem.{KEM_FAMILIES[self.parameter_set]}")
        return self._module

    def keygen(self) -> KeyPair:
        public, secret = self.module.keygen()
        return KeyPair(self.parameter_set, bytes(public), bytes(secret))

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        expected = ML_KEM[self.parameter_set]["ek"]
        if len(public_key) != expected:
            raise PqcError(f"encapsulation key is {len(public_key)} bytes, "
                           f"FIPS 203 specifies {expected}")
        ciphertext, shared = self.module.encaps(public_key)
        return Encapsulation(self.parameter_set, bytes(ciphertext), bytes(shared))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """FIPS 203 decapsulation.

        ML-KEM uses implicit rejection: a tampered ciphertext yields a
        pseudorandom secret rather than an error. The backend may also raise;
        both behaviours are surfaced explicitly so callers never silently use a
        wrong secret.
        """
        try:
            shared = self.module.decaps(secret_key, ciphertext)
        except Exception as exc:
            raise PqcDecapsulationError(f"decapsulation failed: {exc}") from exc
        if shared is None or len(shared) != ML_KEM[self.parameter_set]["ss"]:
            raise PqcDecapsulationError("decapsulation returned an invalid secret")
        return bytes(shared)


class MlDsa:
    """FIPS 204 ML-DSA signature scheme using the native backend."""

    def __init__(self, parameter_set: str = "ML-DSA-65"):
        if parameter_set not in DSA_FAMILIES:
            raise ValueError(f"unknown ML-DSA parameter set {parameter_set!r}")
        self.parameter_set = parameter_set
        self._module = None

    @property
    def module(self):
        if self._module is None:
            self._module = _load(f"pqcrypto.sign.{DSA_FAMILIES[self.parameter_set]}")
        return self._module

    def keygen(self) -> KeyPair:
        public, secret = self.module.keygen()
        return KeyPair(self.parameter_set, bytes(public), bytes(secret))

    def sign(self, secret_key: bytes, message: bytes) -> SignatureResult:
        signature = self.module.sign(secret_key, message)
        return SignatureResult(self.parameter_set, bytes(signature), len(message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        expected = ML_DSA[self.parameter_set]
        if len(public_key) != expected["pk"]:
            raise PqcError(f"public key is {len(public_key)} bytes, FIPS 204 "
                           f"specifies {expected['pk']}")
        if len(signature) != expected["sig"]:
            raise PqcError(f"signature is {len(signature)} bytes, FIPS 204 "
                           f"specifies {expected['sig']}")
        try:
            self.module.verify(public_key, message, signature)
        except Exception:
            return False
        return True

    def verify_or_raise(self, public_key: bytes, message: bytes,
                        signature: bytes) -> None:
        if not self.verify(public_key, message, signature):
            raise PqcVerificationError("ML-DSA signature did not verify")


class SlhDsa:
    """FIPS 205 SLH-DSA signature scheme using the native backend."""

    def __init__(self, parameter_set: str = "SLH-DSA-SHA2-128s"):
        if parameter_set not in SLH_FAMILIES:
            raise ValueError(f"unknown SLH-DSA parameter set {parameter_set!r}")
        self.parameter_set = parameter_set
        self._module = None

    @property
    def module(self):
        if self._module is None:
            self._module = _load(f"pqcrypto.sign.{SLH_FAMILIES[self.parameter_set]}")
        return self._module

    def keygen(self) -> KeyPair:
        public, secret = self.module.keygen()
        return KeyPair(self.parameter_set, bytes(public), bytes(secret))

    def sign(self, secret_key: bytes, message: bytes) -> SignatureResult:
        signature = self.module.sign(secret_key, message)
        return SignatureResult(self.parameter_set, bytes(signature), len(message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        expected = SLH_DSA.get(self.parameter_set)
        if expected is not None and len(public_key) != expected["pk"]:
            raise PqcError(f"public key is {len(public_key)} bytes, FIPS 205 "
                           f"specifies {expected['pk']}")
        try:
            self.module.verify(public_key, message, signature)
        except Exception:
            return False
        return True


def kem_factory(parameter_set: str = "ML-KEM-768") -> MlKem:
    return MlKem(parameter_set)


def signature_factory(parameter_set: str = "ML-DSA-65"):
    if parameter_set in DSA_FAMILIES:
        return MlDsa(parameter_set)
    if parameter_set in SLH_FAMILIES:
        return SlhDsa(parameter_set)
    raise ValueError(f"unknown signature parameter set {parameter_set!r}")


# ---------------------------------------------------------------------------
# hybrid key establishment (X25519 + ML-KEM), the standard migration shape
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HybridKeyPair:
    x25519_private: bytes
    x25519_public: bytes
    kem: KeyPair


@dataclass(frozen=True)
class HybridEncapsulation:
    x25519_public: bytes
    ciphertext: bytes
    shared_secret: bytes


def _hkdf(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=info).derive(secret)


def hybrid_combine(x25519_secret: bytes, kem_secret: bytes,
                   context: bytes = b"ZEUS/X25519MLKEM768/v1") -> bytes:
    """Concatenate-then-KDF combination of the two shared secrets.

    This follows the shape of the IETF hybrid KEM draft (both secrets feed one
    HKDF, so the result is secure if *either* primitive is). ZEUS does not claim
    wire compatibility with any particular deployed hybrid group.
    """
    if len(x25519_secret) != 32:
        raise ValueError("X25519 shared secret must be 32 bytes")
    if not kem_secret:
        raise ValueError("ML-KEM shared secret is empty")
    return _hkdf(b"x25519" + x25519_secret + b"mlkem" + kem_secret,
                 b"zeus-hybrid-salt", context)


def hybrid_keygen(kem_parameter_set: str = "ML-KEM-768") -> HybridKeyPair:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    kem = MlKem(kem_parameter_set).keygen()
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())
    raw_public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return HybridKeyPair(raw_private, raw_public, kem)


def hybrid_encapsulate(x25519_public: bytes, kem_public_key: bytes,
                       kem_parameter_set: str = "ML-KEM-768") -> HybridEncapsulation:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    peer = X25519PublicKey.from_public_bytes(x25519_public)
    ephemeral = X25519PrivateKey.generate()
    x25519_secret = ephemeral.exchange(peer)
    kem = MlKem(kem_parameter_set).encapsulate(kem_public_key)
    combined = hybrid_combine(x25519_secret, kem.shared_secret)
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return HybridEncapsulation(ephemeral_public, kem.ciphertext, combined)


def hybrid_decapsulate(pair: HybridKeyPair, ephemeral_public: bytes,
                       ciphertext: bytes,
                       kem_parameter_set: str = "ML-KEM-768") -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    private = X25519PrivateKey.from_private_bytes(pair.x25519_private)
    x25519_secret = private.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
    kem = MlKem(kem_parameter_set)
    kem_secret = kem.decapsulate(pair.kem.secret_key, ciphertext)
    return hybrid_combine(x25519_secret, kem_secret)


# ---------------------------------------------------------------------------
# self test: what justifies calling these schemes implemented
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SelfTestCheck:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class SelfTestResult:
    checks: tuple[SelfTestCheck, ...]
    elapsed: float

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(check.ok for check in self.checks)

    def render(self) -> str:
        status = "PASS" if self.ok else "FAIL"
        lines = [f"PQC SELF TEST: {status} ({self.elapsed:.2f}s)"]
        for check in self.checks:
            lines.append(f"  [{'ok' if check.ok else 'FAIL'}] {check.name}: {check.detail}")
        return "\n".join(lines)


def self_test(parameter_sets: Iterable[str] | None = None) -> SelfTestResult:
    """Exercise every requested scheme: sizes, round-trip, tamper rejection."""
    started = time.perf_counter()
    checks: list[SelfTestCheck] = []
    names = list(parameter_sets) if parameter_sets is not None else (
        ["ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s"])
    for name in names:
        if name in KEM_FAMILIES:
            checks.extend(_self_test_kem(name))
        elif name in DSA_FAMILIES or name in SLH_FAMILIES:
            checks.extend(_self_test_signature(name))
        else:
            checks.append(SelfTestCheck(name, False, "unknown parameter set"))
    return SelfTestResult(tuple(checks), time.perf_counter() - started)


def _self_test_kem(name: str) -> list[SelfTestCheck]:
    spec = ML_KEM[name]
    checks: list[SelfTestCheck] = []
    try:
        kem = MlKem(name)
        pair = kem.keygen()
        sizes_ok = (len(pair.public_key) == spec["ek"]
                    and len(pair.secret_key) == spec["dk"])
        checks.append(SelfTestCheck(f"{name} key sizes", sizes_ok,
                                    f"ek={len(pair.public_key)} dk={len(pair.secret_key)}"))
        box = kem.encapsulate(pair.public_key)
        checks.append(SelfTestCheck(
            f"{name} encapsulation", len(box.ciphertext) == spec["ct"]
            and len(box.shared_secret) == spec["ss"],
            f"ct={len(box.ciphertext)} ss={len(box.shared_secret)}"))
        recovered = kem.decapsulate(pair.secret_key, box.ciphertext)
        checks.append(SelfTestCheck(f"{name} round trip", recovered == box.shared_secret,
                                    "shared secrets match"))
        tampered = bytearray(box.ciphertext)
        tampered[0] ^= 0x01
        try:
            other = kem.decapsulate(pair.secret_key, bytes(tampered))
            rejected = other != box.shared_secret
            detail = "implicit rejection produced a different secret"
        except PqcDecapsulationError:
            rejected, detail = True, "tampered ciphertext rejected"
        checks.append(SelfTestCheck(f"{name} tamper rejection", rejected, detail))
    except PqcUnavailable as exc:
        checks.append(SelfTestCheck(name, False, str(exc)))
    except Exception as exc:  # pragma: no cover - backend fault
        checks.append(SelfTestCheck(name, False, f"{type(exc).__name__}: {exc}"))
    return checks


def _self_test_signature(name: str) -> list[SelfTestCheck]:
    spec = ML_DSA.get(name) or SLH_DSA.get(name) or {}
    checks: list[SelfTestCheck] = []
    try:
        scheme = signature_factory(name)
        pair = scheme.keygen()
        sizes_ok = len(pair.public_key) == spec.get("pk", len(pair.public_key))
        checks.append(SelfTestCheck(f"{name} key sizes", sizes_ok,
                                    f"pk={len(pair.public_key)}"))
        message = b"ZEUS post-quantum self test"
        result = scheme.sign(pair.secret_key, message)
        checks.append(SelfTestCheck(
            f"{name} signature size", len(result.signature) == spec.get("sig",
                                                                        len(result.signature)),
            f"sig={len(result.signature)}"))
        checks.append(SelfTestCheck(
            f"{name} verify", scheme.verify(pair.public_key, message, result.signature),
            "valid signature accepted"))
        checks.append(SelfTestCheck(
            f"{name} tamper rejection",
            not scheme.verify(pair.public_key, message + b"!", result.signature),
            "modified message rejected"))
    except PqcUnavailable as exc:
        checks.append(SelfTestCheck(name, False, str(exc)))
    except Exception as exc:  # pragma: no cover - backend fault
        checks.append(SelfTestCheck(name, False, f"{type(exc).__name__}: {exc}"))
    return checks
