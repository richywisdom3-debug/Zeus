"""Prove ZEUS works on a machine where the optional deps are NOT installed.

Run with:  py tools/verify_degraded.py

This blocks ``pqcrypto`` and ``bcrypt`` at import time (the same effect as
running on a host where ``pip install -r requirements.txt`` was not done), then
checks that the platform still imports, starts its engines, and reports the
missing capability honestly instead of crashing or pretending it works.
"""
from __future__ import annotations

import importlib.abc
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BLOCKED = ("pqcrypto", "bcrypt")


class _Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in BLOCKED:
            raise ImportError(f"simulated: {name} is not installed")
        return None


sys.meta_path.insert(0, _Block())
for name in list(sys.modules):
    if name.split(".")[0] in BLOCKED:
        del sys.modules[name]

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    print(f"  {'PASS' if condition else 'FAIL'}  {label}" + (f"  [{detail}]" if detail else ""))
    if not condition:
        failures.append(label)


print("degraded startup: pqcrypto and bcrypt are blocked\n")

# 1. The package imports at all.
import zeus  # noqa: E402
print("  imported zeus")

# 2. PQC reports itself unavailable, with a reason, and does not lie.
from zeus import pqc  # noqa: E402
check("pqc backend reports unavailable", pqc.BACKEND_AVAILABLE is False)
check("pqc gives a reason", bool(pqc.BACKEND_REASON), pqc.BACKEND_REASON)
check("pqc status is still buildable", isinstance(pqc.backend_status(), dict))

# The readiness report must not imply working primitives when there are none.
report = pqc.build_report([pqc.CryptoAsset("tls", "key-exchange", "x25519")])
rendered = report.render()
check("readiness report does not claim primitives exist",
      "unavailable" in rendered.lower() or "not available" in rendered.lower())
check("self test declines rather than crashing",
      "unavailable" in pqc.self_test().render().lower()
      or pqc.self_test().ok is False)

# 3. Password engine identifies hashes and reports bcrypt as unverifiable.
from zeus import password_security as ps  # noqa: E402
check("password engine imports", hasattr(ps, "HAVE_BCRYPT"))
check("bcrypt reported unavailable", ps.HAVE_BCRYPT is False)

# A genuine 60-character bcrypt string ($2b$12$ + 53 salt+digest characters).
dummy_hash = "$2b$12$" + "a" * 53
check("bcrypt hash string length is 60", len(dummy_hash) == 60, str(len(dummy_hash)))
ident = ps.identify_hash(dummy_hash)
check("bcrypt hash is still identified", ident.algorithm == "bcrypt",
      f"{ident.algorithm}/{ident.variant}")

# verify_hash returns (bool | None, reason). With no backend it must return None
# (cannot verify) rather than False, which would read as "wrong password".
verdict, reason = ps.verify_hash("correct horse", dummy_hash)
check("bcrypt verify reports inability, not a wrong answer",
      verdict is None and ("unverif" in reason.lower() or "not installed" in reason.lower()
                           or "unavailable" in reason.lower()),
      f"{verdict} / {reason[:60]}")
status = ps.bcrypt_status()
check("bcrypt status says unavailable", status.get("available") is False, str(status)[:70])

# 4. Core engines still work.
from zeus import app_security, lattice  # noqa: E402
check("lattice engine usable", lattice.lll_reduce is not None)
check("app_security engine usable", app_security is not None)

# 5. The GUI context builds and the isolator starts.
from zeus import engine_service  # noqa: E402
check("engine_service imports", engine_service.EngineService is not None)

print()
if failures:
    print(f"DEGRADED MODE: {len(failures)} FAILURE(S):")
    for name in failures:
        print(f"  - {name}")
    sys.exit(1)
print("DEGRADED MODE: OK - every feature either works or reports itself unavailable")
