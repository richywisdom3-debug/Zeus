"""ENGINE 3 — CRYPTOGRAPHIC SECURITY.

Signature validation, domain separation, replay protection, nonces, weak
randomness and hashing. A primitive is never called broken; only concrete
misuse patterns are reported.
"""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, strip_code

ENGINE = "crypto"


def _signature_checks(analysis: ProjectAnalysis) -> list[Finding]:
    findings: list[Finding] = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            if "ecrecover" in code:
                if not re.search(r"==\s*address\s*\(\s*0\s*\)|!=\s*address\s*\(\s*0\s*\)|"
                                 r"signer\s*!=\s*address\s*\(\s*0\s*\)", code):
                    findings.append(Finding(
                        engine=ENGINE, rule="CRYPTO-ECRECOVER-ZERO", severity="high",
                        title=f"ecrecover result not checked against address(0) in {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="ecrecover returns address(0) for a malformed "
                        "signature; without a zero check a forged signature can match a default",
                        cwe="CWE-347"))
            if re.search(r"(?i)signature|ecrecover|ECDSA", fn.body):
                has_domain = bool(re.search(r"(?i)chainid|block\.chainid|EIP712|domainSeparator|"
                                            r"DOMAIN_SEPARATOR|_domainSeparator", fn.body))
                has_nonce = bool(re.search(r"(?i)nonce", fn.body))
                if not has_domain or not has_nonce:
                    missing = []
                    if not has_domain:
                        missing.append("chain/replay domain (chainid, verifying contract)")
                    if not has_nonce:
                        missing.append("nonce")
                    findings.append(Finding(
                        engine=ENGINE, rule="CRYPTO-SIG-REPLAY", severity="medium",
                        title=f"Signature verification without {', '.join(missing)} in {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="without a domain and a nonce a valid signature "
                        "can be replayed on another chain or contract, or used twice",
                        cwe="CWE-294", evidence={"missing": missing}))
    return findings


def _weak_randomness(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            for m in re.finditer(r"(?i)\b(random|rand|winner|lottery|prize)\w*\s*=\s*[^;]*"
                                 r"(block\.timestamp|block\.number|blockhash|block\.difficulty|"
                                 r"block\.prevrandao|msg\.sender\s*\.\s*|tx\.origin)", code):
                findings.append(Finding(
                    engine=ENGINE, rule="CRYPTO-WEAK-RANDOMNESS", severity="high",
                    title=f"Predictable randomness in {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    snippet=m.group(0)[:200], message="block properties and caller-controlled "
                    "values are predictable; a miner or caller can bias the outcome",
                    cwe="CWE-338"))
    return findings


def _abi_encode_packed(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            for m in re.finditer(r"abi\.encodePacked\s*\(([^)]*)\)", code):
                args = m.group(1)
                if args.count(",") >= 1 and re.search(r"\b(string|bytes)\b|\.name\b|\bmsg\.sender\b", args):
                    findings.append(Finding(
                        engine=ENGINE, rule="CRYPTO-PACKED-COLLISION", severity="medium",
                        title=f"abi.encodePacked with ambiguous arguments in {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, snippet=m.group(0)[:200],
                        message="packed encoding of two dynamic values or an address and a string "
                                "can be made to collide; use abi.encode", cwe="CWE-328"))
                    break
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _signature_checks(analysis) + _weak_randomness(analysis) + _abi_encode_packed(analysis)
