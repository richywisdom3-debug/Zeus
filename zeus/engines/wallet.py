"""ENGINE 5 — WALLET AND AUTHORIZATION SECURITY (ERC-4337, 1271, 7702, session keys)."""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, strip_code

ENGINE = "wallet"

_AA_RX = re.compile(r"\b(validateUserOp|EntryPoint|IAccount|UserOperation|executeUserOp|"
                    r"isValidSignature|ERC1271|eip7702|delegateBySig|sessionKey|session_key|"
                    r"permission)\b", re.I)


def _wallet(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        text_all = "\n".join(fn.body for fn in contract.functions)
        if not _AA_RX.search(contract.name + "\n" + text_all):
            continue
        for fn in contract.functions:
            code = strip_code(fn.body)
            if re.search(r"validateUserOp|isValidSignature|delegateBySig|executeUserOp", fn.name):
                if not re.search(r"(?i)sigs|signature|acked|result\s*==|return\s+(?:0x1626ba7e|1|true)", fn.body):
                    findings.append(Finding(
                        engine=ENGINE, rule="WALLET-VALIDATION-RETURN", severity="medium",
                        title=f"Validation function {fn.qualified} without a clear signature result",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="ERC-1271 expects 0x1626ba7e and ERC-4337 expects "
                        "a packed validationData; an unclear return lets a bad signature pass"))
            if fn.is_external_visible and fn.state_changing and "validateUserOp" not in fn.name:
                protected = bool(re.search(r"onlyOwner|onlyEntryPoint|msg\.sender\s*==\s*\w*[Ee]ntry[Pp]oint|"
                                           r"_checkOwner|require\s*\(\s*msg\.sender\s*==", " ".join(fn.modifiers) + " " + fn.body))
                if re.search(r"(?i)execute|call|transfer|delegate", fn.name) and not protected:
                    findings.append(Finding(
                        engine=ENGINE, rule="WALLET-EXECUTE-UNPROTECTED", severity="critical",
                        title=f"Wallet execution function without owner/entrypoint check: {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="any account can make the smart wallet execute "
                        "arbitrary calls", cwe="CWE-284"))
            if re.search(r"(?i)session|permission|guard", fn.name) and re.search(
                    r"(?i)\.call\s*[\({]", fn.body) and not re.search(
                    r"(?i)validUntil|validAfter|expires|allowance|limit|spend", fn.body):
                findings.append(Finding(
                    engine=ENGINE, rule="WALLET-SESSION-SCOPE", severity="high",
                    title=f"Session/permission function without scope checks: {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name,
                    function=fn.name, message="a session key without expiry, allowance or target "
                    "constraints can be used to move arbitrary assets"))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _wallet(analysis)
