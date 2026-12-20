"""ENGINE 4 — DEFI AND ECONOMIC SECURITY.

Vault accounting, share-price inflation, donations, first depositors, oracle
manipulation, flash-loan-sensitive accounting and fee precision.
"""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, strip_code

ENGINE = "defi"


def _vault(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        code_all = strip_code("\n".join(fn.body for fn in contract.functions))
        if not (re.search(r"\btotalAssets\b|\btotalSupply\b", code_all) and "balanceOf" in code_all):
            continue
        for fn in contract.functions:
            body = strip_code(fn.body)
            if re.search(r"balanceOf\s*\(\s*(address\s*\(\s*this\s*\)|this)\s*\)", body):
                findings.append(Finding(
                    engine=ENGINE, rule="DEFI-DONATION", severity="high",
                    title=f"Vault accounting reads its own token balance in {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    message="share price derived from balanceOf(address(this)) can be inflated by "
                            "donating tokens/flash loaning directly to the vault",
                    cwe="CWE-682"))
            if re.search(r"\b(deposit|mint)\b", fn.name, re.I) and re.search(
                    r"\b0\b|\btotalSupply\s*==\s*0\b|\b==\s*0\s*\?", body) and re.search(
                    r"totalSupply|totalAssets", body) and re.search(r"1e\d+\s*-\s*1|1e\d+\s*\+\s*1", body):
                findings.append(Finding(
                    engine=ENGINE, rule="DEFI-FIRST-DEPOSITOR", severity="high",
                    title=f"First-depositor share inflation pattern in {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    message="a first depositor can set a tiny share supply and inflate the share "
                            "price with a donation so later depositors round to zero", cwe="CWE-682"))
            if re.search(r"\b(price|rate)\b\s*=", body) and re.search(r"balanceOf\s*\(", body):
                findings.append(Finding(
                    engine=ENGINE, rule="DEFI-SPOT-ORACLE", severity="high",
                    title=f"Spot balance price feeding {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    message="price derived from pool balances is manipulable within a transaction",
                    cwe="CWE-682"))
    return findings


def _rounding(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            m = re.search(r"[^;\n]*\s/\s[^;\n]*\*[^;\n]*;", code)
            if m and "unchecked" not in fn.body:
                findings.append(Finding(
                    engine=ENGINE, rule="DEFI-ROUNDING", severity="low",
                    title=f"Division before multiplication in {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    snippet=m.group(0).strip()[:200],
                    message="integer division truncates before the multiply; check precision loss",
                    cwe="CWE-682"))
                break
    return findings


def _fee(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            if re.search(r"(?i)fee", fn.name) and fn.state_changing and fn.is_external_visible:
                findings.append(Finding(
                    engine=ENGINE, rule="DEFI-FEE-PATH", severity="info",
                    title=f"Fee-bearing function {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                    message="fee computation: check rounding direction and whether fees can be "
                            "collected repeatedly"))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _vault(analysis) + _rounding(analysis) + _fee(analysis)
