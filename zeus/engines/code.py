"""ENGINE 1 — CODE SECURITY.

Static patterns over the parsed project: the YAML rule catalogue plus
structural Solidity checks (reentrancy, tx.origin, unprotected initializer,
unchecked low-level calls, delegatecall, missing SPDX, etc.). Every finding is
INCONCLUSIVE until a PoC confirms it: a pattern is a hypothesis, not proof.
"""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from ..rules.store import rule_store
from .base import Finding, line_of, normalise_severity, strip_code

ENGINE = "code"

_CWE_BY_RULE = {
    "SOL003": "CWE-284", "ACC001": "CWE-284", "SOL005": "CWE-284", "ACC003": "CWE-284",
    "SOL008": "CWE-676", "SOL009": "CWE-252", "SOL010": "CWE-252", "CRY001": "CWE-328",
    "CRY004": "CWE-330", "CRY005": "CWE-338", "SOL014": "CWE-338", "SOL013": "CWE-798",
    "GEN001": "CWE-798", "GEN004": "CWE-94", "GEN005": "CWE-78", "DEF003": "CWE-682",
}

_REENTRANCY_STATE_RX = re.compile(
    r"\b(?P<var>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?P<op>\+=|-=|=)\s*[^;]+;")
_CALL_RX = re.compile(r"\.(call|delegatecall|send|transfer)\s*(?:\{[^}]*\}\s*)?\(")
_GUARD_RX = re.compile(r"\b(nonReentrant|ReentrancyGuard|noReentrant|lock\s*=\s*true)\b")


def _contract_guard_used(contract) -> bool:
    """True when the contract inherits a reentrancy guard or declares one."""
    if any("ReentrancyGuard" in b for b in contract.bases):
        return True
    for m in contract.modifiers:
        if re.search(r"\b_\s*;?\s*$", m.body) and "nonReentrant" in m.name.lower():
            return True
    return False


def _has_non_reentrant(fn, contract) -> bool:
    if any("nonreentrant" in mod.lower() for mod in fn.modifiers):
        return True
    if _contract_guard_used(contract):
        # guard use: the modifier name appears in the header
        return any("reentran" in mod.lower() for mod in fn.modifiers)
    return False


def _state_mutations_after(body: str, call_end: int) -> list[str]:
    after = strip_code(body[call_end:])
    return [m.group(0).strip() for m in _REENTRANCY_STATE_RX.finditer(after)
            if m.group("var") not in ("uint256", "int", "bool", "address", "return")]


def _reentrancy(analysis: ProjectAnalysis) -> list[Finding]:
    findings: list[Finding] = []
    for contract in analysis.contracts:
        if contract.kind != "contract":
            continue
        body_lines = contract_functions = contract.functions
        for fn in contract_functions:
            flags = [m.lower() for m in fn.modifiers]
            if any(f in ("onlyowner", "onlyadmin", "onlyrole") or f.startswith("only") for f in flags):
                continue
            if _has_non_reentrant(fn, contract):
                continue
            code = strip_code(fn.body)
            for m in _CALL_RX.finditer(code):
                kind = m.group(1)
                if kind not in ("call", "transfer", "send"):
                    continue
                if kind == "transfer" and re.search(r"\.transfer\s*\(\s*[0-9]", code[m.start():m.start() + 30]):
                    continue  # transfer(amount) on a token, not address.transfer
                after = _state_mutations_after(code, m.end())
                if after:
                    # only flag on a real call: address-like receiver for .call
                    receiver = code[max(0, m.start() - 60):m.start()]
                    if kind == "call" and not re.search(r"(msg\.sender|payable\(|address\(|[A-Za-z_]\w*\)?)$", receiver.strip()):
                        continue
                    findings.append(Finding(
                        engine=ENGINE, rule="CODE-REENTRANCY", severity="high",
                        title=f"State write after external call in {fn.qualified}",
                        file=contract.file, line=line_of(fn.body, m.start(), fn.body_start),
                        contract=contract.name, function=fn.name, snippet=(after[0] if after else "")[:200],
                        message=("the function performs an external .%s before modifying state (%s) "
                                 "and no reentrancy guard is visible; re-entering during the call "
                                 "could observe stale state" % (kind, "; ".join(after)[:160])),
                        cwe="CWE-841",
                        evidence={"call": kind, "after": after[:5]}))
                    break
    return findings


def _tx_origin(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            for m in re.finditer(r"\btx\.origin\b", code):
                if re.search(r"require\s*\([^;]*tx\.origin|if\s*\([^)]*tx\.origin|assert\s*\([^;]*tx\.origin",
                             code[max(0, m.start() - 80):m.end() + 40]):
                    findings.append(Finding(
                        engine=ENGINE, rule="CODE-TX-ORIGIN", severity="high",
                        title=f"tx.origin used for authorisation in {fn.qualified}",
                        file=contract.file, line=line_of(fn.body, m.start(), fn.body_start),
                        contract=contract.name, function=fn.name,
                        snippet=fn.body[max(0, m.start() - 40):m.end() + 20].strip()[:200],
                        message="tx.origin is the EOA that started the transaction, not the caller; "
                                "a victim calling an attacker contract forwards their origin",
                        cwe="CWE-284"))
    return findings


def _unprotected_initializer(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        if contract.kind != "contract":
            continue
        initializers = []
        for fn in contract.functions:
            low = fn.name.lower()
            is_initializer = (fn.name == "initialize" or fn.name.startswith("initialize")
                              or fn.name.startswith("init") or fn.kind == "function" and fn.name == "init")
            if not is_initializer:
                continue
            code = strip_code(fn.body)
            guarded = bool(re.search(
                r"initializ\w*\s*=\s*true|_\s*initialized|initializer\b|onlyOwner|initializer|"
                r"require\s*\(\s*!\s*\w*\s*initialized|if\s*\(\s*!\s*\w*initialized", fn.body + " " + " ".join(fn.modifiers)))
            if not guarded and fn.is_external_visible:
                initializers.append(fn)
        if initializers:
            fn = initializers[0]
            findings.append(Finding(
                engine=ENGINE, rule="CODE-INIT-UNPROTECTED", severity="critical",
                title=f"Unprotected initializer in {contract.name}",
                file=contract.file, line=fn.body_start, contract=contract.name, function=fn.name,
                snippet=fn.body.splitlines()[0][:200] if fn.body else "",
                message=f"{fn.name}() is {fn.visibility} and has no initializer guard or owner check; "
                        "anyone can call it once to take ownership of the contract state",
                cwe="CWE-284",
                evidence={"initializers": [f.name for f in initializers]}))
    return findings


def _selfdestruct_unprotected(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            m = re.search(r"\b(selfdestruct|suicide)\s*\(", code)
            if not m:
                continue
            guarded = bool(re.search(r"onlyOwner|onlyAdmin|onlyRole|require\s*\(\s*msg\.sender\s*==|"
                                     r"if\s*\(\s*msg\.sender\s*!=", fn.body + " " + " ".join(fn.modifiers)))
            if not guarded:
                findings.append(Finding(
                    engine=ENGINE, rule="CODE-SELFDESTRUCT", severity="critical",
                    title=f"Anyone can selfdestruct {contract.name}",
                    file=contract.file, line=line_of(fn.body, m.start(), fn.body_start),
                    contract=contract.name, function=fn.name,
                    snippet=fn.body[max(0, m.start() - 30):m.end() + 10].strip()[:200],
                    message=f"{fn.name}() calls {m.group(1)} with no caller check; any account can "
                            "destroy the contract and force-send its balance",
                    cwe="CWE-284"))
    return findings


def _unchecked_low_level(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        for fn in contract.functions:
            code = strip_code(fn.body)
            for m in re.finditer(r"\.(call|delegatecall|send)\s*(?:\{[^}]*\}\s*)?\([^;]*\)\s*;(?!\s*\)|\s*&&|\s*\|\|)", code):
                findings.append(Finding(
                    engine=ENGINE, rule="CODE-UNCHECKED-CALL", severity="low",
                    title=f"Return value of low-level .{m.group(1)} ignored in {fn.qualified}",
                    file=contract.file, line=line_of(fn.body, m.start(), fn.body_start),
                    contract=contract.name, function=fn.name,
                    snippet=fn.body[m.start():m.end()].strip()[:200],
                    message=f"the success flag of .{m.group(1)}() is discarded; a failed transfer "
                            "continues execution silently",
                    cwe="CWE-252"))
    return findings


def _public_mapping(analysis: ProjectAnalysis) -> list[Finding]:
    # public mappings with an "admin/role/owner/whitelist" name are info only
    return []


def _rule_findings(analysis: ProjectAnalysis) -> list[Finding]:
    store = rule_store()
    findings: list[Finding] = []
    for unit in analysis.units:
        if unit.language in ("json", "toml", "yaml", "markdown", "html", "text"):
            continue
        text = unit.text
        matches = store.scan(text, unit.language)
        for match in matches:
            rule = match.rule
            if rule.id in ("SOL003", "ACC001"):
                continue  # covered by the structural tx.origin check
            findings.append(Finding(
                engine=ENGINE, rule=rule.id, severity=normalise_severity(rule.severity),
                title=rule.title, file=unit.path, line=match.line, snippet=match.snippet,
                message=rule.message, cwe=_CWE_BY_RULE.get(rule.id, "")))
        if unit.language == "solidity":
            if "SPDX-License-Identifier" not in text:
                findings.append(Finding(engine=ENGINE, rule="SOL001", severity="low",
                                        title="SPDX license missing", file=unit.path, line=1,
                                        message="The file has no SPDX-License-Identifier comment."))
            for fn in unit.functions:
                if fn.kind == "function" and fn.name and fn.name[0].isupper() and fn.is_external_visible:
                    findings.append(Finding(
                        engine=ENGINE, rule="SOL020", severity="medium",
                        title=f"Function {fn.name} looks like a constructor",
                        file=unit.path, line=fn.body_start, contract=fn.contract, function=fn.name,
                        message="In modern Solidity a capitalised function without the constructor "
                                "keyword is a normal public function; in old solc versions it was a "
                                "constructor. Check the pragma.", cwe="CWE-665"))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_rule_findings(analysis))
    findings.extend(_reentrancy(analysis))
    findings.extend(_tx_origin(analysis))
    findings.extend(_unprotected_initializer(analysis))
    findings.extend(_selfdestruct_unprotected(analysis))
    findings.extend(_unchecked_low_level(analysis))
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.dedup_key() in seen:
            continue
        seen.add(f.dedup_key())
        out.append(f)
    return out
