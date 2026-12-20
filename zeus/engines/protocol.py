"""ENGINE 2 — PROTOCOL SECURITY.

Architecture and state-transition review: upgradeability, pausability,
timelocks, governance, access-control coverage of privileged functions,
state-variable reachability. Findings are review points, not proofs.
"""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, strip_code

ENGINE = "protocol"

_UPGRADE_RX = re.compile(r"\b(upgradeTo|upgradeToAndCall|_authorizeUpgrade|UUPSUpgradeable)\b")
_PRIV_RX = re.compile(r"\b(owner|admin|governance|operator|minter|burner|keeper)\b", re.I)
_PROTECT_RX = re.compile(r"onlyOwner|onlyAdmin|onlyRole|onlyGovernance|onlyOperator|msg\.sender\s*==|"
                         r"hasRole\s*\(|_checkOwner|_checkRole|require\s*\([^;]*(owner|admin|role)")


def _writes_to(state_var: str, code: str) -> bool:
    return bool(re.search(rf"\b{re.escape(state_var)}\s*(?:\[[^\]]*\])?\s*(?:=|\+=|-=|\*=|/=|\+\+|--)", code))


def _governance_and_upgrades(analysis: ProjectAnalysis) -> list[Finding]:
    findings: list[Finding] = []
    for contract in analysis.contracts:
        if contract.kind != "contract":
            continue
        code = strip_code("\n".join(fn.body for fn in contract.functions))
        priv_vars = [v.name for v in contract.state_vars if _PRIV_RX.search(v.name)]
        for fn in contract.functions:
            if not fn.is_external_visible or fn.mutability in ("view", "pure"):
                continue
            body = strip_code(fn.body)
            protected = bool(_PROTECT_RX.search(" ".join(fn.modifiers) + " " + fn.body))
            if _UPGRADE_RX.search(fn.name + " " + fn.body) and not protected:
                findings.append(Finding(
                    engine=ENGINE, rule="PROTO-UPGRADE-UNPROTECTED", severity="critical",
                    title=f"Upgrade entry point without access control: {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name,
                    function=fn.name, snippet=fn.body.splitlines()[0][:200] if fn.body else "",
                    message="an upgrade function reachable by anyone lets an attacker replace the "
                            "implementation", cwe="CWE-284"))
            written = [name for name in priv_vars if _writes_to(name, body)]
            if written and not protected:
                findings.append(Finding(
                    engine=ENGINE, rule="PROTO-PRIVILEGED-WRITE", severity="high",
                    title=f"Privileged state {'/'.join(written)} writable by anyone in {fn.qualified}",
                    file=contract.file, line=fn.body_start, contract=contract.name,
                    function=fn.name, snippet=fn.body.splitlines()[0][:200] if fn.body else "",
                    message=f"a {fn.visibility} function without an access-control modifier writes "
                            f"{', '.join(written)}; any account can take the privilege",
                    cwe="CWE-284"))
        for fn in contract.functions:
            if fn.name.lower() in ("pause", "unpause", "paused") and fn.is_external_visible:
                protected = bool(_PROTECT_RX.search(" ".join(fn.modifiers) + " " + fn.body))
                if not protected:
                    findings.append(Finding(
                        engine=ENGINE, rule="PROTO-PAUSE-UNPROTECTED", severity="medium",
                        title=f"Pause control without access control: {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="anyone can pause or unpause the contract",
                        cwe="CWE-284"))
    return findings


def _state_var_usage(analysis: ProjectAnalysis) -> list[Finding]:
    findings: list[Finding] = []
    for contract in analysis.contracts:
        if contract.kind != "contract":
            continue
        bodies = strip_code("\n".join(fn.body for fn in contract.functions))
        visible = {f.name for f in analysis.reachable_functions(contract.name)}
        ext_mutating = [f for f in contract.functions
                        if f.is_external_visible and f.state_changing
                        and not any(m.lower().startswith("only") for m in f.modifiers)]
        # a state variable that is only ever assigned in the constructor / declaration
        for var in contract.state_vars:
            if var.constant or var.immutable:
                continue
            writes = re.findall(rf"\b{re.escape(var.name)}\s*(?:\[[^\]]*\])?\s*(?:=|\+=|-=|\*=|/=|\+\+|--)", bodies)
            if not writes and any(var.name in fn.body for fn in ext_mutating):
                findings.append(Finding(
                    engine=ENGINE, rule="PROTO-NEVER-UPDATED", severity="low",
                    title=f"State variable {var.name} is read but never updated",
                    file=contract.file, line=contract.line, contract=contract.name,
                    message="the variable is part of the logic but no function writes it after "
                            "construction; confirm whether this is intended",
                    evidence={"visible_functions": len(visible)}))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _governance_and_upgrades(analysis) + _state_var_usage(analysis)
