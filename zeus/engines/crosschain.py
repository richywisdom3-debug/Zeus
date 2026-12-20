"""ENGINE 6 — CROSS-CHAIN SECURITY (bridges, message authentication, replay, finality)."""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, strip_code

ENGINE = "crosschain"

_MSG_RX = re.compile(r"(?i)\b(lzReceive|receiveMessage|executeMessage|handleMessage|onMessage|"
                     r"ccipReceive|receiveCrossChain|bridge|relayMessage|processMessage|"
                     r"onReceive|messageId|destinationDomain|srcChainId)\b")


def _crosschain(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for contract in analysis.contracts:
        text_all = "\n".join(fn.body for fn in contract.functions)
        if not _MSG_RX.search(contract.name + "\n" + text_all):
            continue
        for fn in contract.functions:
            if not fn.is_external_visible:
                continue
            if _MSG_RX.search(fn.name):
                protected = bool(re.search(r"(?i)onlyEndpoint|onlyBridge|onlyMessenger|"
                                           r"trustedRemote|msg\.sender\s*==\s*\w*(endpoint|bridge|router|lzEndpoint)|"
                                           r"xDomainMessageSender|onlyOwner", " ".join(fn.modifiers) + " " + fn.body))
                if not protected:
                    findings.append(Finding(
                        engine=ENGINE, rule="CROSSCHAIN-UNAUTHENTICATED", severity="critical",
                        title=f"Cross-chain message handler without sender authentication: {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="anyone can call the message handler directly and "
                        "forge a cross-chain instruction", cwe="CWE-290"))
                if not re.search(r"(?i)nonce|messageId|processed|used|seen|hash\s*\(", fn.body + " " + " ".join(fn.modifiers)):
                    findings.append(Finding(
                        engine=ENGINE, rule="CROSSCHAIN-REPLAY", severity="high",
                        title=f"Cross-chain handler without replay protection: {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="no nonce/message-id tracking: the same message can "
                        "be delivered twice", cwe="CWE-294"))
                if not re.search(r"(?i)srcChainId|sourceChain|chainId|domain|origin", fn.body):
                    findings.append(Finding(
                        engine=ENGINE, rule="CROSSCHAIN-SOURCE-CHAIN", severity="medium",
                        title=f"Cross-chain handler does not check the source chain: {fn.qualified}",
                        file=contract.file, line=fn.body_start, contract=contract.name,
                        function=fn.name, message="without a source-chain check a message from another "
                        "allowed chain can be applied here"))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _crosschain(analysis)
