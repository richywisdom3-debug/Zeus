"""Finding model and shared helpers for the audit engines."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
FINDING_STATUSES = ("CONFIRMED", "INCONCLUSIVE", "FALSE POSITIVE", "NOT VULNERABLE", "NOT TESTED")
ENGINES = ("code", "protocol", "crypto", "defi", "wallet", "crosschain", "appinfra", "exploitability")


@dataclass
class Finding:
    engine: str
    rule: str
    severity: str
    title: str
    file: str = ""
    line: int = 0
    contract: str = ""
    function: str = ""
    snippet: str = ""
    message: str = ""
    cwe: str = ""
    status: str = "INCONCLUSIVE"
    evidence: dict[str, Any] = field(default_factory=dict)
    finding_id: str = ""

    def key(self) -> str:
        return "|".join([self.engine, self.rule, self.file, str(self.line), self.contract,
                         self.function, self.title])

    def dedup_key(self) -> str:
        """Root-cause key: same rule, same place, same contract/function."""
        return "|".join([self.rule, self.file, str(self.line), self.contract, self.function])

    def assign_id(self, program: str = "") -> str:
        digest = hashlib.sha256(("|".join([program, self.dedup_key()])).encode()).hexdigest()
        self.finding_id = "Z-" + digest[:10]
        return self.finding_id

    def as_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id, "engine": self.engine, "rule": self.rule,
            "severity": self.severity, "title": self.title, "file": self.file, "line": self.line,
            "contract": self.contract, "function": self.function, "snippet": self.snippet,
            "message": self.message, "cwe": self.cwe, "status": self.status,
            "evidence": self.evidence,
        }


def normalise_severity(value: str) -> str:
    value = (value or "medium").lower()
    return value if value in SEVERITY_RANK else "medium"


def strip_code(text: str) -> str:
    """Remove comments and string contents for structural regex checks."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[i:j]))
            i = j
        elif ch in "'\"":
            q = ch
            j = i + 1
            while j < n and text[j] != q:
                if text[j] == "\\":
                    j += 1
                j += 1
            j = min(n, j + 1)
            out.append(ch + " " * max(0, j - i - 2) + ch)
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def line_of(text: str, index: int, base_line: int = 1) -> int:
    return text.count("\n", 0, index) + base_line
