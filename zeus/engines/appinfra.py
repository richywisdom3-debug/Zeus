"""ENGINE 7 — APPLICATION AND INFRASTRUCTURE SECURITY (only where in scope).

Web/API auth bypass, injection, session handling and insecure configuration for
the non-Solidity parts of a project (Python, JS/TS, Go, Rust, config files).
"""
from __future__ import annotations

import re
from typing import Any

from ..analyzer import ProjectAnalysis
from .base import Finding, line_of

ENGINE = "appinfra"

_PATTERNS = (
    ("APP-SQL-INJECTION", "high", re.compile(r"""(?:execute|query|raw)\s*\(\s*f?["'][^"']*\{[^}]+\}"""), "CWE-89",
     "SQL built by string formatting of a variable"),
    ("APP-EVAL", "high", re.compile(r"(?<![.\w])(eval|exec)\s*\(\s*(?:request|input|sys\.argv|payload|user)"), "CWE-94",
     "dynamic code execution of request/user input"),
    ("APP-SHELL-TRUE", "high", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True"), "CWE-78",
     "subprocess with shell=True"),
    ("APP-AUTH-ALWAYS-TRUE", "critical", re.compile(r"(?i)def\s+(is_authenticated|check_auth|verify_token)\b[^:]*:\s*\n(?:\s+.*\n){0,3}?\s+return\s+True"), "CWE-287",
     "authentication helper returns True unconditionally"),
    ("APP-HARDCODED-SECRET", "high", re.compile(r"""(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["'][A-Za-z0-9_\-./+]{12,}["']"""), "CWE-798",
     "hard-coded credential literal"),
    ("APP-DEBUG-TRUE", "medium", re.compile(r"(?i)\b(debug|verify)\s*=\s*True\b|\bDEBUG\s*=\s*True\b"), "CWE-489",
     "debug / TLS verify disabled flag"),
    ("APP-CORS-ANY", "medium", re.compile(r"""(?i)allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']"""), "CWE-942",
     "permissive CORS origin"),
)

_LANG_SCOPE = {"python", "javascript", "typescript", "go", "rust", "java", "yaml", "toml", "json", "text", "solidity"}


def _app(analysis: ProjectAnalysis) -> list[Finding]:
    findings = []
    for unit in analysis.units:
        if unit.language not in _LANG_SCOPE:
            continue
        if unit.language == "solidity":
            # only the generic secrets/debug rules make sense in Solidity
            pass
        for rule, severity, rx, cwe, message in _PATTERNS:
            for m in rx.finditer(unit.text):
                findings.append(Finding(
                    engine=ENGINE, rule=rule, severity=severity, title=message,
                    file=unit.path, line=line_of(unit.text, m.start()),
                    snippet=m.group(0).strip().splitlines()[0][:200],
                    message=message, cwe=cwe))
    return findings


def run(analysis: ProjectAnalysis, **_: Any) -> list[Finding]:
    return _app(analysis)
