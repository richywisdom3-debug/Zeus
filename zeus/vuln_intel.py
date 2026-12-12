"""Vulnerability intelligence: CVE correlation, CWE mapping, CVSS, history.

No network access. A CVE record must be supplied (from an advisory feed or an
imported export); nothing here invents identifiers. CVSS scores are computed
from supplied vector strings using the published base-metric formula.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

# CWE identifiers most relevant to this platform, with the OWASP-style label
# used in reports. Deliberately small: it maps findings this tool can produce.
CWE_CATALOGUE: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-269": "Improper Privilege Management",
    "CWE-284": "Improper Access Control",
    "CWE-285": "Improper Authorization",
    "CWE-287": "Improper Authentication",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-329": "Generation of Predictable IV/Nonce",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery",
    "CWE-521": "Weak Password Requirements",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-598": "Use of GET Request Method With Sensitive Query Strings",
    "CWE-614": "Sensitive Cookie Without Secure Attribute",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-916": "Use of Password Hash With Insufficient Computational Effort",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-1004": "Sensitive Cookie Without HttpOnly Flag",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1333": "Inefficient Regular Expression Complexity",
    "CWE-1275": "Sensitive Cookie with Improper SameSite Attribute",
}


def cwe_name(cwe: str) -> str:
    identifier = cwe.upper() if cwe.upper().startswith("CWE-") else f"CWE-{cwe}"
    return CWE_CATALOGUE.get(identifier, "uncatalogued weakness")


# ---------------------------------------------------------------------------
# CVSS v3.1 base score (FIRST specification, section 7.1)
# ---------------------------------------------------------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


@dataclass(frozen=True)
class CvssScore:
    vector: str
    base_score: float
    severity: str
    exploitable: bool

    @property
    def severity_label(self) -> str:
        return self.severity


def _roundup(value: float) -> float:
    scaled = int(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000.0
    return (scaled // 10_000 + 1) / 10.0


def parse_cvss(vector: str) -> CvssScore:
    """Compute a CVSS v3.0/v3.1 base score from its vector string."""
    if not vector or not vector.startswith("CVSS:3"):
        raise ValueError("only CVSS v3.x vectors are supported")
    metrics: dict[str, str] = {}
    for chunk in vector.split("/")[1:]:
        if ":" not in chunk:
            raise ValueError(f"malformed metric {chunk!r}")
        key, value = chunk.split(":", 1)
        metrics[key.upper()] = value.upper()
    for required in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if required not in metrics:
            raise ValueError(f"vector is missing {required}")
    scope_changed = metrics["S"] == "C"
    if metrics["S"] not in {"U", "C"}:
        raise ValueError("invalid scope value")
    for key, table in (("AV", _AV), ("AC", _AC), ("PR", _PR_UNCHANGED),
                       ("UI", _UI), ("C", _CIA), ("I", _CIA), ("A", _CIA)):
        if metrics[key] not in table:
            raise ValueError(f"invalid {key} value {metrics[key]!r}")

    exploitability = (8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]]
                      * (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
                      * _UI[metrics["UI"]])
    impact_sub = 1 - ((1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]])
                      * (1 - _CIA[metrics["A"]]))
    impact = (7.52 * (impact_sub - 0.029)
              - 3.25 * (impact_sub - 0.02) ** 15) if scope_changed else 6.42 * impact_sub

    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))
    if base == 0.0:
        severity = "none"
    elif base < 4.0:
        severity = "low"
    elif base < 7.0:
        severity = "medium"
    elif base < 9.0:
        severity = "high"
    else:
        severity = "critical"
    return CvssScore(vector=vector, base_score=base, severity=severity,
                     exploitable=exploitability > 0 and impact > 0)


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


@dataclass(frozen=True)
class CveRecord:
    """An advisory record. ``source`` records where the identifier came from."""

    cve_id: str
    summary: str
    cvss: str = ""
    cwe: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    published: str = ""
    source: str = "supplied"
    references: tuple[str, ...] = ()
    fixed_version: str = ""

    def __post_init__(self) -> None:
        if not _CVE_ID.match(self.cve_id):
            raise ValueError(f"{self.cve_id!r} is not a CVE identifier")
        if self.cvss:
            parse_cvss(self.cvss)  # validate eagerly, never at render time


@dataclass(frozen=True)
class Component:
    """A dependency the platform can inventory."""

    name: str
    version: str
    ecosystem: str = "pypi"
    location: str = ""

    def matches(self, cve: CveRecord) -> bool:
        normal = self.name.lower().replace("_", "-")
        for product in cve.products:
            if product.lower().replace("_", "-") == normal:
                return True
        return False


@dataclass(frozen=True)
class Correlation:
    component: Component
    cve: CveRecord
    cvss: CvssScore | None
    status: str  # "affected" | "fixed-in-current" | "unknown-version"
    rationale: str


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", version)
    return tuple(int(part) for part in parts[:4]) if parts else ()


def correlate(components: Iterable[Component],
              advisories: Iterable[CveRecord]) -> list[Correlation]:
    """Match inventory components to advisories by product name and version."""
    results: list[Correlation] = []
    for component in components:
        for cve in advisories:
            if not component.matches(cve):
                continue
            score = parse_cvss(cve.cvss) if cve.cvss else None
            if not cve.fixed_version:
                status = "affected"
                rationale = "no fixed version recorded"
            else:
                current, fixed = _version_tuple(component.version), _version_tuple(
                    cve.fixed_version)
                if not current or not fixed:
                    status = "unknown-version"
                    rationale = "version numbers are not comparable"
                elif current >= fixed:
                    status = "fixed-in-current"
                    rationale = (f"installed {component.version} >= fixed "
                                 f"{cve.fixed_version}")
                else:
                    status = "affected"
                    rationale = (f"installed {component.version} < fixed "
                                 f"{cve.fixed_version}")
            results.append(Correlation(component, cve, score, status, rationale))
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    return sorted(results, key=lambda item: (
        rank[item.cvss.severity] if item.cvss else 5,
        item.component.name, item.cve.cve_id))


# ---------------------------------------------------------------------------
# remediation
# ---------------------------------------------------------------------------

REMEDIATION_LIBRARY: dict[str, tuple[str, str]] = {
    "CWE-306": ("Require authentication on the endpoint",
                "Add the operation to the authenticated group and verify with an "
                "unauthenticated synthetic request that it now returns 401."),
    "CWE-639": ("Enforce object ownership server-side",
                "Resolve the object from the authenticated subject, never from a "
                "client-supplied identifier alone."),
    "CWE-798": ("Remove the hard-coded credential",
                "Rotate the secret, move it to the encrypted secret store, and "
                "add a pre-commit rule that blocks the pattern."),
    "CWE-329": ("Generate nonces from a CSPRNG",
                "Derive the nonce from os.urandom or RFC 6979; never use a "
                "counter or timestamp alone."),
    "CWE-916": ("Raise the password-hash work factor",
                "Use Argon2id with at least 19456 KiB and two iterations, or "
                "bcrypt cost 12 and above."),
    "CWE-319": ("Enforce TLS",
                "Redirect plaintext origins and set HSTS; reject http:// base URLs "
                "in configuration validation."),
    "CWE-1004": ("Add HttpOnly to session cookies",
                 "Set HttpOnly and SameSite=Strict on every session cookie."),
    "CWE-1275": ("Set SameSite on session cookies",
                 "Use SameSite=Lax or Strict unless a documented cross-site flow "
                 "requires otherwise."),
    "CWE-347": ("Verify signatures with a vetted library",
                "Use cryptography's ECDSA verify with strict DER decoding and "
                "reject non-canonical encodings."),
}


@dataclass(frozen=True)
class RemediationAdvice:
    cwe: str
    title: str
    steps: str
    verification: str


def advise(cwe: str) -> RemediationAdvice:
    identifier = cwe.upper() if cwe.upper().startswith("CWE-") else f"CWE-{cwe}"
    entry = REMEDIATION_LIBRARY.get(identifier)
    if entry:
        return RemediationAdvice(identifier, entry[0], entry[1],
                                 "re-run the evidence engine and confirm the "
                                 "recorded expectation now fails")
    return RemediationAdvice(identifier, f"Address {cwe_name(identifier)}",
                             "No specific playbook is bundled for this weakness; "
                             "review the advisory references.",
                             "re-test the affected component after the change")


def remediation_for_cve(cve: CveRecord) -> list[RemediationAdvice]:
    if cve.cwe:
        return [advise(cwe) for cwe in cve.cwe]
    if cve.fixed_version:
        return [RemediationAdvice("CWE-1104", f"Upgrade to {cve.fixed_version}",
                                  f"Upgrade the affected component to "
                                  f"{cve.fixed_version} or later.",
                                  "verify the installed version after upgrade")]
    return []


# ---------------------------------------------------------------------------
# history and deduplication
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HistoryEntry:
    finding_key: str
    state: str  # new | recurring | regressed | resolved
    first_seen: str
    last_seen: str
    occurrences: int
    severity: str


class FindingHistory:
    """Track findings across assessments, in memory or restored from records."""

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, Any]] = {}

    def record(self, findings: Iterable[Any], when: str) -> list[HistoryEntry]:
        updates: list[HistoryEntry] = []
        for finding in findings:
            key = finding.key() if hasattr(finding, "key") else str(finding)
            severity = getattr(finding, "severity", "info")
            entry = self._entries.get(key)
            if entry is None:
                entry = {"first": when, "last": when, "count": 1,
                         "severity": severity, "state": "new"}
                state = "new"
            else:
                entry["count"] += 1
                entry["last"] = when
                state = "recurring"
                if entry["state"] == "resolved":
                    state = "regressed"
                entry["severity"] = severity
            entry["state"] = state
            self._entries[key] = entry
            updates.append(HistoryEntry(key, state, entry["first"], entry["last"],
                                        entry["count"], severity))
        return updates

    def resolve(self, present_keys: Iterable[str], when: str) -> list[HistoryEntry]:
        present = set(present_keys)
        resolved: list[HistoryEntry] = []
        for key, entry in self._entries.items():
            if key not in present and entry["state"] != "resolved":
                entry["state"] = "resolved"
                resolved.append(HistoryEntry(key, "resolved", entry["first"], when,
                                             entry["count"], entry["severity"]))
        return resolved

    def snapshot(self) -> dict[str, dict[str, Any]]:
        return json.loads(json.dumps(self._entries))

    def restore(self, payload: dict[str, dict[str, Any]]) -> None:
        self._entries = {str(k): dict(v) for k, v in payload.items()}

    def as_entries(self) -> list[HistoryEntry]:
        return [HistoryEntry(key, entry["state"], entry["first"], entry["last"],
                             entry["count"], entry["severity"])
                for key, entry in sorted(self._entries.items())]


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VulnerabilityReport:
    correlations: tuple[Correlation, ...]
    advisories: tuple[CveRecord, ...]
    history: tuple[HistoryEntry, ...] = ()

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for correlation in self.correlations:
            severity = correlation.cvss.severity if correlation.cvss else "unknown"
            if correlation.status != "affected":
                continue
            counts[severity] = counts.get(severity, 0) + 1
        return dict(sorted(counts.items()))

    def render(self) -> str:
        lines = ["VULNERABILITY INTELLIGENCE", ""]
        if not self.advisories:
            lines.append("No advisories were supplied. Nothing is inferred, so no "
                         "vulnerability is claimed.")
            return "\n".join(lines)
        counts = self.counts()
        lines.append("Affected by severity: " +
                     (", ".join(f"{k}={v}" for k, v in counts.items()) or "none"))
        for correlation in self.correlations:
            score = (f"{correlation.cvss.base_score} {correlation.cvss.severity}"
                     if correlation.cvss else "unscored")
            lines.append(
                f"[{correlation.status}] {correlation.cve.cve_id} ({score}) "
                f"{correlation.component.name} {correlation.component.version} "
                f"- {correlation.cve.summary[:110]}")
            lines.append(f"    {correlation.rationale}")
            for advice in remediation_for_cve(correlation.cve):
                lines.append(f"    fix: {advice.title} - {advice.steps}")
        if self.history:
            lines.append("")
            lines.append("History: " + ", ".join(
                f"{entry.state}({entry.occurrences})" for entry in self.history))
        return "\n".join(lines)


def build_report(components: Iterable[Component],
                 advisories: Iterable[CveRecord],
                 history: FindingHistory | None = None) -> VulnerabilityReport:
    advisories_tuple = tuple(advisories)
    report = VulnerabilityReport(tuple(correlate(components, advisories_tuple)),
                                 advisories_tuple)
    if history is not None:
        affected = [c for c in report.correlations if c.status == "affected"]
        if affected:
            history.record([_Adapter(c) for c in affected], "assessment")
        return VulnerabilityReport(report.correlations, advisories_tuple,
                                   tuple(history.as_entries()))
    return report


@dataclass(frozen=True)
class _Adapter:
    """Give a correlation the ``key``/``severity`` surface history expects."""

    correlation: Correlation

    @property
    def severity(self) -> str:
        return self.correlation.cvss.severity if self.correlation.cvss else "low"

    def key(self) -> str:
        return (f"cve:{self.correlation.cve.cve_id}:"
                f"{self.correlation.component.name}")
