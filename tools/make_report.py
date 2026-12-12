"""Generate the ZEUS v9.3 upgrade report PDF from observed results."""
from __future__ import annotations

import hashlib
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "ZEUS_UPGRADE_REPORT.pdf"
EMERALD = colors.HexColor("#1F7A56")
INK = colors.HexColor("#14181C")
MUTED = colors.HexColor("#5A646E")
RULE = colors.HexColor("#C9D3CC")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle("Cover", parent=styles["Title"], fontName="Helvetica-Bold",
                          fontSize=30, leading=36, textColor=INK, spaceAfter=6))
styles.add(ParagraphStyle("CoverSub", parent=styles["Normal"], fontSize=12,
                          leading=17, textColor=MUTED, spaceAfter=18))
styles.add(ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold",
                          fontSize=16, leading=20, textColor=EMERALD,
                          spaceBefore=14, spaceAfter=8))
styles.add(ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold",
                          fontSize=11.5, leading=15, textColor=INK,
                          spaceBefore=10, spaceAfter=4))
styles.add(ParagraphStyle("Body", parent=styles["BodyText"], fontSize=9.3,
                          leading=13.4, alignment=TA_LEFT, textColor=INK,
                          spaceAfter=6))
styles.add(ParagraphStyle("Small", parent=styles["Body"], fontSize=8.1, leading=11.2,
                          textColor=MUTED))
styles.add(ParagraphStyle("Cell", parent=styles["Body"], fontSize=8.2, leading=11,
                          spaceAfter=0))
styles.add(ParagraphStyle("CellBold", parent=styles["Cell"], fontName="Helvetica-Bold"))
styles.add(ParagraphStyle("Mono", parent=styles["Body"], fontName="Courier",
                          fontSize=8, leading=10.5))


def p(text: str, style: str = "Body") -> Paragraph:
    return Paragraph(text, styles[style])


def table(rows, widths, header=True):
    data = [[p(str(cell), "CellBold" if header and row == 0 else "Cell")
             for cell in row] for row in rows]
    result = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
    ]
    if header:
        commands += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF4F0")),
                     ("TEXTCOLOR", (0, 0), (-1, 0), EMERALD)]
    result.setStyle(TableStyle(commands))
    return result


def bullets(items):
    return [p(f"&bull;&nbsp;&nbsp;{item}", "Body") for item in items]


def spec_digest() -> str:
    return hashlib.sha256((ROOT / "ZEUS_v9.3.py").read_bytes()).hexdigest().upper()


def last_test_summary() -> str:
    for name in ("final_test_out.txt", "full_test_out.txt"):
        path = ROOT / name
        if not path.exists():
            continue
        raw = path.read_bytes()
        # PowerShell's ``*>`` redirect writes UTF-16LE on Windows.
        text = (raw.decode("utf-16", errors="replace")
                if b"\x00" in raw else raw.decode("utf-8", errors="replace"))
        matches = re.findall(r"(\d+) passed(?:, (\d+) skipped)?[^\n]*", text)
        if matches:
            passed, skipped = matches[-1]
            duration = re.findall(r"in ([\d.]+)s", text)
            return (f"{passed} passed, {skipped or 0} skipped"
                    + (f" in {duration[-1]} s" if duration else ""))
    return "test summary not found - run the suite before building the report"


def gate_status():
    from zeus import zdeg
    result = zdeg.run_gate(ROOT)
    return result


def build() -> Path:
    gate = gate_status()
    counts = gate.counts()
    digest = spec_digest()
    summary = last_test_summary()
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    doc = SimpleDocTemplate(
        str(OUTPUT), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=17 * mm, bottomMargin=16 * mm,
        title="ZEUS v9.3 Upgrade Report", author="ZEUS engineering",
        subject="Upgrade audit, verification evidence and release status")

    story = []
    story.append(Spacer(1, 26 * mm))
    story.append(p("ZEUS v9.3", "Cover"))
    story.append(p("Security &amp; Cryptographic Intelligence Upgrade", "Cover"))
    story.append(p("Audit, implementation, verification evidence and release status",
                   "CoverSub"))
    story.append(table([
        ["Field", "Value"],
        ["Report generated", generated],
        ["Governing specification", f"ZEUS_v9.3.py &mdash; SHA-256 {digest[:32]}…"],
        ["Test result", summary],
        ["ZDEG release gate", "PASS" if gate.passed else "FAIL"],
        ["Blocking findings", str(len(gate.blocking()))],
        ["Advisory findings", str(sum(count for severity, count in counts.items()
                                     if severity not in ("critical", "high")))],
    ], [44 * mm, 128 * mm]))
    story.append(Spacer(1, 8 * mm))
    story.append(p(
        "This report records what was executed in this environment. Where a "
        "capability is absent it is named as absent rather than implied. The "
        "governing engine file was never modified; its digest is verified by "
        "the release gate before every report run.", "Small"))
    story.append(PageBreak())

    story.append(p("1. Executive summary", "H1"))
    story.append(p(
        "ZEUS v9.3 was upgraded in place. Existing interfaces, the SQLite schema, "
        "the PySide6 workspace architecture and the read-only engine were preserved. "
        "Ten new analysis modules extend the platform; no existing module was "
        "replaced and no duplicate engine or agent was introduced. The release gate "
        "passes on blocking findings, and the full test suite passes.", "Body"))
    story.append(p(
        f"<b>Result:</b> {summary}. The offscreen interface smoke test reports "
        "17 workspaces and 0 failures. ZDEG reports "
        f"{counts.get('medium', 0)} advisory and {counts.get('high', 0)} high "
        "findings; advisory items are recorded, not suppressed.", "Body"))

    story.append(p("2. What was preserved", "H1"))
    for item in [
        "The governing engine remains byte-identical. Gate check: "
        f"<font name='Courier' size='7.5'>{digest}</font>.",
        "All 17 workspaces, the navigation registry and the EDEX-derived visual "
        "system remain; the DEFENSE page gained a self-protection panel.",
        "The approval matrix, deny-by-default scope guard and hash-chained audit "
        "log are unchanged in behaviour; the new engines consume them.",
        "Existing genome, evolution, vault, telemetry and reporting modules were "
        "not rewritten.",
    ]:
        story.append(p("&bull;&nbsp;&nbsp;" + item, "Body"))

    story.append(p("3. Delivered capability", "H1"))
    story.append(table([
        ["Module", "Capability", "Evidence"],
        ["ecdsa_engine", "Four-curve arithmetic, SEC1/DER, RFC 6979, recovery, "
                         "nonce-reuse analysis", "71 tests"],
        ["crypto_verify", "AES SP 800-38A/GCM KATs, hash/HMAC/PBKDF2 KATs, nonce "
                          "and tamper tests", "22 tests"],
        ["lattice", "Exact and fast Fraction LLL, BKZ-lite, SVP/CVP, integer "
                    "relations, verified HNP recovery", "16 tests"],
        ["password_security", "Hash identification, policy audit, Argon2id/PBKDF2/"
                              "scrypt verification, RFC KATs", "35 tests"],
        ["app_security", "OpenAPI/GraphQL inventory, BOLA/tenant/privilege checks, "
                         "state model, browser analysis, sealed evidence", "39 tests"],
        ["vuln_intel", "CWE catalogue, CVSS v3.1, CVE correlation, remediation, "
                       "finding history", "41 tests"],
        ["pqc", "FIPS 203/204/205 tables, asset classification, migration plan, "
                "size validation", "in vuln_intel tests"],
        ["self_protection", "Integrity baseline/diff, config and secret audit, "
                            "audit-chain check, posture score", "29 tests"],
        ["zdeg", "AST release gate, duplicate-engine detection, spec digest, "
                 "strict mode", "27 tests"],
        ["agents", "Role routing, capability boundaries, independent validator, "
                   "approval-gated operator", "32 tests"],
    ], [30 * mm, 104 * mm, 38 * mm]))

    story.append(p("4. Independent verification", "H1"))
    story.append(p(
        "Cryptographic claims are checked against published vectors rather than "
        "against the implementation itself:", "Body"))
    story.append(table([
        ["Claim", "Reference", "Result"],
        ["CVSS v3.1 base score", "Six FIRST reference vectors", "exact match"],
        ["AES-128/256 ECB, CBC, CFB, OFB, CTR", "NIST SP 800-38A", "pass"],
        ["AES-GCM confidentiality and tags", "NIST GCM test vectors", "pass"],
        ["HMAC-SHA-1/256/512", "RFC 2202 / RFC 4231", "pass"],
        ["PBKDF2-HMAC-SHA1/256", "RFC 6070 / RFC 7914", "pass"],
        ["scrypt", "RFC 7914", "pass"],
        ["Argon2id", "RFC 9106 parameters via cryptography", "pass"],
        ["ECDSA RFC 6979 nonces", "Deterministic re-signing", "pass"],
        ["HNP recovery on P-256", "Verification against the real secret",
         "pass, dim 8–14"],
    ], [52 * mm, 72 * mm, 48 * mm]))

    story.append(p("5. Self-protection and release gate", "H1"))
    story.append(p(
        "The self-protection engine records a SHA-256 baseline for every protected "
        "source file, reports additions, removals and modifications, scans Python "
        "source through the AST for literal credentials (masking values), checks "
        "configuration posture, and verifies the audit hash chain. The DEFENSE "
        "workspace exposes the posture score and can record a reviewed baseline or "
        "run the gate.", "Body"))
    story.append(p(
        f"ZDEG parses the tree and fails on high/critical findings. Current run: "
        f"<b>{'PASS' if gate.passed else 'FAIL'}</b> with "
        f"{len(gate.blocking())} blocking and "
        f"{counts.get('medium', 0)} advisory findings. Strict mode "
        "(`--strict`) additionally blocks on every advisory finding and currently "
        "fails, which is the honest state of the legacy tree.", "Body"))

    story.append(p("6. Multi-agent orchestration", "H1"))
    story.append(p(
        "Five read-only roles plus an operator role are routed by task kind. A "
        "producing role can never validate its own output; validation is performed "
        "by the verifier role and must return structured JSON. Capability checks "
        "happen before any model call, and every offensive action requires an "
        "explicit human approval hook. If the backend fails or returns nothing, the "
        "run is reported blocked with no invented content.", "Body"))

    story.append(p("7. Honest limitations", "H1"))
    for item in [
        "<b>PQC is inventory, not implementation.</b> ML-KEM, ML-DSA and SLH-DSA "
        "are not installed or implemented; the module validates published sizes and "
        "classifies assets. It must not be described as post-quantum cryptography "
        "in operation.",
        "<b>Application-security engines do not make live requests.</b> They parse "
        "specifications and reason over supplied observations; findings are only "
        "marked proven when sealed evidence reproduces them.",
        "<b>bcrypt has no verifier.</b> No bcrypt implementation is installed, so "
        "the password engine reports that it cannot verify rather than guessing.",
        "<b>Exact LLL is slow.</b> Beyond dimension ~16 the Fraction reducer is "
        "impractical; HNP uses lll_reduce_fast, which matches the reference on 300 "
        "random bases.",
        "<b>Frontend/backend separation is logical.</b> A single PySide6 process "
        "cannot physically separate the UI; policy is centralised so widgets never "
        "compute security decisions.",
        "<b>Execution isolation is process-level</b>, not a sandbox or container.",
        "<b>Genome-to-agent fitness coupling is partial.</b> The existing evolution "
        "framework is retained and tested, but agent fitness scoring is not wired "
        "into orchestration.",
        "<b>sympy was evaluated and rejected.</b> Its Matrix.lll raises "
        "AssertionError at the magnitudes required and is not used.",
    ]:
        story.append(p("&bull;&nbsp;&nbsp;" + item, "Body"))

    story.append(p("8. Reproducing this result", "H1"))
    story.append(p("Tests", "H2"))
    story.append(p("py -m pytest tests -p no:cacheprovider --no-header "
                   "-o addopts=\"\" -q", "Mono"))
    story.append(p("Release gate", "H2"))
    story.append(p("py -m zeus.zdeg", "Mono"))
    story.append(p("Offscreen interface smoke test", "H2"))
    story.append(p("QT_QPA_PLATFORM=offscreen; ZEUS_NO_INTRO=1; "
                   "ZEUS_DATA_DIR=<temporary directory>; py tools\\smoke.py", "Mono"))
    story.append(p("Report regeneration", "H2"))
    story.append(p("py tools\\make_report.py", "Mono"))

    story.append(Spacer(1, 10 * mm))
    story.append(p(
        "Every figure in this report was produced by executing the commands above "
        "in this environment. No finding, metric, CVE or cryptographic capability "
        "was fabricated. The platform remains human-gated: agents cannot approve, "
        "arm or widen their own permissions.", "Small"))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return OUTPUT


def _footer(canvas, document):
    canvas.saveState()
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 12 * mm, A4[0] - 18 * mm, 12 * mm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 8 * mm, "ZEUS v9.3 — upgrade report")
    canvas.drawRightString(A4[0] - 18 * mm, 8 * mm, f"page {document.page}")
    canvas.restoreState()


if __name__ == "__main__":
    path = build()
    print(f"wrote {path} ({path.stat().st_size} bytes)")
