"""Report generation: PDF (ReportLab), HTML, Markdown, JSON and CSV.

Reports are built from recorded state only. Every finding, operation and approval
row in the output is read from the database; nothing is invented to fill space.
"""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, KeepTogether, PageTemplate, Paragraph, Spacer, Table,
    TableStyle,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOURS = {
    "critical": "#B3261E", "high": "#D9480F", "medium": "#B8860B",
    "low": "#2F6F4F", "info": "#4A5A66",
}
ACCENT = "#0F7B5A"
INK = "#101614"
MUTED = "#5A6660"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fmt(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def _severity(value) -> str:
    """Canonical severity bucket. Unknown or blank values fall back to info so every
    finding is counted in exactly one bucket and the summaries always add up."""
    key = str(value or "").strip().lower()
    return key if key in SEVERITY_ORDER else "info"


def _csv_cell(value) -> str:
    """Neutralise spreadsheet formula injection. Target-controlled text beginning with
    a formula trigger is prefixed so Excel/LibreOffice show it as text, not code."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def collect(db, project_id: str, report_id: str | None = None) -> dict:
    with db.transaction() as conn:
        project = conn.execute("SELECT * FROM projects WHERE id=?",
                               (project_id,)).fetchone()
        findings = conn.execute(
            "SELECT * FROM findings WHERE project_id=? ORDER BY ts DESC",
            (project_id,)).fetchall()
        operations = conn.execute(
            "SELECT * FROM operations WHERE project_id=? ORDER BY started DESC",
            (project_id,)).fetchall()
        reports = conn.execute(
            "SELECT * FROM reports WHERE project_id=? ORDER BY created DESC",
            (project_id,)).fetchall()
    project_data = dict(project) if project else {}
    # Renderers expect allow/deny as JSON strings and read the schema's
    # canonical column names (ts -> created). Keep the raw columns too so
    # callers that inspect collector output are not broken.
    if "allow_json" in project_data:
        project_data["allow"] = project_data.get("allow_json") or "[]"
    if "deny_json" in project_data:
        project_data["deny"] = project_data.get("deny_json") or "[]"
    findings = [dict(row) for row in findings]
    for finding in findings:
        finding["severity"] = _severity(finding.get("severity"))
        if "created" not in finding:
            finding["created"] = finding.get("ts", "")
        if "status" not in finding:
            finding["status"] = finding.get("verification", "")
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "info"), 4),
                                 f.get("title", "")))
    ops: list[dict] = []
    for row in operations:
        item = dict(row)
        raw = item.get("result_json") or "{}"
        payload: object
        try:
            payload = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            payload = {"detail": str(raw)}
        if not isinstance(payload, dict):
            payload = {"detail": str(payload)}
        detail = payload.get("detail")
        summary = payload
        if isinstance(detail, str):
            stripped = detail.strip()
            if stripped.startswith("{"):
                try:
                    inner = json.loads(stripped)
                except ValueError:
                    inner = None
                if isinstance(inner, dict):
                    summary = inner
            item.setdefault("summary", stripped)
        if "summary" not in item:
            if isinstance(summary, dict) and summary.get("total") is not None:
                item["summary"] = (
                    f"executed {summary.get('executed', 0)}/{summary.get('total', 0)} "
                    f"hits {summary.get('hits', 0)} failed {summary.get('failed', 0)}")
            else:
                item["summary"] = str(detail or "")
        if "task_count" not in item:
            total = None
            if isinstance(summary, dict):
                total = summary.get("total")
            if total is None and isinstance(detail, str):
                lines = [line for line in detail.splitlines() if line.strip()]
                total = len(lines) if lines and not detail.strip().startswith("{") else 0
            item["task_count"] = int(total or 0)
        ops.append(item)
    evidence = []

    def _add_evidence(entry, finding):
        if isinstance(entry, dict):
            evidence.append(entry)
        elif entry not in (None, ""):
            evidence.append({
                "kind": "finding-evidence",
                "reference": str(entry),
                "created": finding.get("created", ""),
                "sha256": "",
            })

    for finding in findings:
        raw_evidence = finding.get("evidence")
        if isinstance(raw_evidence, str):
            try:
                parsed = json.loads(raw_evidence)
            except ValueError:
                parsed = [raw_evidence] if raw_evidence.strip() else []
            if isinstance(parsed, list):
                for entry in parsed:
                    _add_evidence(entry, finding)
            elif parsed:
                _add_evidence(parsed, finding)
        elif isinstance(raw_evidence, list):
            for entry in raw_evidence:
                _add_evidence(entry, finding)
    report_rows = []
    for row in reports:
        item = dict(row)
        raw_content = item.pop("content_json", "{}")
        try:
            item["content"] = json.loads(raw_content) if isinstance(raw_content, str) else raw_content
        except ValueError:
            item["content"] = {}
        report_rows.append(item)
    return {
        "project": project_data,
        "findings": findings,
        "operations": ops,
        "reports": report_rows,
        "evidence": evidence,
        "report_id": report_id or "",
        "generated": _now(),
    }


# ---------------------------------------------------------------- PDF
def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontName="Helvetica-Bold",
                                fontSize=22, leading=26, textColor=colors.HexColor(INK),
                                alignment=TA_LEFT, spaceAfter=4),
        "subtitle": ParagraphStyle("subtitle", parent=base["Normal"],
                                   fontName="Helvetica", fontSize=9.5, leading=13,
                                   textColor=colors.HexColor(MUTED), spaceAfter=12),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold",
                             fontSize=13, leading=17, textColor=colors.HexColor(ACCENT),
                             spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold",
                             fontSize=11, leading=14, textColor=colors.HexColor(INK),
                             spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica",
                               fontSize=9.5, leading=13.5, textColor=colors.HexColor(INK)),
        "mono": ParagraphStyle("mono", parent=base["BodyText"], fontName="Courier",
                               fontSize=8, leading=10.5,
                               textColor=colors.HexColor(INK)),
        "cell": ParagraphStyle("cell", parent=base["BodyText"], fontName="Helvetica",
                               fontSize=8, leading=10.5),
        "cellm": ParagraphStyle("cellm", parent=base["BodyText"], fontName="Courier",
                                fontSize=7.5, leading=10),
    }


def _header_footer(project_name: str, report_kind: str):
    def draw(canvas, doc):
        canvas.saveState()
        width, height = A4
        canvas.setFillColor(colors.HexColor(ACCENT))
        canvas.rect(0, height - 12 * mm, width, 3 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor(INK))
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(18 * mm, height - 9 * mm, "ZEUS  ·  " + report_kind.upper())
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawRightString(width - 18 * mm, height - 9 * mm, project_name[:60])
        canvas.setStrokeColor(colors.HexColor("#D7DEDA"))
        canvas.line(18 * mm, 14 * mm, width - 18 * mm, 14 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(18 * mm, 9 * mm, f"Generated {doc.generated_label}")
        canvas.drawRightString(width - 18 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def render_pdf(data: dict, kind: str, subtitle: str = "") -> bytes:
    styles = _styles()
    project = data.get("project", {})
    name = project.get("name") or "Unnamed project"
    buffer = io.BytesIO()
    generated = data.get("generated", _now())

    doc = BaseDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=22 * mm, bottomMargin=20 * mm,
        title=f"{kind} — {name}", author="ZEUS",
        subject=subtitle or kind, creator="ZEUS v9.3")
    doc.generated_label = generated.replace("T", " ")
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="body")
    doc.addPageTemplates([PageTemplate(id="standard", frames=[frame],
                                       onPage=_header_footer(name, kind))])

    story: list = []
    story.append(Paragraph(html.escape(kind), styles["title"]))
    story.append(Paragraph(html.escape(subtitle or f"Prepared for {name}"), styles["subtitle"]))

    scope = [
        ["Project", name],
        ["Scope mode", _fmt(project.get("scope_mode"))],
        ["Allowlist", ", ".join(json.loads(project.get("allow") or "[]")) or "none configured"],
        ["Denylist", ", ".join(json.loads(project.get("deny") or "[]")) or "none configured"],
        ["Owner", _fmt(project.get("owner"))],
        ["Report generated", generated.replace("T", " ")],
        ["Findings recorded", str(len(data.get("findings", [])))],
        ["Operations recorded", str(len(data.get("operations", [])))],
    ]
    table = Table(scope, colWidths=[42 * mm, doc.width - 42 * mm])
    table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(MUTED)),
        ("TEXTCOLOR", (1, 0), (1, -1), colors.HexColor(INK)),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#E3E9E6")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(Paragraph("Engagement", styles["h1"]))
    story.append(table)

    summary: dict[str, int] = {}
    for finding in data.get("findings", []):
        summary[finding.get("severity", "info")] = summary.get(
            finding.get("severity", "info"), 0) + 1
    story.append(Paragraph("Severity summary", styles["h1"]))
    summary_rows = [["Severity", "Count"]]
    for severity in ("critical", "high", "medium", "low", "info"):
        summary_rows.append([severity.capitalize(), str(summary.get(severity, 0))])
    if not summary:
        summary_rows.append(["No findings recorded", "0"])
    summary_table = Table(summary_rows, colWidths=[45 * mm, 25 * mm])
    style = [
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F3")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(MUTED)),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E3E9E6")),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for index, severity in enumerate(("critical", "high", "medium", "low", "info"), start=1):
        style.append(("TEXTCOLOR", (0, index), (0, index),
                      colors.HexColor(SEVERITY_COLOURS[severity])))
        style.append(("FONTNAME", (0, index), (0, index), "Helvetica-Bold"))
    summary_table.setStyle(TableStyle(style))
    story.append(summary_table)

    story.append(Paragraph("Findings", styles["h1"]))
    findings = data.get("findings", [])
    if not findings:
        story.append(Paragraph(
            "No findings were recorded for this project. This report therefore makes "
            "no claim about the security posture of the target.", styles["body"]))
    for index, finding in enumerate(findings, start=1):
        severity = finding.get("severity", "info")
        block = [
            Paragraph(f"{index}. {html.escape(finding.get('title', 'Untitled'))}",
                      styles["h2"]),
        ]
        detail = [
            ["Severity", severity.upper()],
            ["Asset", _fmt(finding.get("asset"))],
            ["Confidence", _fmt(finding.get("confidence"))],
            ["Status", _fmt(finding.get("status"))],
            ["Recorded", _fmt(finding.get("created"))],
            ["CWE / reference", _fmt(finding.get("reference"))],
        ]
        detail_table = Table(detail, colWidths=[32 * mm, doc.width - 32 * mm])
        detail_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor(MUTED)),
            ("TEXTCOLOR", (1, 0), (1, 0), colors.HexColor(SEVERITY_COLOURS.get(severity, INK))),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]))
        block.append(detail_table)
        block.append(Spacer(1, 3))
        description = (finding.get("description") or "").strip()
        if description:
            block.append(Paragraph(html.escape(description), styles["body"]))
        remediation = (finding.get("remediation") or "").strip()
        if remediation:
            block.append(Paragraph("<b>Remediation.</b> " + html.escape(remediation),
                                   styles["body"]))
        story.append(KeepTogether(block))
        story.append(Spacer(1, 4))

    story.append(Paragraph("Operation log", styles["h1"]))
    ops = data.get("operations", [])
    if ops:
        rows = [["Started", "Target", "Status", "Tasks", "Summary"]]
        for op in ops:
            rows.append([_fmt(op.get("started"))[:19], _fmt(op.get("target")),
                         _fmt(op.get("status")), _fmt(op.get("task_count")),
                         Paragraph(html.escape(str(op.get("summary") or "")[:280]),
                                   styles["cell"])])
        ops_table = Table(rows, colWidths=[32 * mm, 30 * mm, 18 * mm, 14 * mm,
                                           doc.width - 94 * mm], repeatRows=1)
        ops_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F3")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E3E9E6")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(ops_table)
    else:
        story.append(Paragraph("No operations recorded.", styles["body"]))

    story.append(Paragraph("Method and limitations", styles["h1"]))
    story.append(Paragraph(
        "Findings in this report originate from tool output captured by ZEUS and from "
        "operator-entered observations. Items marked as hypotheses were not verified. "
        "Absence of a finding is not evidence of absence: coverage depends on the "
        "allowlisted scope, the tools present on the host, and the approvals granted "
        "during the operation. The raw evidence appendix records content hashes so "
        "each artefact can be checked independently.", styles["body"]))

    evidence = data.get("evidence", [])
    if evidence:
        story.append(Paragraph("Evidence index", styles["h1"]))
        rows = [["Recorded", "Kind", "Reference", "SHA-256"]]
        for item in evidence[:200]:
            rows.append([_fmt(item.get("created"))[:19], _fmt(item.get("kind")),
                         Paragraph(html.escape(str(item.get("reference") or "")[:90]),
                                   styles["cell"]),
                         Paragraph(html.escape(str(item.get("sha256") or "")[:32]),
                                   styles["cellm"])])
        table = Table(rows, colWidths=[30 * mm, 20 * mm, doc.width - 82 * mm, 32 * mm],
                      repeatRows=1)
        table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F3")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E3E9E6")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(table)

    doc.build(story)
    return buffer.getvalue()


# ---------------------------------------------------------------- HTML
def render_html(data: dict, kind: str, subtitle: str = "") -> str:
    project = data.get("project", {})
    findings = data.get("findings", [])
    summary: dict[str, int] = {}
    for finding in findings:
        key = finding.get("severity", "info")
        summary[key] = summary.get(key, 0) + 1
    rows = []
    for finding in findings:
        severity = finding.get("severity", "info")
        rows.append(
            "<tr>"
            f'<td><span class="sev sev-{severity}">{severity.upper()}</span></td>'
            f"<td><strong>{html.escape(finding.get('title', ''))}</strong>"
            f"<div class=\"note\">{html.escape(finding.get('description') or '')}</div>"
            f"<div class=\"fix\">{html.escape(finding.get('remediation') or '')}</div></td>"
            f"<td>{html.escape(str(finding.get('asset') or '—'))}</td>"
            f"<td>{html.escape(_fmt(finding.get('confidence')))}</td>"
            f"<td>{html.escape(str(finding.get('created') or '—'))[:19]}</td>"
            "</tr>")
    chips = "".join(
        f'<span class="chip sev-{sev}">{sev} {summary.get(sev, 0)}</span>'
        for sev in ("critical", "high", "medium", "low", "info"))
    allow = ", ".join(json.loads(project.get("allow") or "[]")) or "none configured"
    deny = ", ".join(json.loads(project.get("deny") or "[]")) or "none configured"
    operations = "".join(
        f"<tr><td>{html.escape(str(op.get('started') or ''))[:19]}</td>"
        f"<td>{html.escape(str(op.get('target') or ''))}</td>"
        f"<td>{html.escape(str(op.get('status') or ''))}</td>"
        f"<td>{html.escape(str(op.get('summary') or '')[:300])}</td></tr>"
        for op in data.get("operations", []))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(kind)} — {html.escape(project.get('name', ''))}</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:#F4F7F5; color:{INK};
  font:15px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
main {{ max-width: 980px; margin: 0 auto; padding: 40px 28px 64px; }}
header {{ border-top: 4px solid {ACCENT}; padding-top: 18px; margin-bottom: 26px; }}
h1 {{ font-size: 30px; margin: 0 0 6px; letter-spacing: -.4px; }}
.sub {{ color:{MUTED}; font-size: 14px; }}
h2 {{ font-size: 15px; letter-spacing: .08em; text-transform: uppercase;
  color:{ACCENT}; margin: 34px 0 10px; }}
table {{ width:100%; border-collapse: collapse; background:#fff;
  box-shadow: 0 1px 2px rgba(16,22,20,.07); }}
th, td {{ text-align:left; padding: 9px 11px; font-size: 13px;
  border-bottom: 1px solid #E3E9E6; vertical-align: top; }}
th {{ background:#F1F5F3; color:{MUTED}; font-weight:600; letter-spacing:.04em;
  text-transform: uppercase; font-size: 11px; }}
td:first-child {{ white-space: nowrap; }}
.sev {{ font: 600 10px/1 ui-monospace, monospace; letter-spacing:.06em;
  padding: 4px 7px; border-radius: 3px; color:#fff; display:inline-block; }}
.sev-critical {{ background:{SEVERITY_COLOURS['critical']}; }}
.sev-high {{ background:{SEVERITY_COLOURS['high']}; }}
.sev-medium {{ background:{SEVERITY_COLOURS['medium']}; }}
.sev-low {{ background:{SEVERITY_COLOURS['low']}; }}
.sev-info {{ background:{SEVERITY_COLOURS['info']}; }}
.chip {{ font: 600 11px/1 ui-monospace, monospace; padding: 6px 9px;
  border-radius:3px; color:#fff; margin-right:6px; display:inline-block; }}
.note {{ color:#2E3A35; margin-top:4px; }}
.fix {{ color:{MUTED}; margin-top:4px; font-size:12px; }}
.grid {{ display:grid; grid-template-columns: 190px 1fr; gap: 2px 18px;
  background:#fff; padding: 16px 18px; box-shadow: 0 1px 2px rgba(16,22,20,.07); }}
.grid dt {{ color:{MUTED}; font-size:12px; text-transform:uppercase;
  letter-spacing:.05em; padding:5px 0; }}
.grid dd {{ margin:0; padding:5px 0; font-size:13px; border-bottom:1px solid #EDF1EF; }}
footer {{ margin-top:40px; color:{MUTED}; font-size:12px; }}
</style></head><body><main>
<header><h1>{html.escape(kind)}</h1>
<div class="sub">{html.escape(subtitle or project.get('name', ''))}</div></header>
<div>{chips}</div>
<h2>Engagement</h2>
<dl class="grid">
<dt>Project</dt><dd>{html.escape(project.get('name', '—'))}</dd>
<dt>Scope mode</dt><dd>{html.escape(str(project.get('scope_mode') or '—'))}</dd>
<dt>Allowlist</dt><dd>{html.escape(allow)}</dd>
<dt>Denylist</dt><dd>{html.escape(deny)}</dd>
<dt>Owner</dt><dd>{html.escape(str(project.get('owner') or '—'))}</dd>
<dt>Generated</dt><dd>{html.escape(data.get('generated', ''))}</dd>
</dl>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Asset</th>
<th>Confidence</th><th>Recorded</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody></table>
<h2>Operation log</h2>
<table><thead><tr><th>Started</th><th>Target</th><th>Status</th><th>Summary</th></tr></thead>
<tbody>{operations or '<tr><td colspan="4">No operations recorded.</td></tr>'}</tbody></table>
<h2>Method and limitations</h2>
<p>Findings originate from tool output captured by ZEUS and operator-entered
observations. Hypotheses were not verified. Absence of a finding is not evidence of
absence: coverage depends on the authorised scope, available tooling and approvals
granted during the operation.</p>
<footer>Generated by ZEUS v9.3 · {html.escape(data.get('generated', ''))}</footer>
</main></body></html>
"""


# ---------------------------------------------------------------- MD / JSON / CSV
def render_markdown(data: dict, kind: str, subtitle: str = "") -> str:
    project = data.get("project", {})
    lines = [f"# {kind}", "",
             f"*{subtitle or project.get('name', '')}*", "",
             f"- Project: {project.get('name', '—')}",
             f"- Scope mode: {project.get('scope_mode', '—')}",
             f"- Allowlist: {', '.join(json.loads(project.get('allow') or '[]')) or 'none'}",
             f"- Denylist: {', '.join(json.loads(project.get('deny') or '[]')) or 'none'}",
             f"- Generated: {data.get('generated', '')}", "",
             "## Findings", ""]
    findings = data.get("findings", [])
    if not findings:
        lines.append("No findings recorded.")
    for finding in findings:
        lines.append(f"### [{finding.get('severity', 'info').upper()}] "
                     f"{finding.get('title', '')}")
        lines.append("")
        lines.append(f"- Asset: {finding.get('asset') or '—'}")
        lines.append(f"- Confidence: {_fmt(finding.get('confidence'))}")
        lines.append(f"- Recorded: {finding.get('created') or '—'}")
        if finding.get("description"):
            lines += ["", str(finding["description"]).strip()]
        if finding.get("remediation"):
            lines += ["", f"**Remediation.** {finding['remediation']}"]
        lines.append("")
    lines += ["## Operation log", ""]
    if data.get("operations"):
        for op in data["operations"]:
            lines.append(f"- {op.get('started', '')[:19]} · {op.get('target', '')} · "
                         f"{op.get('status', '')} · {op.get('summary', '')[:200]}")
    else:
        lines.append("No operations recorded.")
    lines += ["", "## Limitations", "",
              "Findings reflect recorded tool output and operator observations only. "
              "Hypotheses are unverified. Absence of a finding is not evidence of absence.",
              ""]
    return "\n".join(lines)


def render_csv(data: dict) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["severity", "title", "asset", "confidence", "status",
                     "created", "description", "remediation", "reference"])
    for finding in data.get("findings", []):
        writer.writerow([_csv_cell(finding.get("severity")), _csv_cell(finding.get("title")),
                         _csv_cell(finding.get("asset")), _csv_cell(finding.get("confidence")),
                         _csv_cell(finding.get("status")), _csv_cell(finding.get("created")),
                         _csv_cell((finding.get("description") or "").replace("\n", " ")),
                         _csv_cell((finding.get("remediation") or "").replace("\n", " ")),
                         _csv_cell(finding.get("reference"))])
    return buffer.getvalue()


def render_json(data: dict, kind: str) -> str:
    payload = dict(data)
    payload["kind"] = kind
    return json.dumps(payload, indent=2, default=str)


RENDERERS = {
    "pdf": lambda data, kind, subtitle: render_pdf(data, kind, subtitle),
    "html": lambda data, kind, subtitle: render_html(data, kind, subtitle),
    "md": lambda data, kind, subtitle: render_markdown(data, kind, subtitle),
    "markdown": lambda data, kind, subtitle: render_markdown(data, kind, subtitle),
    "csv": lambda data, kind, subtitle: render_csv(data),
    "json": lambda data, kind, subtitle: render_json(data, kind),
}

EXTENSIONS = {"pdf": ".pdf", "html": ".html", "md": ".md", "markdown": ".md",
              "csv": ".csv", "json": ".json"}


def generate(db, project_id: str, fmt: str, kind: str, subtitle: str = "",
             output_dir: str | Path | None = None, report_id: str = "") -> Path:
    fmt = fmt.lower()
    if fmt not in RENDERERS:
        raise ValueError(f"unsupported format: {fmt}")
    data = collect(db, project_id, report_id)
    body = RENDERERS[fmt](data, kind, subtitle)
    name = (report_id or f"{kind.lower().replace(' ', '-')}-{datetime.now():%Y%m%d-%H%M%S}")
    name = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in name)
    directory = Path(output_dir) if output_dir else Path.cwd()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}{EXTENSIONS[fmt]}"
    if isinstance(body, bytes):
        path.write_bytes(body)
    else:
        path.write_text(body, encoding="utf-8", newline="\n")
    return path


def export_validation(db, project_id: str, campaign_id: str,
                      output_dir: str | Path | None = None) -> dict[str, str]:
    """Export only durable recorded traffic and graph lineage for one project."""
    from .dual_graph import DualGraph
    from .traffic import TrafficStore
    campaign = db.query_one("SELECT id FROM campaigns WHERE id=? AND project_id=?",
                            (campaign_id, project_id))
    if campaign is None:
        raise ValueError("campaign not found in this project")
    directory = Path(output_dir) if output_dir else db.path.parent / "exports"
    directory.mkdir(parents=True, exist_ok=True)
    har_path = directory / f"{campaign_id}-traffic.har"
    lineage_path = directory / f"{campaign_id}-lineage.json"
    findings_path = directory / f"{campaign_id}-findings.json"
    TrafficStore(db, project_id).export_har(
        har_path, project_id=project_id, campaign_id=campaign_id)
    lineage_path.write_text(json.dumps(DualGraph(db, project_id, campaign_id).lineage(campaign_id),
                                       indent=2, default=str), encoding="utf-8")
    # Reports carry verified results only: a finding is included when it is
    # backed by a recorded exchange from a step the engine actually completed.
    verified = db.query(
        "SELECT DISTINCT f.id, f.asset, f.title, f.severity, f.confidence, "
        "f.description, f.evidence, f.verification, f.ts, t.id AS exchange_id, "
        "t.url, t.status, i.id AS intent_id "
        "FROM findings f "
        "JOIN evidence_links l ON l.finding_id=f.id "
        "JOIN traffic_exchanges t ON t.id=l.exchange_id "
        "JOIN campaign_intents i ON i.id=t.intent_id "
        "WHERE t.campaign_id=? AND t.project_id=? AND i.status='succeeded' "
        "AND f.verification='verified' ORDER BY f.ts", (campaign_id, project_id))
    findings_path.write_text(json.dumps({
        "campaign_id": campaign_id, "project_id": project_id,
        "verified_only": True, "count": len(verified), "findings": verified,
    }, indent=2, default=str), encoding="utf-8")
    db.audit("operator", "validation.exported", {
        "project_id": project_id, "campaign_id": campaign_id,
        "traffic": har_path.name, "lineage": lineage_path.name,
        "findings": findings_path.name, "verified_findings": len(verified)})
    return {"traffic": str(har_path), "lineage": str(lineage_path),
            "findings": str(findings_path)}
