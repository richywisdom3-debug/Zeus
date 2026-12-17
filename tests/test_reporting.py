"""Report export contracts: every format renders, summaries match findings, and
target-controlled text cannot inject markup or spreadsheet formulas."""
from __future__ import annotations

import csv
import io
import json
import re

import pytest
from pypdf import PdfReader

from zeus.database import Database
from zeus.reporting import generate

FORMATS = ["pdf", "html", "md", "csv", "json"]


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "zeus.db")
    yield database


@pytest.fixture
def project(db):
    pid = db.create_project("Export Engagement")["id"]
    db.update_scope(pid, ["lab.example.test"], ["10.0.0.1"])
    return pid


def _render(db, pid, fmt, out):
    return generate(db, pid, fmt, "Pentest Report", "subtitle", out, report_id="rep")


def _pdf_text(path):
    return "".join(page.extract_text() or "" for page in PdfReader(str(path)).pages)


def test_all_formats_render_with_findings(db, project, tmp_path):
    db.add_finding("lab.example.test", "Reflected XSS", "high", confidence=0.8,
                   description="desc & <x>", remediation="encode output",
                   project_id=project)
    db.add_finding("lab.example.test", "Banner", "info", project_id=project)
    for fmt in FORMATS:
        path = _render(db, project, fmt, tmp_path / "out")
        assert path.exists() and path.stat().st_size > 0, fmt
    assert _pdf_text(tmp_path / "out" / "rep.pdf").count("Reflected XSS") >= 1


def test_findings_without_project_are_excluded(db, project, tmp_path):
    db.add_finding("lab.example.test", "Orphan finding", "high")
    text = _render(db, project, "md", tmp_path / "out").read_text(encoding="utf-8")
    assert "Orphan finding" not in text
    assert "No findings recorded." in text


def test_unknown_severity_is_counted_as_info(db, project, tmp_path):
    db.add_finding("lab.example.test", "Mixed case", "High", project_id=project)
    db.add_finding("lab.example.test", "Garbage", "weird", project_id=project)
    db.add_finding("lab.example.test", "Markup", "<b>x</b>&", project_id=project)
    md = _render(db, project, "md", tmp_path / "out").read_text(encoding="utf-8")
    assert "### [HIGH] Mixed case" in md
    assert "### [INFO] Garbage" in md
    assert "### [INFO] Markup" in md
    html_text = _render(db, project, "html", tmp_path / "out").read_text(encoding="utf-8")
    counts = dict(re.findall(r'chip sev-(\w+)">\w+ (\d+)', html_text))
    assert counts["high"] == "1"
    assert counts["info"] == "2"
    assert sum(int(v) for v in counts.values()) == 3


def test_zero_confidence_is_shown_not_hidden(db, project, tmp_path):
    db.add_finding("lab.example.test", "Zero", "low", confidence=0.0, project_id=project)
    md = _render(db, project, "md", tmp_path / "out").read_text(encoding="utf-8")
    html_text = _render(db, project, "html", tmp_path / "out").read_text(encoding="utf-8")
    assert "- Confidence: 0.00" in md
    assert "<td>0.00</td>" in html_text


def test_csv_neutralises_formula_injection(db, project, tmp_path):
    db.add_finding("lab.example.test", '=HYPERLINK("http://evil.test","x")', "high",
                   description="+cmd", remediation="@SUM(1)", project_id=project)
    raw = _render(db, project, "csv", tmp_path / "out").read_text(encoding="utf-8")
    rows = list(csv.reader(io.StringIO(raw)))
    header, row = rows[0], rows[1]
    assert row[header.index("title")].startswith("'=HYPERLINK")
    assert row[header.index("description")].startswith("'+cmd")
    assert row[header.index("remediation")].startswith("'@SUM")
    assert not any(cell.startswith(("=", "+", "@")) for cell in row)


def test_html_escapes_target_text(db, project, tmp_path):
    db.add_finding("lab.example.test", "<script>alert(1)</script>", "medium",
                   description="<img src=x onerror=1>", project_id=project)
    html_text = _render(db, project, "html", tmp_path / "out").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "<img src=x" not in html_text
    assert "&lt;script&gt;" in html_text


def test_json_is_valid_and_complete(db, project, tmp_path):
    db.add_finding("lab.example.test", "Json finding", "critical", confidence=0.5,
                   project_id=project)
    data = json.loads(_render(db, project, "json", tmp_path / "out").read_text(encoding="utf-8"))
    assert "Json finding" in json.dumps(data)


def test_operation_log_handles_null_result(db, project, tmp_path):
    with db.transaction() as c:
        c.execute("INSERT INTO operations(id,project_id,target,mode,status,started,result_json)"
                  " VALUES('op-null',?,'t','passive','done','2026-01-01',NULL)", (project,))
    for fmt in FORMATS:
        assert _render(db, project, fmt, tmp_path / "out").exists(), fmt


def test_pdf_evidence_index_survives_long_and_escaped_refs(db, project, tmp_path):
    evidence = json.dumps([{"kind": "http", "reference": "a" * 85 + "&" + "z" * 30,
                            "sha256": "ab" * 32, "created": "2026-01-01"}])
    db.add_finding("lab.example.test", "Evidence", "high", project_id=project,
                   evidence=evidence)
    path = _render(db, project, "pdf", tmp_path / "out")
    assert path.read_bytes().startswith(b"%PDF")
