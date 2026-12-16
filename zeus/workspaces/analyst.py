"""ANALYST workspace: recorded findings, evidence and triage."""
from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QDoubleSpinBox,
    QFileDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import Chip, MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class FindingDialog(QDialog):
    def __init__(self, theme: Theme, assets: list[str], parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Record finding")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)
        form = QGridLayout()
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(6)

        self.asset = QComboBox()
        self.asset.setEditable(True)
        self.asset.addItems(assets)
        self.title = QLineEdit()
        self.title.setPlaceholderText("short, specific title")
        self.severity = QComboBox()
        self.severity.addItems(["critical", "high", "medium", "low", "info"])
        self.severity.setCurrentText("medium")
        self.confidence = QDoubleSpinBox()
        self.confidence.setRange(0.0, 1.0)
        self.confidence.setSingleStep(0.05)
        self.confidence.setValue(0.5)
        self.description = QPlainTextEdit()
        self.description.setPlaceholderText("What was observed, and how")
        self.remediation = QPlainTextEdit()
        self.remediation.setPlaceholderText("Concrete fix")
        self.reference = QLineEdit()
        self.reference.setPlaceholderText("CVE, CWE, advisory or runbook reference")

        rows = [("Asset", self.asset), ("Title", self.title), ("Severity", self.severity),
                ("Confidence", self.confidence), ("Reference", self.reference)]
        for index, (caption, widget) in enumerate(rows):
            form.addWidget(MicroLabel(caption), index, 0)
            form.addWidget(widget, index, 1)
        layout.addLayout(form)
        layout.addWidget(MicroLabel("Description"))
        layout.addWidget(self.description)
        layout.addWidget(MicroLabel("Remediation"))
        layout.addWidget(self.remediation)

        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                               | QDialogButtonBox.StandardButton.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        layout.addWidget(box)

    def payload(self) -> dict:
        return {
            "asset": self.asset.currentText().strip(),
            "title": self.title.text().strip(),
            "severity": self.severity.currentText(),
            "confidence": float(self.confidence.value()),
            "description": self.description.toPlainText().strip(),
            "remediation": self.remediation.toPlainText().strip(),
            "reference": self.reference.text().strip(),
        }


class AnalystWorkspace(Workspace):
    key = "analyst"
    label = "ANALYST"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        toolbar = QHBoxLayout()
        toolbar.setSpacing(SPACE["sm"])
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter findings by title, asset or text")
        self.search.setClearButtonEnabled(True)
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["ALL SEVERITIES", "critical", "high", "medium",
                                       "low", "info"])
        self.add_button = QPushButton("RECORD FINDING")
        self.add_button.setProperty("role", "primary")
        self.export_button = QPushButton("EXPORT CSV")
        self.export_button.setProperty("role", "ghost")
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.severity_filter)
        toolbar.addWidget(self.export_button)
        toolbar.addWidget(self.add_button)
        root.addLayout(toolbar)

        self.chips_row = QHBoxLayout()
        self.chips_row.setSpacing(SPACE["xs"])
        self.chips: dict[str, Chip] = {}
        for severity in ("critical", "high", "medium", "low", "info"):
            chip = Chip(f"{severity} 0", self.theme,
                        "danger" if severity in ("critical", "high")
                        else "warn" if severity == "medium" else "neutral")
            self.chips[severity] = chip
            self.chips_row.addWidget(chip)
        self.chips_row.addStretch(1)
        root.addLayout(self.chips_row)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        table_panel = Panel("Findings", self.theme, caption="recorded")
        self.table = QTableWidget(0, 5, table_panel.body)
        self.table.setHorizontalHeaderLabels(["SEV", "TITLE", "ASSET", "CONF", "RECORDED"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setColumnWidth(0, 72)
        self.table.setColumnWidth(1, 250)
        self.table.setColumnWidth(2, 150)
        self.table.setColumnWidth(3, 54)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setDefaultSectionSize(22)
        table_panel.add(self.table, 1)
        splitter.addWidget(table_panel)

        detail = Panel("Detail", self.theme, caption="selected record")
        self.detail_title = QLabel("No finding selected")
        self.detail_title.setWordWrap(True)
        self.detail_meta = LogView(self.theme, max_blocks=200, wrap=True,
                                   timestamp=False, read_only=True)
        # Evidence pictures: a finding is often proved by a screenshot, so the
        # record itself carries the image instead of a path the operator retypes.
        self.evidence_image = QLabel()
        self.evidence_image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.evidence_image.setMinimumHeight(160)
        self.evidence_image.setVisible(False)
        self.attach_button = QPushButton("ATTACH EVIDENCE IMAGE")
        self.attach_button.setProperty("role", "ghost")
        self.attach_button.setEnabled(False)
        detail.add(self.detail_title)
        detail.add(self.evidence_image)
        detail.add(MicroLabel("Evidence and remediation"))
        detail.add(self.detail_meta, 1)
        detail.add(self.attach_button)
        splitter.addWidget(detail)
        splitter.setSizes([620, 420])
        root.addWidget(splitter, 1)

        self.empty = QLabel("No findings recorded for this project. Findings are created "
                            "by operations or recorded here manually.")
        self.empty.setWordWrap(True)
        self.empty.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt; padding: 6px;")
        root.addWidget(self.empty)

        self._rows: list[dict] = []
        self.search.textChanged.connect(self.refresh)
        self.severity_filter.currentTextChanged.connect(self.refresh)
        self.add_button.clicked.connect(self._add_finding)
        self.export_button.clicked.connect(self._export)
        self.attach_button.clicked.connect(self._attach_evidence_image)
        self.table.itemSelectionChanged.connect(self._show_selected)
        self.ctx.findings_changed.connect(self.refresh)

    # ---- data ----
    def refresh(self) -> None:
        findings = self.ctx.findings(limit=500)
        counts = {key: 0 for key in self.chips}
        for finding in findings:
            severity = finding.get("severity", "info")
            counts[severity] = counts.get(severity, 0) + 1
        for severity, chip in self.chips.items():
            chip.set_text(f"{severity} {counts.get(severity, 0)}")

        needle = self.search.text().strip().lower()
        wanted = self.severity_filter.currentText()
        rows = []
        for finding in findings:
            haystack = " ".join(str(finding.get(key, "")) for key in
                                ("title", "asset", "description", "evidence")).lower()
            if needle and needle not in haystack:
                continue
            if wanted != "ALL SEVERITIES" and finding.get("severity") != wanted:
                continue
            rows.append(finding)
        rows.sort(key=lambda f: str(f.get("ts", "")), reverse=True)
        rows.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 4))
        self._rows = rows
        self.table.setRowCount(len(rows))
        for index, finding in enumerate(rows):
            severity = finding.get("severity", "info")
            sev_item = QTableWidgetItem(severity.upper())
            sev_item.setForeground(QColor({
                "critical": self.theme.palette.danger,
                "high": self.theme.palette.danger,
                "medium": self.theme.palette.amber,
                "low": self.theme.palette.info,
            }.get(severity, self.theme.palette.text_dim)))
            title_item = QTableWidgetItem(str(finding.get("title", "")))
            asset_item = QTableWidgetItem(str(finding.get("asset", "")))
            confidence = float(finding.get("confidence") or 0.0)
            conf_item = QTableWidgetItem(f"{confidence:.2f}")
            conf_item.setForeground(QColor(
                self.theme.palette.primary if confidence >= 0.8
                else self.theme.palette.text_dim))
            stamp = str(finding.get("ts", "")).replace("T", " ")[:16]
            time_item = QTableWidgetItem(stamp)
            time_item.setForeground(QColor(self.theme.palette.muted))
            for column, item in enumerate((sev_item, title_item, asset_item,
                                           conf_item, time_item)):
                self.table.setItem(index, column, item)
        self.empty.setVisible(not rows)
        self.table.setVisible(bool(rows))
        if rows:
            self.table.selectRow(0)

    def _show_selected(self) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self._rows):
            return
        finding = self._rows[rows[0].row()]
        self.detail_title.setText(str(finding.get("title") or "Untitled"))
        self.detail_title.setStyleSheet(
            f"color: {self.theme.palette.text}; font-family:"
            f" '{self.theme.typography.sans}'; font-size:"
            f" {self.theme.typography.title_size}pt; font-weight: 700;")
        self.detail_meta.clear_log()
        self.detail_meta.append_line(f"ASSET       {finding.get('asset', '—')}", "dim",
                                     timestamp=False)
        self.detail_meta.append_line(
            f"SEVERITY    {str(finding.get('severity', '')).upper()}", "warn",
            timestamp=False)
        self.detail_meta.append_line(
            f"CONFIDENCE  {float(finding.get('confidence') or 0):.2f}", "dim",
            timestamp=False)
        self.detail_meta.append_line(
            f"VERIFIED    {finding.get('verification', 'unverified')}", "dim",
            timestamp=False)
        self.detail_meta.append_line(f"RECORDED    {finding.get('ts', '—')}", "dim",
                                     timestamp=False)
        self.detail_meta.append_line("", "dim", timestamp=False)
        self.detail_meta.append_line(finding.get("description") or "No description.",
                                     "info", timestamp=False)
        if finding.get("evidence"):
            self.detail_meta.append_line("", "dim", timestamp=False)
            self.detail_meta.append_line("EVIDENCE", "accent", timestamp=False)
            self.detail_meta.append_line(str(finding["evidence"])[:6000], "dim",
                                         timestamp=False)
        if finding.get("remediation"):
            self.detail_meta.append_line("", "dim", timestamp=False)
            self.detail_meta.append_line("REMEDIATION", "accent", timestamp=False)
            self.detail_meta.append_line(str(finding["remediation"]), "text",
                                         timestamp=False)
        self._show_evidence_image(finding.get("id", ""))
        self.attach_button.setEnabled(bool(finding.get("id")))

    # ---- evidence pictures ----
    def _show_evidence_image(self, finding_id: str) -> None:
        """Render the newest picture attached to this finding, scaled to the panel."""
        row = None
        if finding_id:
            row = self.ctx.db.query_one(
                "SELECT path FROM evidence WHERE finding_id=? AND path IS NOT NULL "
                "ORDER BY id DESC LIMIT 1", (finding_id,))
        path = Path(str(row["path"])) if row and row.get("path") else None
        if path is None or not path.exists():
            self.evidence_image.clear()
            self.evidence_image.setVisible(False)
            return
        pixmap = QPixmap(str(path))
        if pixmap.isNull():
            self.evidence_image.setText(f"evidence image unreadable: {path.name}")
            self.evidence_image.setStyleSheet(
                f"color: {self.theme.palette.danger}; font-size:"
                f" {self.theme.typography.micro_size}pt;")
            self.evidence_image.setVisible(True)
            return
        width = max(240, self.evidence_image.width() - 8)
        self.evidence_image.setPixmap(
            pixmap.scaledToWidth(width, Qt.TransformationMode.SmoothTransformation))
        self.evidence_image.setStyleSheet("")
        self.evidence_image.setVisible(True)
        self.evidence_image.setToolTip(str(path))

    def _attach_evidence_image(self) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self._rows):
            self.notify("Select a finding first", "warn")
            return
        finding = self._rows[rows[0].row()]
        chosen, _filter = QFileDialog.getOpenFileName(
            self, "Attach evidence image", "",
            "Images (*.png *.jpg *.jpeg *.webp *.bmp *.gif)")
        if not chosen:
            return
        source = Path(chosen)
        data = source.read_bytes()
        # Copy into the project's evidence store so later edits elsewhere, or a
        # deleted Downloads folder, cannot quietly destroy the proof.
        from ..constants import data_dir
        directory = Path(data_dir()) / "evidence" / (finding.get("project_id")
                                                     or self.ctx.project_id)
        directory.mkdir(parents=True, exist_ok=True)
        destination = directory / f"{finding.get('id')}-{source.name}"
        destination.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        self.ctx.db.add_evidence(str(destination), digest, finding_id=finding.get("id", ""),
                                 description=f"Attached by operator from {source.name}")
        self.ctx.db.audit("operator", "finding.evidence_attached", {
            "finding_id": finding.get("id"), "file": destination.name, "sha256": digest})
        self.notify(f"Evidence attached to {finding.get('title', 'finding')}", "ok")
        self.ctx.play("submit")
        self._show_evidence_image(finding.get("id", ""))

    # ---- actions ----
    def _add_finding(self) -> None:
        assets = [asset["value"] for asset in
                  self.ctx.db.assets(self.ctx.project_id)]
        dialog = FindingDialog(self.theme, assets, self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        payload = dialog.payload()
        if not payload["asset"] or not payload["title"]:
            self.notify("Asset and title are required", "warn")
            return
        self.ctx.db.add_finding(
            asset=payload["asset"], title=payload["title"],
            severity=payload["severity"], confidence=payload["confidence"],
            description=payload["description"], remediation=payload["remediation"],
            evidence=payload["reference"], project_id=self.ctx.project_id)
        self.ctx.db.audit("operator", "finding.recorded.manual", payload)
        self.notify(f"Finding recorded: {payload['title']}", "ok")
        self.ctx.play("submit")
        self.ctx.findings_changed.emit()

    def _export(self) -> None:
        from ..constants import data_dir
        target_dir = Path(data_dir()) / "exports"
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / "findings.csv"
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["severity", "title", "asset", "confidence", "verification",
                             "recorded", "description", "remediation"])
            for finding in self._rows:
                writer.writerow([finding.get("severity"), finding.get("title"),
                                 finding.get("asset"), finding.get("confidence"),
                                 finding.get("verification"), finding.get("ts"),
                                 (finding.get("description") or "").replace("\n", " "),
                                 (finding.get("remediation") or "").replace("\n", " ")])
        self.notify(f"Exported {len(self._rows)} findings to {path}", "ok")

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for chip in self.chips.values():
            chip.set_theme(theme)
        self.detail_meta.set_theme(theme)
