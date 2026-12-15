"""REPORTS workspace: generate deliverables and run their approval workflow."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl, Qt
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..constants import REPORT_STATES, REPORT_TYPES, data_dir
from ..reporting import collect, generate
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from ..widgets.dialogs import prompt
from ..widgets.tasks import run_async
from .base import Workspace

STATUS_COLOUR = {"DRAFT": "muted", "IN REVIEW": "amber", "APPROVED": "primary",
                 "PUBLISHED": "primary_bright", "REJECTED": "danger",
                 "ARCHIVED": "dim"}


class ReportsWorkspace(Workspace):
    key = "reports"
    label = "REPORTS"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        builder = Panel("New report", self.theme, caption="built from recorded state")
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        self.title = QLineEdit()
        self.title.setPlaceholderText("Report title")
        self.kind = QComboBox()
        self.kind.addItems(list(REPORT_TYPES))
        self.fmt = QComboBox()
        self.fmt.addItems(["pdf", "html", "md", "csv", "json"])
        self.subtitle = QLineEdit()
        self.subtitle.setPlaceholderText("Subtitle (optional)")
        self.generate_button = QPushButton("GENERATE")
        self.generate_button.setProperty("role", "primary")
        grid.addWidget(MicroLabel("TITLE"), 0, 0)
        grid.addWidget(self.title, 0, 1, 1, 3)
        grid.addWidget(MicroLabel("TYPE"), 1, 0)
        grid.addWidget(self.kind, 1, 1)
        grid.addWidget(MicroLabel("FORMAT"), 1, 2)
        grid.addWidget(self.fmt, 1, 3)
        grid.addWidget(MicroLabel("SUBTITLE"), 2, 0)
        grid.addWidget(self.subtitle, 2, 1, 1, 2)
        grid.addWidget(self.generate_button, 2, 3)
        builder.add_layout(grid)
        self.coverage = QLabel("")
        self.coverage.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        builder.add(self.coverage)
        root.addWidget(builder)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        splitter.setHandleWidth(6)

        registry = Panel("Registry", self.theme, caption="versioned deliverables")
        self.table = QTableWidget(0, 5, registry.body)
        self.table.setHorizontalHeaderLabels(["TITLE", "TYPE", "STATUS", "VERSION",
                                              "UPDATED"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.setColumnWidth(0, 260)
        self.table.setColumnWidth(1, 170)
        self.table.setColumnWidth(2, 100)
        self.table.setColumnWidth(3, 64)
        self.table.horizontalHeader().setStretchLastSection(True)
        registry.add(self.table, 1)
        actions = QHBoxLayout()
        actions.setSpacing(SPACE["xs"])
        self.open_button = QPushButton("OPEN FILE")
        self.open_button.setProperty("role", "ghost")
        self.review_button = QPushButton("SEND TO REVIEW")
        self.review_button.setProperty("role", "ghost")
        self.approve_button = QPushButton("APPROVE")
        self.approve_button.setProperty("role", "primary")
        self.publish_button = QPushButton("PUBLISH")
        self.publish_button.setProperty("role", "primary")
        self.reject_button = QPushButton("REJECT")
        self.reject_button.setProperty("role", "danger")
        actions.addWidget(self.open_button)
        actions.addStretch(1)
        actions.addWidget(self.review_button)
        actions.addWidget(self.reject_button)
        actions.addWidget(self.approve_button)
        actions.addWidget(self.publish_button)
        registry.add_layout(actions)
        splitter.addWidget(registry)

        preview = Panel("Preview", self.theme, caption="counts and location")
        self.preview = LogView(self.theme, max_blocks=800, wrap=True,
                               timestamp=False, read_only=True)
        preview.add(self.preview, 1)
        splitter.addWidget(preview)
        splitter.setSizes([360, 260])
        root.addWidget(splitter, 1)

        self._reports: list[dict] = []
        self.generate_button.clicked.connect(self._generate)
        self.open_button.clicked.connect(self._open)
        self.review_button.clicked.connect(lambda: self._set_status("IN REVIEW"))
        self.approve_button.clicked.connect(lambda: self._set_status("APPROVED"))
        self.publish_button.clicked.connect(lambda: self._set_status("PUBLISHED"))
        self.reject_button.clicked.connect(lambda: self._set_status("REJECTED"))
        self.ctx.findings_changed.connect(self.refresh)

    # ---- data ----
    def refresh(self) -> None:
        findings = self.ctx.findings(limit=500)
        operations = self.ctx.operations(limit=100)
        counts: dict[str, int] = {}
        for finding in findings:
            severity = finding.get("severity", "info")
            counts[severity] = counts.get(severity, 0) + 1
        self.coverage.setText(
            f"{len(findings)} findings · {len(operations)} operations · "
            + " · ".join(f"{severity} {counts.get(severity, 0)}"
                         for severity in ("critical", "high", "medium", "low", "info"))
            + f" · output {Path(data_dir()) / 'reports'}")
        self._reports = [report for report in self.ctx.db.reports()
                         if not report.get("project_id")
                         or report["project_id"] == self.ctx.project_id]
        palette = self.theme.palette
        colours = {"muted": palette.muted, "amber": palette.amber,
                   "primary": palette.primary, "primary_bright": palette.primary_bright,
                   "danger": palette.danger, "dim": palette.text_dim}
        self.table.setRowCount(len(self._reports))
        for row, report in enumerate(self._reports):
            cells = [
                (report.get("title", ""), palette.text),
                (report.get("report_type", ""), palette.text_dim),
                (report.get("status", ""), colours.get(
                    STATUS_COLOUR.get(report.get("status", ""), "dim"), palette.text_dim)),
                (str(report.get("version", 1)), palette.muted),
                (str(report.get("updated", ""))[:19].replace("T", " "), palette.muted),
            ]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(str(text))
                item.setForeground(QColor(colour))
                self.table.setItem(row, column, item)
        if self._reports and not self.table.selectionModel().selectedRows():
            self.table.selectRow(0)

    def _selected(self) -> dict | None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self._reports):
            return None
        return self._reports[rows[0].row()]

    # ---- actions ----
    def _generate(self) -> None:
        title = self.title.text().strip() or f"{self.kind.currentText()} — {self.ctx.project()['name']}"
        fmt = self.fmt.currentText()
        kind = self.kind.currentText()
        subtitle = self.subtitle.text().strip()
        self.generate_button.setEnabled(False)
        self.generate_button.setText("GENERATING…")
        output_dir = Path(data_dir()) / "reports"
        report_id = self.ctx.db.add_report(
            title, kind, self.ctx.operator(), project_id=self.ctx.project_id,
            content={"format": fmt, "subtitle": subtitle})

        def work():
            return generate(self.ctx.db, self.ctx.project_id, fmt, kind, subtitle,
                            output_dir, report_id=report_id)

        def done(path: Path) -> None:
            self.generate_button.setEnabled(True)
            self.generate_button.setText("GENERATE")
            self.ctx.db.set_report_status(report_id, "DRAFT",
                                          reviewer=self.ctx.operator(),
                                          comments=f"generated {path.name}")
            self.preview.clear_log()
            self.preview.append_line(f"GENERATED  {path}", "ok", timestamp=False)
            try:
                size = path.stat().st_size
                self.preview.append_line(f"SIZE       {size:,} bytes", "dim",
                                         timestamp=False)
            except OSError:
                pass
            self.preview.append_line(f"FORMAT     {fmt.upper()}", "dim", timestamp=False)
            self.notify(f"Report generated: {path.name}", "ok")
            self.ctx.play("complete")
            self.refresh()

        def failed(message: str) -> None:
            self.generate_button.setEnabled(True)
            self.generate_button.setText("GENERATE")
            self.notify(f"Generation failed: {message}", "danger")
            self.preview.append_line(f"FAILED {message}", "danger", timestamp=False)

        run_async(self, work, done, failed, name="zeus-report")

    def _open(self) -> None:
        report = self._selected()
        if not report:
            self.notify("Select a report", "warn")
            return
        target = Path(data_dir()) / "reports"
        candidates = sorted(target.glob(f"{report['id']}*")) if target.exists() else []
        if not candidates:
            self.notify("No file on disk for this record; generate it again", "warn")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(candidates[-1])))

    def _set_status(self, status: str) -> None:
        report = self._selected()
        if not report:
            self.notify("Select a report", "warn")
            return
        reviewer = self.ctx.operator()
        if status in ("APPROVED", "PUBLISHED") and report.get("author") == reviewer:
            entered = prompt(
                self, self.theme, "Reviewer",
                "A report author cannot approve their own report. Enter the "
                "reviewer identity:", initial="")
            if entered is None:
                return
            reviewer = entered.strip()
            if not reviewer or reviewer == report.get("author"):
                self.notify("Reviewer must differ from the report author", "warn")
                return
        if status not in REPORT_STATES:
            self.notify(f"Unknown status {status}", "danger")
            return
        try:
            self.ctx.db.set_report_status(report["id"], status, reviewer=reviewer)
        except Exception as exc:
            self.notify(f"Status change refused: {exc}", "danger")
            return
        self.notify(f"{report['title'][:40]} → {status}", "ok")
        self.ctx.play("approve")
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.preview.set_theme(theme)
