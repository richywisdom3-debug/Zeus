"""ASSESS workspace: enumeration and planning with explicit tiering."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QSpinBox, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import Chip, MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace
from .gating import gated

TIER_TONE = {"T0": "neutral", "T1": "info", "T2": "warn", "T3": "warn",
             "T4": "danger", "T5": "danger"}


class AssessWorkspace(Workspace):
    key = "assess"
    label = "ASSESS"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        controls = Panel("Enumeration", self.theme, caption="native scan + planner")
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        self.target = QLineEdit()
        self.target.setPlaceholderText("host or URL inside the authorised scope")
        self.timeout = QSpinBox()
        self.timeout.setRange(1, 10)
        self.timeout.setValue(1)
        self.timeout.setSuffix(" s")
        self.scan_button = QPushButton("SCAN & PLAN")
        self.scan_button.setProperty("role", "primary")
        self.tools = QComboBox()
        self.tools.addItems(["TCP connect (+ nmap if installed)"])
        self.tools.setEnabled(False)
        grid.addWidget(MicroLabel("TARGET"), 0, 0)
        grid.addWidget(self.target, 0, 1, 1, 3)
        grid.addWidget(MicroLabel("TIMEOUT"), 1, 0)
        grid.addWidget(self.timeout, 1, 1)
        grid.addWidget(MicroLabel("SCANNER"), 1, 2)
        grid.addWidget(self.tools, 1, 3)
        grid.addWidget(self.scan_button, 0, 4)
        controls.add_layout(grid)
        chips = QHBoxLayout()
        chips.setSpacing(SPACE["xs"])
        self.scope_chip = Chip("SCOPE UNKNOWN", self.theme, "warn")
        self.result_chip = Chip("NO SCAN", self.theme, "neutral")
        chips.addWidget(self.scope_chip)
        chips.addWidget(self.result_chip)
        chips.addStretch(1)
        controls.add_layout(chips)
        root.addWidget(controls)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        services_panel = Panel("Services", self.theme, caption="observed")
        self.services = QTableWidget(0, 3, services_panel.body)
        self.services.setHorizontalHeaderLabels(["PORT", "SERVICE", "PRODUCT"])
        self.services.verticalHeader().setVisible(False)
        self.services.setShowGrid(False)
        self.services.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.services.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.services.verticalHeader().setDefaultSectionSize(21)
        self.services.setColumnWidth(0, 68)
        self.services.setColumnWidth(1, 110)
        self.services.horizontalHeader().setStretchLastSection(True)
        services_panel.add(self.services, 1)
        splitter.addWidget(services_panel)

        plan_panel = Panel("Planned actions", self.theme, caption="tier per action")
        self.plan = QTableWidget(0, 4, plan_panel.body)
        self.plan.setHorizontalHeaderLabels(["TIER", "ACTION", "PORT", "MITRE"])
        self.plan.verticalHeader().setVisible(False)
        self.plan.setShowGrid(False)
        self.plan.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.plan.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.plan.verticalHeader().setDefaultSectionSize(21)
        self.plan.setColumnWidth(0, 58)
        self.plan.setColumnWidth(1, 240)
        self.plan.setColumnWidth(2, 60)
        self.plan.horizontalHeader().setStretchLastSection(True)
        self.plan.itemSelectionChanged.connect(self._task_selected)
        plan_panel.add(self.plan, 1)
        splitter.addWidget(plan_panel)
        splitter.setSizes([340, 620])
        root.addWidget(splitter, 1)

        log_panel = Panel("Output", self.theme, caption="scanner")
        self.log = LogView(self.theme, max_blocks=1500, wrap=True)
        log_panel.add(self.log, 1)
        root.addWidget(log_panel, 1)

        self._tasks: list = []
        self.scan_button.clicked.connect(self._scan)
        self.ctx.project_changed.connect(lambda _p: self.refresh())

    def refresh(self) -> None:
        project = self.ctx.project()
        allow = project.get("allow", [])
        mode = project.get("scope_mode", "allowlist")
        if mode != "allowlist":
            self.scope_chip.set_text("ALLOWLIST REQUIRED", "danger")
        elif allow:
            self.scope_chip.set_text(f"{len(allow)} IN SCOPE", "ok")
        else:
            self.scope_chip.set_text("ALLOWLIST EMPTY", "warn")

    def _scan(self) -> None:
        raw = self.target.text().strip()
        if not raw:
            self.notify("Enter a target", "warn")
            return
        self.scan_button.setEnabled(False)
        self.log.clear_log()
        self.result_chip.set_text("SCANNING", "warn")
        timeout = float(self.timeout.value())
        engine = self.ctx.engine

        def work():
            result = engine.scan(raw, timeout=timeout)
            tasks = engine.plan(result.target, result.findings)
            return result, tasks, engine.render_plan(result.target, tasks)

        def done(payload) -> None:
            self.scan_button.setEnabled(True)
            result, tasks, plan_text = payload
            self._tasks = tasks
            self.result_chip.set_text(
                f"{len(result.ports)} OPEN · {len(tasks)} ACTIONS", "ok")
            self.services.setRowCount(len(result.findings))
            for row, finding in enumerate(result.findings):
                cells = [str(finding.get("port", "")), finding.get("service", "unknown"),
                         " ".join(part for part in (finding.get("product", ""),
                                                    finding.get("version", "")) if part)]
                for column, text in enumerate(cells):
                    item = QTableWidgetItem(text)
                    if column == 1:
                        item.setForeground(QColor(self.theme.palette.primary))
                    self.services.setItem(row, column, item)
            self.plan.setRowCount(len(tasks))
            for row, task in enumerate(tasks):
                tier = engine.task_tier(task)
                tier_item = QTableWidgetItem(tier)
                tier_item.setForeground(QColor(
                    self.theme.palette.danger if tier in ("T4", "T5")
                    else self.theme.palette.amber if tier in ("T2", "T3")
                    else self.theme.palette.info))
                self.plan.setItem(row, 0, tier_item)
                self.plan.setItem(row, 1, QTableWidgetItem(getattr(task, "name", "")))
                self.plan.setItem(row, 2, QTableWidgetItem(str(getattr(task, "port", ""))))
                self.plan.setItem(row, 3, QTableWidgetItem(getattr(task, "mitre", "")))
            self.log.append_line(result.output, "ok")
            for line in plan_text.splitlines():
                self.log.append_line(line, "dim")
            self.notify(f"Scan complete: {len(result.ports)} open ports, "
                        f"{len(tasks)} planned actions", "ok")
            self.ctx.play("complete")

        def failed(message: str) -> None:
            self.scan_button.setEnabled(True)
            self.result_chip.set_text("FAILED", "danger")
            self.log.append_line(message, "danger")

        gated(self.ctx, self,
              action=f"TCP connect scan of {raw} and planner expansion",
              tier="T1", target=raw, category="assessment",
              reason="Enumeration sends packets to the target and must be authorised.",
              evidence=f"Timeout {timeout}s per port; ports 1-1024 plus known services",
              work=work, on_done=done, on_error=failed)

    def _task_selected(self) -> None:
        rows = self.plan.selectionModel().selectedRows() if self.plan.selectionModel() else []
        if not rows or rows[0].row() >= len(self._tasks):
            return
        task = self._tasks[rows[0].row()]
        argv = " ".join(str(part) for part in getattr(task, "argv", []) or [])
        self.log.append_line(f"[selected] {getattr(task, 'name', '')}", "accent")
        self.log.append_line(f"argv: {argv or '(no external command)'}", "dim")
        self.log.append_line(f"rationale: {getattr(task, 'rationale', '')}", "dim")

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.scope_chip.set_theme(theme)
        self.result_chip.set_theme(theme)
        self.log.set_theme(theme)
