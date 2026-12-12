"""APPROVALS workspace: the full decision queue and its history."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLabel,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..constants import TIER_ORDER
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.dialogs import ask, show_details
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace

STATE_COLOUR = {"APPROVED": "primary", "REJECTED": "danger", "BLOCKED": "danger",
                "PENDING": "amber", "CANCELLED": "muted", "EXPIRED": "muted"}


class ApprovalsWorkspace(Workspace):
    key = "approvals"
    label = "APPROVALS"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        posture = Panel("Posture", self.theme, caption="automatic approval")
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        self.level = QComboBox()
        self.level.addItems(["OFF", "SESSION", "PROJECT", "PERMANENT"])
        self.tier_checks: dict[str, QCheckBox] = {}
        tier_row = QHBoxLayout()
        tier_row.setSpacing(SPACE["sm"])
        for tier in TIER_ORDER:
            box = QCheckBox(tier)
            box.setToolTip("T4 and T5 require a one-time confirmation and are never "
                           "auto-approved without it")
            self.tier_checks[tier] = box
            tier_row.addWidget(box)
        tier_row.addStretch(1)
        self.arm = QPushButton("APPLY")
        self.arm.setProperty("role", "primary")
        self.kill = QPushButton("KILL SWITCH")
        self.kill.setProperty("role", "danger")
        grid.addWidget(MicroLabel("LEVEL"), 0, 0)
        grid.addWidget(self.level, 0, 1)
        grid.addWidget(MicroLabel("TIERS"), 1, 0)
        grid.addLayout(tier_row, 1, 1)
        posture.add_layout(grid)
        actions = QHBoxLayout()
        self.posture_note = QLabel("Automatic approval applies only to the selected "
                                   "tiers and to UNLISTED targets.")
        self.posture_note.setWordWrap(True)
        self.posture_note.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        actions.addWidget(self.posture_note, 1)
        actions.addWidget(self.kill)
        actions.addWidget(self.arm)
        posture.add_layout(actions)
        root.addWidget(posture)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        pending_panel = Panel("Pending", self.theme, caption="awaiting decision")
        self.pending_table = self._table(["TIER", "ACTION", "TARGET", "CLASS", "RAISED"])
        pending_panel.add(self.pending_table, 1)
        pending_actions = QHBoxLayout()
        pending_actions.setSpacing(SPACE["xs"])
        self.details_button = QPushButton("DETAILS")
        self.details_button.setProperty("role", "ghost")
        self.reject_button = QPushButton("REJECT")
        self.reject_button.setProperty("role", "danger")
        self.approve_button = QPushButton("APPROVE")
        self.approve_button.setProperty("role", "primary")
        pending_actions.addStretch(1)
        pending_actions.addWidget(self.details_button)
        pending_actions.addWidget(self.reject_button)
        pending_actions.addWidget(self.approve_button)
        pending_panel.add_layout(pending_actions)
        splitter.addWidget(pending_panel)

        history_panel = Panel("History", self.theme, caption="decided requests")
        self.history_table = self._table(["DECIDED", "TIER", "ACTION", "STATUS", "REVIEWER"])
        history_panel.add(self.history_table, 1)
        splitter.addWidget(history_panel)

        audit_panel = Panel("Audit trail", self.theme, caption="append-only")
        self.audit_view = LogView(self.theme, max_blocks=2000, wrap=True,
                                  timestamp=False)
        audit_panel.add(self.audit_view, 1)
        splitter.addWidget(audit_panel)
        splitter.setSizes([220, 220, 180])
        root.addWidget(splitter, 1)

        self._pending_ids: list[str] = []
        self._history_ids: list[str] = []
        self.arm.clicked.connect(self._apply)
        self.kill.clicked.connect(self._kill)
        self.approve_button.clicked.connect(self._approve)
        self.reject_button.clicked.connect(self._reject)
        self.details_button.clicked.connect(self._details)
        self.ctx.approvals_changed.connect(self.refresh)

    def _table(self, headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.verticalHeader().setDefaultSectionSize(22)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def refresh(self) -> None:
        state = self.ctx.approvals.auto_state()
        self.level.setCurrentText(state.get("level", "OFF"))
        for tier, box in self.tier_checks.items():
            box.setChecked(tier in state.get("tiers", []))
        pending = self.ctx.approvals.pending()
        self._pending_ids = [request.id for request in pending]
        self.pending_table.setRowCount(len(pending))
        for row, request in enumerate(pending):
            self._fill(self.pending_table, row, [
                (request.tier, "amber" if request.tier in ("T2", "T3") else "danger"),
                (request.action[:90], "text"),
                (request.target, "dim"),
                (request.classification, "dim"),
                (request.ts.replace("T", " ")[:19], "muted"),
            ])
        history = self.ctx.approvals.history(limit=200)
        self._history_ids = [request.id for request in history]
        self.history_table.setRowCount(len(history))
        for row, request in enumerate(history):
            self._fill(self.history_table, row, [
                (request.decided.replace("T", " ")[:19] if request.decided else "—", "muted"),
                (request.tier, "dim"),
                (request.action[:90], "text"),
                (request.status, STATE_COLOUR.get(request.status, "text")),
                (request.reviewer or "—", "dim"),
            ])
        self._load_audit()
        self.approve_button.setEnabled(bool(pending))
        self.reject_button.setEnabled(bool(pending))
        self.details_button.setEnabled(bool(pending))

    def _fill(self, table: QTableWidget, row: int, cells) -> None:
        palette = self.theme.palette
        colour_map = {"amber": palette.amber, "danger": palette.danger,
                      "primary": palette.primary, "dim": palette.text_dim,
                      "muted": palette.muted, "text": palette.text}
        for column, (text, tone) in enumerate(cells):
            item = QTableWidgetItem(str(text))
            item.setForeground(QColor(colour_map.get(tone, palette.text)))
            table.setItem(row, column, item)

    def _load_audit(self) -> None:
        rows = self.ctx.db.query(
            "SELECT actor,event,detail,ts FROM audit ORDER BY id DESC LIMIT 80")
        self.audit_view.clear_log()
        for row in reversed(rows):
            self.audit_view.append_line(
                f"{row['ts'][:19]}  {row['actor']:<10} {row['event']}  "
                f"{str(row['detail'])[:160]}", "dim", timestamp=False)

    def _selected(self, table: QTableWidget, ids: list[str]) -> str:
        rows = table.selectionModel().selectedRows() if table.selectionModel() else []
        if not rows:
            return ""
        index = rows[0].row()
        return ids[index] if index < len(ids) else ""

    def _approve(self) -> None:
        approval_id = self._selected(self.pending_table, self._pending_ids)
        if not approval_id:
            self.notify("Select a pending request", "warn")
            return
        try:
            self.ctx.approvals.approve(approval_id, comments="approved in queue")
        except Exception as exc:
            self.notify(f"Approval failed: {exc}", "danger")
            return
        self.ctx.play("approve")
        self.ctx.approvals_changed.emit()
        self.refresh()

    def _reject(self) -> None:
        approval_id = self._selected(self.pending_table, self._pending_ids)
        if not approval_id:
            self.notify("Select a pending request", "warn")
            return
        try:
            self.ctx.approvals.reject(approval_id, comments="rejected in queue")
        except Exception as exc:
            self.notify(f"Rejection failed: {exc}", "danger")
            return
        self.ctx.play("reject")
        self.ctx.approvals_changed.emit()
        self.refresh()

    def _details(self) -> None:
        approval_id = self._selected(self.pending_table, self._pending_ids)
        if not approval_id:
            approval_id = self._selected(self.history_table, self._history_ids)
        request = self.ctx.approvals.get(approval_id) if approval_id else None
        if not request:
            return
        show_details(self, self.theme, f"Approval {request.status}", (
            f"ID           {request.id}\nRAISED       {request.ts}\n"
            f"REQUESTER    {request.requester}\nCATEGORY     {request.category}\n"
            f"TIER         {request.tier}\nCLASS        {request.classification}\n"
            f"TARGET       {request.target}\nSCOPE        {request.scope}\n\n"
            f"ACTION\n{request.action}\n\nREASON\n{request.reason}\n\n"
            f"EVIDENCE\n{request.evidence}\n\nROLLBACK\n{request.rollback}\n\n"
            f"DECISION     {request.decision or 'pending'}\n"
            f"REVIEWER     {request.reviewer or '—'}\n"
            f"COMMENTS     {request.comments or '—'}"))

    def _apply(self) -> None:
        level = self.level.currentText()
        tiers = [tier for tier, box in self.tier_checks.items() if box.isChecked()]
        dangerous = any(tier in ("T4", "T5") for tier in tiers)
        if dangerous and not self.confirm(
                "Confirm dangerous auto-approval",
                "Including T4 or T5 in automatic approval removes the operator from the "
                "loop for the most consequential actions. This is recorded in the audit "
                "log and can be reversed with the kill switch.",
                "I UNDERSTAND", tone="danger"):
            return
        try:
            self.ctx.approvals.arm_auto(level, tiers, ["UNLISTED"],
                                        project_id=self.ctx.project_id,
                                        dangerous_confirmed=dangerous)
        except Exception as exc:
            self.notify(f"Could not apply: {exc}", "danger")
            return
        self.notify(f"Auto-approval {level} for {', '.join(tiers) or 'no tiers'}", "warn")
        self.ctx.play("alert")
        self.refresh()

    def _kill(self) -> None:
        self.ctx.approvals.kill_switch()
        for request in self.ctx.approvals.pending():
            try:
                self.ctx.approvals.cancel(request.id, "kill switch")
            except Exception:
                pass
        self.notify("Kill switch engaged: automatic approval disabled", "danger")
        self.ctx.play("critical")
        self.ctx.approvals_changed.emit()
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.audit_view.set_theme(theme)
