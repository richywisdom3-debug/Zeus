"""APPROVALS workspace: the full decision queue and its history."""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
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

# Execution transitions worth a tone. The operator needs to know when a request
# lands on the gate and when the engine finishes (or fails); plain polling does not.
EXECUTION_TONES = {"completed": "complete", "failed": "error", "error": "error",
                   "blocked": "error", "stopped": "reject"}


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
        self.pending_table = self._table(["TIER", "ACTION", "TARGET", "CLASS", "RAISED",
                                          "EXECUTION"])
        pending_panel.add(self.pending_table, 1)
        pending_actions = QHBoxLayout()
        pending_actions.setSpacing(SPACE["xs"])
        self.execution_note = QLabel("No decision yet.")
        self.execution_note.setWordWrap(True)
        self.execution_note.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        self.details_button = QPushButton("DETAILS")
        self.details_button.setProperty("role", "ghost")
        self.reject_button = QPushButton("REJECT")
        self.reject_button.setProperty("role", "danger")
        self.approve_button = QPushButton("APPROVE")
        self.approve_button.setProperty("role", "primary")
        pending_actions.addWidget(self.execution_note, 1)
        pending_actions.addWidget(self.details_button)
        pending_actions.addWidget(self.reject_button)
        pending_actions.addWidget(self.approve_button)
        pending_panel.add_layout(pending_actions)
        splitter.addWidget(pending_panel)

        history_panel = Panel("History", self.theme, caption="decided requests")
        self.history_table = self._table(["DECIDED", "TIER", "ACTION", "STATUS", "REVIEWER",
                                          "EXECUTION"])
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
        # Execution continues after the decision; poll so the gate shows the
        # engine's live progress instead of a frozen "approved".
        self.status_timer = QTimer(self)
        self.status_timer.setInterval(1500)
        self.status_timer.timeout.connect(self._refresh_execution)
        self.status_timer.start()

    # ---- execution feedback ---------------------------------------------
    @staticmethod
    def _execution_text(request) -> tuple[str, str]:
        """What the engine did with this decision, and the tone to draw it in."""
        status = (getattr(request, "execution_status", "") or "").strip().lower()
        detail = (getattr(request, "execution_detail", "") or "").strip()
        if not status:
            return ("—" if getattr(request, "campaign_id", "") else "no engine action",
                    "muted")
        tone = {"completed": "primary", "failed": "danger", "error": "danger",
                "blocked": "danger", "running": "amber", "queued": "amber",
                "awaiting_approval": "dim", "stopped": "muted",
                "paused": "amber"}.get(status, "text")
        label = status.replace("_", " ").upper()
        return (f"{label} · {detail[:48]}" if detail else label, tone)

    def _refresh_execution(self) -> None:
        """Update only the execution column without disturbing the selection.

        Only pending rows and the most recent history are polled, and rows that
        have already finished are skipped: polling 200 decided requests every
        tick would turn a status display into a database load.
        """
        if not hasattr(self, "_tracks"):
            self._tracks: dict[str, str] = {}
        settled = ("completed", "failed", "error", "stopped", "blocked")
        targets = ((self.pending_table, self._pending_ids),
                   (self.history_table, self._history_ids[:30]))
        for table, ids in targets:
            for row, approval_id in enumerate(ids):
                if self._tracks.get(approval_id, "") in settled:
                    continue
                request = self.ctx.approvals.get(approval_id)
                if request is None or table.columnCount() < 1:
                    continue
                text, tone = self._execution_text(request)
                self._set_cell(table, row, table.columnCount() - 1, text, tone)
                self._track_execution(request)

    def _track_execution(self, request) -> None:
        """Sound only on a real transition, never on every poll."""
        if not hasattr(self, "_tracks"):
            self._tracks = {}
        status = (getattr(request, "execution_status", "") or "").lower()
        previous = self._tracks.get(request.id)
        self._tracks[request.id] = status
        if previous is None or previous == status or not status:
            return
        tone = EXECUTION_TONES.get(status)
        if tone:
            self.ctx.play(tone)
        detail = (getattr(request, "execution_detail", "") or "").strip()
        if status in ("completed", "failed", "error"):
            self.execution_note.setText(
                f"{request.id} · {status.upper()}" + (f" · {detail}" if detail else ""))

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
        known = set(getattr(self, "_seen_pending", set()))
        self._pending_ids = [request.id for request in pending]
        # A new request means the engine is waiting on a human: say so audibly.
        fresh = [request.id for request in pending if request.id not in known]
        if fresh and known:
            self.ctx.play("request")
            newest = next(r for r in pending if r.id == fresh[0])
            self.execution_note.setText(
                f"{len(fresh)} new request(s) · {newest.tier} {newest.action[:60]}")
        self._seen_pending = set(self._pending_ids)
        self._tracks = dict(getattr(self, "_tracks", {}))
        self.pending_table.setRowCount(len(pending))
        for row, request in enumerate(pending):
            exec_text, exec_tone = self._execution_text(request)
            self._fill(self.pending_table, row, [
                (request.tier, "amber" if request.tier in ("T2", "T3") else "danger"),
                (request.action[:90], "text"),
                (request.target, "dim"),
                (request.classification, "dim"),
                (request.ts.replace("T", " ")[:19], "muted"),
                (exec_text, exec_tone),
            ])
        history = self.ctx.approvals.history(limit=200)
        self._history_ids = [request.id for request in history]
        self.history_table.setRowCount(len(history))
        for row, request in enumerate(history):
            exec_text, exec_tone = self._execution_text(request)
            self._fill(self.history_table, row, [
                (request.decided.replace("T", " ")[:19] if request.decided else "—", "muted"),
                (request.tier, "dim"),
                (request.action[:90], "text"),
                (request.status, STATE_COLOUR.get(request.status, "text")),
                (request.reviewer or "—", "dim"),
                (exec_text, exec_tone),
            ])
        self._load_audit()
        self.approve_button.setEnabled(bool(pending))
        self.reject_button.setEnabled(bool(pending))
        self.details_button.setEnabled(bool(pending))

    def _fill(self, table: QTableWidget, row: int, cells) -> None:
        for column, (text, tone) in enumerate(cells):
            self._set_cell(table, row, column, text, tone)

    def _set_cell(self, table: QTableWidget, row: int, column: int, text, tone: str) -> None:
        palette = self.theme.palette
        colour_map = {"amber": palette.amber, "danger": palette.danger,
                      "primary": palette.primary, "dim": palette.text_dim,
                      "muted": palette.muted, "text": palette.text}
        item = table.item(row, column)
        if item is None:
            item = QTableWidgetItem(str(text))
            table.setItem(row, column, item)
        else:
            item.setText(str(text))
        item.setForeground(QColor(colour_map.get(tone, palette.text)))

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
            decided = self.ctx.approvals.approve(approval_id, comments="approved in queue")
        except Exception as exc:
            self.notify(f"Approval failed: {exc}", "danger")
            return
        self.ctx.play("approve")
        self._report_handoff(decided)
        self.ctx.approvals_changed.emit()
        self.refresh()

    def _report_handoff(self, request) -> None:
        """Say plainly whether the approved work reached the engine."""
        execution = (getattr(request, "execution_status", "") or "").lower()
        detail = (getattr(request, "execution_detail", "") or "").strip()
        campaign = getattr(request, "campaign_id", "") or ""
        if execution in ("error", "failed"):
            message = f"HANDOFF FAILED · {detail or 'the engine did not accept this approval'}"
            self.notify(message, "danger")
            self.execution_note.setText(message)
            return
        if not campaign:
            message = ("Approved — this request has no campaign attached, so nothing "
                       "was executed.")
            self.notify(message, "warn")
            self.execution_note.setText(message)
            return
        if execution:
            message = f"Approved — {campaign} {execution.replace('_', ' ')}"
            if detail:
                message += f" · {detail}"
        else:
            message = f"Approved — {campaign} handed to the engine"
        self.notify(message, "ok")
        self.execution_note.setText(message)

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
            f"COMMENTS     {request.comments or '—'}\n\n"
            f"CAMPAIGN     {request.campaign_id or '—'}\n"
            f"EXECUTION    {request.execution_status or 'not started'}\n"
            f"DETAIL       {request.execution_detail or '—'}"))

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
