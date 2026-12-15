"""TASKS workspace: operator task queue, agent registry and broadcasts."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.dialogs import prompt
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from .base import Workspace
from .gating import gated

STATUSES = ("queued", "active", "blocked", "complete", "cancelled")


class TasksWorkspace(Workspace):
    key = "tasks"
    label = "TASKS"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        bar = QHBoxLayout()
        bar.setSpacing(SPACE["sm"])
        self.new_task = QLineEdit()
        self.new_task.setPlaceholderText("New queued task for this engagement")
        self.agent = QComboBox()
        self.agent.setEditable(True)
        self.add = QPushButton("QUEUE")
        self.add.setProperty("role", "primary")
        bar.addWidget(self.new_task, 1)
        bar.addWidget(self.agent)
        bar.addWidget(self.add)
        self.agent_action = QLineEdit()
        self.agent_action.setPlaceholderText("agent action (status)")
        self.agent_action.setFixedWidth(170)
        self.run_agent = QPushButton("RUN AGENT")
        bar.addWidget(self.agent_action)
        bar.addWidget(self.run_agent)
        root.addLayout(bar)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)

        queue_panel = Panel("Queue", self.theme, caption="persisted tasks")
        self.table = QTableWidget(0, 4, queue_panel.body)
        self.table.setHorizontalHeaderLabels(["TASK", "STATUS", "OWNER", "UPDATED"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.setColumnWidth(0, 300)
        self.table.setColumnWidth(1, 90)
        self.table.setColumnWidth(2, 110)
        self.table.horizontalHeader().setStretchLastSection(True)
        queue_panel.add(self.table, 1)
        actions = QHBoxLayout()
        actions.setSpacing(SPACE["xs"])
        self.start = QPushButton("MARK ACTIVE")
        self.complete = QPushButton("COMPLETE")
        self.complete.setProperty("role", "primary")
        self.cancel = QPushButton("CANCEL")
        self.cancel.setProperty("role", "danger")
        actions.addStretch(1)
        actions.addWidget(self.start)
        actions.addWidget(self.cancel)
        actions.addWidget(self.complete)
        queue_panel.add_layout(actions)
        splitter.addWidget(queue_panel)

        side = Panel("Agents", self.theme, caption="registry")
        self.agents = QTableWidget(0, 3, side.body)
        self.agents.setHorizontalHeaderLabels(["ROLE", "STATUS", "PERMISSIONS"])
        self.agents.verticalHeader().setVisible(False)
        self.agents.setShowGrid(False)
        self.agents.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.agents.verticalHeader().setDefaultSectionSize(21)
        self.agents.setColumnWidth(0, 120)
        self.agents.setColumnWidth(1, 80)
        self.agents.horizontalHeader().setStretchLastSection(True)
        side.add(self.agents, 1)
        splitter.addWidget(side)
        splitter.setSizes([700, 340])
        root.addWidget(splitter, 1)

        feed = Panel("Broadcasts", self.theme, caption="operator noticeboard")
        self.feed = LogView(self.theme, max_blocks=600, wrap=True, timestamp=True)
        feed.add(self.feed, 1)
        post_row = QHBoxLayout()
        post_row.setSpacing(SPACE["xs"])
        self.notice = QLineEdit()
        self.notice.setPlaceholderText("Post a notice to the engagement log")
        self.post = QPushButton("POST")
        self.post.setProperty("role", "ghost")
        post_row.addWidget(self.notice, 1)
        post_row.addWidget(self.post)
        feed.add_layout(post_row)
        root.addWidget(feed, 1)

        self._rows: list[dict] = []
        self.add.clicked.connect(self._add)
        self.run_agent.clicked.connect(self._run_agent)
        self.start.clicked.connect(lambda: self._set_status("active"))
        self.complete.clicked.connect(lambda: self._set_status("complete"))
        self.cancel.clicked.connect(lambda: self._set_status("cancelled"))
        self.post.clicked.connect(self._post)
        self.notice.returnPressed.connect(self._post)

    def refresh(self) -> None:
        rows = self.ctx.db.tasks()
        self._rows = [row for row in rows
                      if not row.get("project_id")
                      or row["project_id"] == self.ctx.project_id]
        palette = self.theme.palette
        colours = {"queued": palette.muted, "active": palette.primary,
                   "blocked": palette.amber, "complete": palette.primary_bright,
                   "cancelled": palette.danger}
        self.table.setRowCount(len(self._rows))
        for row, task in enumerate(self._rows):
            cells = [(task.get("title", ""), palette.text),
                     (str(task.get("status", "")).upper(),
                      colours.get(task.get("status", ""), palette.text_dim)),
                     (task.get("agent", ""), palette.text_dim),
                     (str(task.get("updated", ""))[:19].replace("T", " "), palette.muted)]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(str(text))
                item.setForeground(QColor(colour))
                self.table.setItem(row, column, item)
        agents = self.ctx.db.agents()
        self.agents.setRowCount(len(agents))
        for row, agent in enumerate(agents):
            cells = [(agent.get("name", ""), palette.text),
                     (agent.get("status", ""), palette.primary),
                     (agent.get("permissions", ""), palette.text_dim)]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(str(text))
                item.setForeground(QColor(colour))
                self.agents.setItem(row, column, item)
        manager = getattr(self.ctx, "specialized", None)
        names = list(manager.names()) if manager is not None else []
        if not names:
            names = [agent.get("name", "") for agent in agents if agent.get("name")]
        if "operator" not in names:
            names.append("operator")
        current = self.agent.currentText().strip()
        self.agent.clear()
        self.agent.addItems(names)
        if current and current in names:
            self.agent.setCurrentText(current)
        else:
            self.agent.setCurrentIndex(0)
        self._load_feed()

    def _load_feed(self) -> None:
        rows = self.ctx.db.query(
            "SELECT title,body,severity,ts FROM broadcasts ORDER BY id DESC LIMIT 40")
        self.feed.clear_log()
        for row in reversed(rows):
            tone = {"critical": "danger", "warning": "warn", "warn": "warn",
                    "success": "ok"}.get(row["severity"], "info")
            self.feed.append_line(f"{row['title']}: {row['body']}", tone)

    def _add(self) -> None:
        title = self.new_task.text().strip()
        if not title:
            return
        self.ctx.db.add_task(title, project_id=self.ctx.project_id,
                             agent=self.agent.currentText() or "operator")
        self.new_task.clear()
        self.notify("Task queued", "ok")
        self.refresh()

    def _run_agent(self) -> None:
        manager = getattr(self.ctx, "specialized", None)
        if manager is None:
            self.notify("Specialized agent registry is unavailable", "danger")
            return
        name = self.agent.currentText().strip() or "operator"
        action = self.agent_action.text().strip() or "status"
        agent = manager.get(name)
        if agent is None:
            self.notify(f"Unknown specialized agent: {name}", "warn")
            return
        if not agent.handles(action):
            self.notify(f"{agent.name} has no action {action}", "warn")
            return
        self.run_agent.setEnabled(False)

        def work() -> dict:
            envelope = manager.dispatch(agent.key, action, {}, approved=True)
            manager.mark_run(envelope)
            return envelope

        def done(envelope: dict) -> None:
            self.run_agent.setEnabled(True)
            tone = "ok" if envelope.get("ok") else "danger"
            detail = ("ok" if envelope.get("ok")
                      else envelope.get("error") or envelope.get("approval", ""))
            self.notify(
                f"{envelope.get('name') or agent.name} {action}: {detail} "
                f"({envelope.get('elapsed_ms', 0)} ms)", tone)
            self.refresh()

        def failed(message: str) -> None:
            self.run_agent.setEnabled(True)
            self.notify(message, "danger")

        title = self.new_task.text().strip() or action
        if agent.needs_approval(action):
            gated(self.ctx, self, action=f"Run {agent.name} action {action}",
                  tier="T1", category="agent",
                  reason=f"{agent.name} action {action} runs on the host or network.",
                  evidence=f"Task: {title}", work=work, on_done=done,
                  on_error=failed)
        else:
            run_async(self, work, done, failed, name="zeus-agent-run")

    def _set_status(self, status: str) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self._rows):
            self.notify("Select a task", "warn")
            return
        task = self._rows[rows[0].row()]
        self.ctx.db.update_task(task["id"], status)
        self.ctx.db.audit("operator", "task.status", {"id": task["id"], "status": status})
        self.notify(f"{task['title'][:40]} → {status}", "ok")
        self.refresh()

    def _post(self) -> None:
        text = self.notice.text().strip()
        if not text:
            return
        self.ctx.db.broadcast(text, f"posted by {self.ctx.operator()}", "info", "general")
        self.notice.clear()
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.feed.set_theme(theme)
