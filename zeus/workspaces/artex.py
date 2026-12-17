"""ARTEX workspace: optional bridge to a separate ARTEX engagement engine.

The page is useful without ARTEX and says so plainly: until a URL and token are
stored, it shows an empty state with the exact steps to connect. Once connected
it mirrors ARTEX tasks and findings (labelled ``source: artex``) and offers the
two write actions â€” create an engagement, pause/resume/stop one â€” each of which
goes through the human-gated ``artex.tasks`` capability. Nothing on this page
can approve itself, and a failed call is reported as a failure, never as a
successful engagement.
"""
from __future__ import annotations

import html

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QComboBox, QFormLayout, QHBoxLayout, QLineEdit, QPushButton, QSpinBox,
    QVBoxLayout, QWidget,
)

from ..theme import SPACE
from ..widgets.common import Chip, EmptyState, MicroLabel
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from .base import Workspace

ACTIONS = ("pause", "resume", "stop")
REFRESH_MS = 10000


class ArtexWorkspace(Workspace):
    key = "artex"
    label = "ARTEX"

    # ------------------------------------------------------------------ build
    def build(self) -> None:
        self._tasks: list[dict] = []
        self._busy = False
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        self.connection_panel = Panel("Connection", self.theme,
                                      caption="optional Â· zeus runs without artEx")
        self.connection_chip = Chip("NOT CONNECTED", self.theme, tone="warn")
        self.connection_panel.add_action(self.connection_chip)
        form = QFormLayout()
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("https://artex-host:8787")
        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setPlaceholderText("ARTEX API token (stored in the encrypted vault)")
        form.addRow(MicroLabel("BASE URL"), self.url_edit)
        form.addRow(MicroLabel("TOKEN"), self.token_edit)
        self.connection_panel.add_layout(form)
        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE["xs"])
        self.connect_button = QPushButton("CONNECT")
        self.connect_button.setProperty("role", "primary")
        self.disconnect_button = QPushButton("DISCONNECT")
        self.ping_button = QPushButton("TEST")
        buttons.addWidget(self.connect_button)
        buttons.addWidget(self.disconnect_button)
        buttons.addWidget(self.ping_button)
        buttons.addStretch(1)
        self.connection_panel.add_layout(buttons)
        root.addWidget(self.connection_panel)

        self.tasks_panel = Panel("Engagements", self.theme,
                                 caption="mirrored from artEx")
        self.tasks_empty = EmptyState(
            "graph", "No ARTEX connection",
            "ZEUS is complete on its own. Set an ARTEX base URL and token above "
            "to mirror engagements, findings and reports from a second service.",
            self.theme)
        self.tasks_panel.add(self.tasks_empty)
        self.task_list = QWidget()
        self.task_rows = QVBoxLayout(self.task_list)
        self.task_rows.setContentsMargins(0, 0, 0, 0)
        self.task_rows.setSpacing(SPACE["xs"])
        self.tasks_panel.add(self.task_list)
        self.task_list.hide()

        create_row = QHBoxLayout()
        create_row.setSpacing(SPACE["xs"])
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("in-scope target, e.g. lab.example.test")
        self.goal_edit = QLineEdit()
        self.goal_edit.setPlaceholderText("goal (optional)")
        self.budget_spin = QSpinBox()
        self.budget_spin.setRange(1, 1440)
        self.budget_spin.setValue(10)
        self.budget_spin.setSuffix(" min")
        self.create_button = QPushButton("CREATE")
        create_row.addWidget(self.target_edit, 2)
        create_row.addWidget(self.goal_edit, 3)
        create_row.addWidget(self.budget_spin)
        create_row.addWidget(self.create_button)
        self.tasks_panel.add_layout(create_row)
        root.addWidget(self.tasks_panel, 2)

        self.log_panel = Panel("Bridge log", self.theme, caption="every call is audited")
        self.log = LogView(self.theme, max_blocks=2000, wrap=True, timestamp=True)
        self.log_panel.add(self.log, 1)
        root.addWidget(self.log_panel, 1)

        self.connect_button.clicked.connect(self._connect)
        self.disconnect_button.clicked.connect(self._disconnect)
        self.ping_button.clicked.connect(self._ping)
        self.create_button.clicked.connect(self._create)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self._configured_state()

    # ------------------------------------------------------------- lifecycle
    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        self._configured_state()
        self._tick()

    def _tick(self) -> None:
        if self._configured() and not self._busy:
            self._load_tasks(quiet=True)

    # ---------------------------------------------------------------- helpers
    def _client(self):
        return getattr(self.ctx, "artex", None)

    def _api(self):
        return getattr(self.ctx, "api", None)

    def _configured(self) -> bool:
        client = self._client()
        return bool(client is not None and getattr(client, "configured", False))

    def _configured_state(self) -> None:
        client = self._client()
        has_service = self._configured()
        if client is None:
            self.connection_chip.set_text("NOT CONNECTED", "warn")
            self.url_edit.setText("")
            self.token_edit.setText("")
        else:
            self.connection_chip.set_text(
                "CONNECTED" if has_service else "NOT CONFIGURED",
                "ok" if has_service else "warn")
            self.url_edit.setText(client.base_url)
        self.tasks_empty.setVisible(not has_service)
        self.task_list.setVisible(has_service)
        self.create_button.setEnabled(has_service)
        self.timer.setInterval(REFRESH_MS if has_service else 60000)
        if not self.timer.isActive():
            self.timer.start()
        self._tasks = self._tasks if has_service else []

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for button in (self.create_button, self.ping_button, self.connect_button,
                       self.disconnect_button):
            button.setEnabled(not busy)

    def _log(self, text: str, level: str = "info") -> None:
        self.log.append_line(text, level)

    # ---------------------------------------------------------------- actions
    def _connect(self) -> None:
        url = self.url_edit.text().strip()
        token = self.token_edit.text().strip()
        self.token_edit.clear()
        try:
            client = self.ctx.set_artex(base_url=url, token=token,
                                        verify_tls=bool(self.ctx.config.get("artex.verify_tls", True)))
        except Exception as exc:  # noqa: BLE001 - reported to the operator
            self._log(f"connect failed: {type(exc).__name__}: {exc}", "danger")
            self.notify(f"ARTEX: {exc}", "danger")
            return
        if client is None:
            self._log("ARTEX disabled; ZEUS continues without it", "warn")
            self.notify("ARTEX disconnected; ZEUS runs normally", "warn")
            self._configured_state()
            return
        self._log(f"ARTEX configured at {client.base_url}", "ok")
        self.ctx.notify("ARTEX configured", "ok")
        self._configured_state()
        self._ping()

    def _disconnect(self) -> None:
        try:
            self.ctx.set_artex(base_url="", token="")
        except Exception as exc:  # noqa: BLE001
            self._log(f"disconnect failed: {type(exc).__name__}: {exc}", "danger")
            return
        self._log("ARTEX disabled; stored token deleted", "warn")
        self._configured_state()

    def _ping(self) -> None:
        api = self._api()
        if api is None:
            self._log("the ability boundary is unavailable", "danger")
            return
        self._set_busy(True)
        self.connection_chip.set_text("CHECKING", "neutral")

        def work():
            try:
                return api.call("artex.status", "ping")
            except Exception as exc:  # noqa: BLE001
                return {"_error": f"{type(exc).__name__}: {exc}"}

        def done(result):
            self._set_busy(False)
            if "_error" in result:
                self.connection_chip.set_text("UNREACHABLE", "danger")
                self._log(f"ARTEX unreachable: {result['_error']}", "danger")
                self.notify("ARTEX unreachable", "warn")
                return
            self.connection_chip.set_text("CONNECTED", "ok")
            self._log("ARTEX reachable", "ok")
            self._load_tasks(quiet=True)

        run_async(self, work, done, lambda message: self._failed("ping", message),
                  name="zeus-artex-ping")

    def _load_tasks(self, quiet: bool = False) -> None:
        api = self._api()
        if api is None:
            return
        self._set_busy(True)

        def work():
            try:
                return api.call("artex.read", "list", limit=50)
            except Exception as exc:  # noqa: BLE001
                return {"_error": f"{type(exc).__name__}: {exc}"}

        def done(result):
            self._set_busy(False)
            if isinstance(result, dict) and "_error" in result:
                self.connection_chip.set_text("UNREACHABLE", "danger")
                if not quiet:
                    self._log(f"ARTEX read failed: {result['_error']}", "danger")
                return
            self._render_tasks(result or [])

        run_async(self, work, done, lambda message: self._failed("list", message),
                  name="zeus-artex-list")

    def _render_tasks(self, tasks: list) -> None:
        self._tasks = [task for task in tasks if isinstance(task, dict)]
        while self.task_rows.count():
            item = self.task_rows.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        if not self._tasks:
            self.task_rows.addWidget(MicroLabel("no ARTEX engagements yet"))
            return
        for task in self._tasks:
            row = QWidget()
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.setSpacing(SPACE["xs"])
            label = MicroLabel(
                f"{html.escape(str(task.get('status') or 'unknown')):12} Â· "
                f"{html.escape(str(task.get('target') or 'â€”'))} Â· "
                f"{html.escape(str(task.get('id') or 'â€”'))}")
            layout.addWidget(label, 1)
            picker = QComboBox()
            for action in ACTIONS:
                picker.addItem(action.upper(), action)
            apply_button = QPushButton("APPLY")
            apply_button.clicked.connect(
                lambda _checked=False, tid=task.get("id", ""),
                box=picker: self._control(tid, box.currentData()))
            layout.addWidget(picker)
            layout.addWidget(apply_button)
            self.task_rows.addWidget(row)

    def _create(self) -> None:
        api = self._api()
        if api is None:
            return
        target = self.target_edit.text().strip()
        goal = self.goal_edit.text().strip()
        if not target:
            self._log("a target is required", "warn")
            return
        self._set_busy(True)
        self._log(f"requesting approval to create an ARTEX engagement on {target}", "warn")

        def work():
            # requires_human: the boundary parks this until a human approves it.
            return api.call("artex.tasks", "create", target=target, goal=goal,
                            budget_seconds=self.budget_spin.value() * 60, llm=False)

        def done(result):
            self._set_busy(False)
            task_id = result.get("id") if isinstance(result, dict) else ""
            self._log(f"ARTEX engagement created: {task_id or '(no id returned)'}", "ok")
            self.ctx.notify(f"ARTEX task {task_id or 'created'}", "ok")
            self.target_edit.clear()
            self.goal_edit.clear()
            self._load_tasks(quiet=True)

        run_async(self, work, done, lambda message: self._failed("create", message),
                  name="zeus-artex-create")

    def _control(self, task_id: str, action: str) -> None:
        api = self._api()
        if api is None or not task_id or not action:
            return
        self._set_busy(True)
        self._log(f"requesting approval to {action} task {task_id}", "warn")

        def work():
            return api.call("artex.tasks", "control", task_id=task_id, action=action)

        def done(result):
            self._set_busy(False)
            self._log(f"ARTEX {action} accepted for {task_id}", "ok")
            self._load_tasks(quiet=True)

        run_async(self, work, done, lambda message: self._failed(action, message),
                  name="zeus-artex-control")

    def _failed(self, what: str, message: str) -> None:
        self._set_busy(False)
        self.connection_chip.set_text(
            "FAILED" if self._configured() else "NOT CONNECTED", "danger")
        self._log(f"ARTEX {what} failed: {message}", "danger")
        self.ctx.notify(f"ARTEX {what} failed: {message}", "danger")
