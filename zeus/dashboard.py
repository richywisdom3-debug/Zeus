"""OPS workspace: the primary operating surface."""
from __future__ import annotations

import json
import time

from PySide6.QtCore import QDir, QModelIndex, QTimer, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QFileSystemModel, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QScrollArea, QSplitter,
    QTableWidget, QTableWidgetItem, QTreeView, QVBoxLayout, QWidget,
)

from .constants import data_dir
from .security import ApprovalRequest
from .telemetry import human_bytes, human_uptime
from .theme import SPACE, Theme
from .widgets.approval import ApprovalBar
from .widgets.charts import Meter, Sparkline
from .widgets.common import Chip, EmptyState, MicroLabel, StatTile
from .widgets.dialogs import ask, show_details
from .widgets.panel import Column, Panel
from .widgets.tasks import run_async
from .widgets.terminal import LogView
from .widgets.worldmap import WorldView


def _compact_time(stamp: str) -> str:
    if not stamp:
        return "—"
    text = str(stamp).replace("T", " ")
    return text[:19]


class Dashboard(QWidget):
    open_workspace = Signal(str)
    ai_token = Signal(int, str)

    def __init__(self, ctx, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.controller = controller
        self.theme: Theme = ctx.theme
        self._approvals: dict[str, ApprovalBar] = {}
        self._busy = False
        self._last_sample = None
        self._ai_request_seq = 0
        self._ai_streaming = False
        self._build()
        self._connect()
        self._sample()
        self.refresh()

    # ------------------------------------------------------------------ build
    def _build(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        self.splitter = QSplitter(Qt.Orientation.Horizontal, self)
        self.splitter.setHandleWidth(6)
        self.splitter.setChildrenCollapsible(False)
        root.addWidget(self.splitter)

        self.left = self._build_left()
        self.centre = self._build_centre()
        self.right = self._build_right()
        self.splitter.addWidget(self.left)
        self.splitter.addWidget(self.centre)
        self.splitter.addWidget(self.right)
        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 7)
        self.splitter.setStretchFactor(2, 3)
        self.splitter.setSizes([300, 760, 340])

    # ---- left column -------------------------------------------------
    def _build_left(self) -> QWidget:
        column = Column(spacing=SPACE["sm"])
        column.setMinimumWidth(240)

        system = Panel("System", self.theme, caption="host telemetry")
        self.tiles = {
            "cpu": StatTile("CPU", self.theme, "%"),
            "mem": StatTile("MEMORY", self.theme),
            "disk": StatTile("DISK", self.theme),
            "net": StatTile("NETWORK", self.theme),
        }
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        grid.addWidget(self.tiles["cpu"], 0, 0)
        grid.addWidget(self.tiles["mem"], 0, 1)
        grid.addWidget(self.tiles["disk"], 1, 0)
        grid.addWidget(self.tiles["net"], 1, 1)
        system.add_layout(grid)
        self.cpu_spark = Sparkline(self.theme, capacity=90)
        system.add(self.cpu_spark)
        self.cpu_meter = Meter(self.theme)
        system.add(self.cpu_meter)
        self.sys_labels: dict[str, QLabel] = {}
        for key, caption in (("host", "HOST"), ("platform", "PLATFORM"),
                             ("uptime", "UPTIME"), ("load", "LOAD"),
                             ("proc", "PROCESSES"), ("sampled", "SAMPLED")):
            row = QWidget(system.body)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.setSpacing(6)
            label = MicroLabel(caption, row)
            value = QLabel("—", row)
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(label)
            layout.addStretch(1)
            layout.addWidget(value)
            self.sys_labels[key] = value
            system.add(row)
        self.sys_labels["host"].setObjectName("Value")
        column.add(system, 0)

        files = Panel("Filesystem", self.theme, caption=str(data_dir()))
        self.fs_model = QFileSystemModel(self)
        self.fs_model.setFilter(QDir.Filter.AllDirs | QDir.Filter.NoDotAndDotDot
                                | QDir.Filter.Drives)
        self.fs_model.setRootPath(str(data_dir()))
        self.fs_tree = QTreeView(files.body)
        self.fs_tree.setModel(self.fs_model)
        self.fs_tree.setRootIndex(self.fs_model.index(str(data_dir())))
        self.fs_tree.setHeaderHidden(True)
        self.fs_tree.setAnimated(False)
        self.fs_tree.setIndentation(12)
        self.fs_tree.setUniformRowHeights(True)
        for column_index in range(1, 4):
            self.fs_tree.hideColumn(column_index)
        self.fs_tree.clicked.connect(self._fs_clicked)
        files.add(self.fs_tree, 1)
        self.fs_caption = files
        column.add(files, 1)
        return column

    # ---- centre column -----------------------------------------------
    def _build_centre(self) -> QWidget:
        column = Column(spacing=SPACE["sm"])
        column.setMinimumWidth(420)

        engagement = Panel("Engagement", self.theme, caption="authorised scope",
                            tier="primary")
        form = QGridLayout()
        form.setHorizontalSpacing(SPACE["md"])
        form.setVerticalSpacing(SPACE["xs"])

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("host, IP address or URL")
        self.target_edit.setClearButtonEnabled(True)
        self.scope_combo = QComboBox()
        # Allowlist-only: there is no "open scope" that silently authorises
        # everything. Targets outside the allowlist always need human approval.
        self.scope_combo.addItems(["ALLOWLIST"])
        self.scope_combo.setEnabled(False)
        self.scope_combo.setToolTip(
            "ZEUS is allowlist-only. Out-of-scope targets require explicit approval.")
        self.allow_edit = QLineEdit()
        self.allow_edit.setPlaceholderText("comma separated: example.com, 10.0.0.0/24")
        self.deny_edit = QLineEdit()
        self.deny_edit.setPlaceholderText("always blocked regardless of allowlist")

        form.addWidget(MicroLabel("TARGET"), 0, 0)
        form.addWidget(self.target_edit, 0, 1, 1, 3)
        form.addWidget(MicroLabel("SCOPE MODE"), 1, 0)
        form.addWidget(self.scope_combo, 1, 1)
        form.addWidget(MicroLabel("ALLOWLIST"), 2, 0)
        form.addWidget(self.allow_edit, 2, 1, 1, 3)
        form.addWidget(MicroLabel("DENYLIST"), 3, 0)
        form.addWidget(self.deny_edit, 3, 1, 1, 3)
        engagement.add_layout(form)

        controls = QHBoxLayout()
        controls.setSpacing(SPACE["sm"])
        self.plan_only = QCheckBox("PLAN ONLY")
        self.plan_only.setChecked(True)
        self.plan_only.setToolTip("Scan and plan without executing any planned action")
        self.auto_combo = QComboBox()
        self.auto_combo.addItems(["AUTO OFF", "AUTO SESSION", "AUTO PROJECT",
                                  "AUTO PERMANENT"])
        self.arm_button = QPushButton("ARM")
        self.arm_button.setToolTip(
            "Arm automatic approval for low tiers. T4/T5 always require confirmation.")
        self.resolve_button = QPushButton("RESOLVE")
        self.resolve_button.setProperty("role", "ghost")
        self.plan_button = QPushButton("PLAN")
        self.plan_button.setProperty("role", "primary")
        self.run_button = QPushButton("EXECUTE")
        self.run_button.setProperty("role", "danger")
        self.stop_button = QPushButton("STOP")
        self.stop_button.setProperty("role", "danger")
        self.stop_button.setEnabled(False)
        self.plan_only.toggled.connect(self._plan_only_toggled)
        controls.addWidget(self.plan_only)
        controls.addWidget(self.auto_combo)
        controls.addWidget(self.arm_button)
        controls.addStretch(1)
        controls.addWidget(self.resolve_button)
        controls.addWidget(self.plan_button)
        controls.addWidget(self.run_button)
        controls.addWidget(self.stop_button)
        engagement.add_layout(controls)

        status_row = QHBoxLayout()
        status_row.setSpacing(SPACE["sm"])
        self.scope_chip = Chip("ALLOWLIST EMPTY", self.theme, "warn")
        self.phase_label = QLabel("IDLE")
        self.phase_label.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt; letter-spacing: 0.6px;")
        self.progress_label = QLabel("")
        self.progress_label.setStyleSheet(
            f"color: {self.theme.palette.text_dim}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        status_row.addWidget(self.scope_chip)
        status_row.addWidget(self.phase_label)
        status_row.addStretch(1)
        status_row.addWidget(self.progress_label)
        engagement.add_layout(status_row)
        column.add(engagement, 0)

        bottom = QSplitter(Qt.Orientation.Horizontal, self)
        bottom.setHandleWidth(6)
        bottom.setChildrenCollapsible(False)

        self.plan_panel = Panel("Plan", self.theme, caption="planner output",
                                tier="primary")
        self.plan_empty = EmptyState(
            "plan", "No plan yet",
            "Resolve an in-scope target, then press PLAN. The planner writes the "
            "ordered actions and their tiers here.", self.theme)
        self.plan_panel.add(self.plan_empty, 1)
        self.plan_view = LogView(self.theme, max_blocks=4000, wrap=False,
                                 read_only=True)
        self.plan_view.setVisible(False)
        self.plan_panel.add(self.plan_view, 1)
        bottom.addWidget(self.plan_panel)

        execution = Panel("Execution", self.theme, caption="gated actions")
        self.exec_empty = EmptyState(
            "shield", "Nothing executed",
            "Gated actions run here, one line each. Every action above tier T1 "
            "waits for your approval before it starts.", self.theme)
        execution.add(self.exec_empty, 1)
        self.exec_view = LogView(self.theme, max_blocks=6000, wrap=True)
        self.exec_view.setVisible(False)
        execution.add(self.exec_view, 1)

        self.approval_scroll = QScrollArea(execution.body)
        self.approval_scroll.setWidgetResizable(True)
        self.approval_scroll.setMaximumHeight(190)
        self.approval_scroll.setVisible(False)
        holder = QWidget()
        self.approval_layout = QVBoxLayout(holder)
        self.approval_layout.setContentsMargins(0, 4, 0, 0)
        self.approval_layout.setSpacing(6)
        self.approval_scroll.setWidget(holder)
        execution.add(self.approval_scroll, 0)
        self.execution_panel = execution
        bottom.addWidget(execution)

        assistant = Panel("Assistant", self.theme, caption="adds no facts of its own")
        self.chat_view = LogView(self.theme, max_blocks=3000, read_only=True,
                                 timestamp=False, wrap=True)
        self.chat_view.setPlaceholderText(
            "Ask about the recorded plan, findings or command output. "
            "The assistant sees only what is on this screen.")
        assistant.add(self.chat_view, 1)
        self.ai_model = QComboBox()
        self.ai_model.setEditable(False)
        self.ai_model.addItem("model —")
        try:
            default_model = self.ctx.ai.default_model()
        except Exception:
            default_model = ""
        if default_model:
            self.ai_model.addItem(
                f"{default_model} · {self.ctx.ai.provider}", default_model)
            self.ai_model.setCurrentIndex(1)
        self.ai_refresh = QPushButton("LIST MODELS")
        self.ai_refresh.setProperty("role", "ghost")
        model_row = QHBoxLayout()
        model_row.setSpacing(SPACE["xs"])
        model_row.addWidget(self.ai_model, 1)
        model_row.addWidget(self.ai_refresh)
        assistant.add_layout(model_row)
        from .widgets.terminal import EditorView
        self.ai_input = EditorView(self.theme, placeholder="Message the assistant "
                                                           "(Ctrl+Enter to send)")
        self.ai_input.setFixedHeight(62)
        assistant.add(self.ai_input, 0)
        ai_row = QHBoxLayout()
        ai_row.setSpacing(SPACE["xs"])
        self.ai_send = QPushButton("SEND")
        self.ai_send.setProperty("role", "primary")
        self.ai_clear = QPushButton("CLEAR")
        self.ai_clear.setProperty("role", "ghost")
        ai_row.addStretch(1)
        ai_row.addWidget(self.ai_clear)
        ai_row.addWidget(self.ai_send)
        assistant.add_layout(ai_row)
        self.assistant_panel = assistant
        bottom.addWidget(assistant)
        bottom.setSizes([300, 360, 300])
        column.add(bottom, 1)
        return column

    # ---- right column ------------------------------------------------
    def _build_right(self) -> QWidget:
        column = Column(spacing=SPACE["sm"])
        column.setMinimumWidth(250)

        world = Panel("Global view", self.theme, caption="schematic · asset markers only")
        self.world = WorldView(self.theme, world.body)
        self.world.setMinimumHeight(150)
        world.add(self.world, 1)
        column.add(world, 0)

        intel = Panel("Target intel", self.theme, caption="resolved facts",
                       tier="quiet")
        self.intel_labels: dict[str, QLabel] = {}
        intel_grid = QGridLayout()
        intel_grid.setVerticalSpacing(2)
        intel_grid.setHorizontalSpacing(8)
        for row, (key, caption) in enumerate((
                ("target", "TARGET"), ("ips", "RESOLVED"), ("ports", "OPEN PORTS"),
                ("tls", "TLS"), ("source", "SOURCE"))):
            label = MicroLabel(caption, intel.body)
            value = QLabel("—", intel.body)
            value.setWordWrap(True)
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setStyleSheet(
                f"color: {self.theme.palette.text}; font-family:"
                f" '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.micro_size}pt;")
            intel_grid.addWidget(label, row, 0, Qt.AlignmentFlag.AlignTop)
            intel_grid.addWidget(value, row, 1)
            self.intel_labels[key] = value
        intel.add_layout(intel_grid)
        column.add(intel, 0)

        operations = Panel("Operations", self.theme, caption="recorded runs",
                           tier="quiet")
        self.ops_empty = EmptyState(
            "clock", "No runs recorded",
            "Runs appear here after you execute.", self.theme)
        operations.add(self.ops_empty, 1)
        self.ops_table = QTableWidget(0, 3, operations.body)
        self.ops_table.setHorizontalHeaderLabels(["TARGET", "STATUS", "STARTED"])
        self.ops_table.verticalHeader().setVisible(False)
        self.ops_table.setShowGrid(False)
        # A quiet tier has no frame of its own, so the table must not draw one
        # either or the surface reappears as a bordered grid around nothing.
        self.ops_table.setFrameShape(QTableWidget.Shape.NoFrame)
        self.ops_table.setVisible(False)
        self.ops_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ops_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ops_table.horizontalHeader().setStretchLastSection(True)
        self.ops_table.setColumnWidth(0, 108)
        self.ops_table.setColumnWidth(1, 76)
        self.ops_table.verticalHeader().setDefaultSectionSize(21)
        self.ops_table.cellDoubleClicked.connect(self._open_operation)
        operations.add(self.ops_table, 1)
        column.add(operations, 1)

        activity = Panel("Activity", self.theme, caption="event stream",
                         tier="quiet")
        self.activity_view = LogView(self.theme, max_blocks=1200, wrap=True)
        activity.add(self.activity_view, 1)
        column.add(activity, 1)
        return column

    # ----------------------------------------------------------------- wiring
    def _connect(self) -> None:
        self.plan_button.clicked.connect(lambda: self._start(plan_only=True))
        self.run_button.clicked.connect(lambda: self._start(plan_only=False))
        self.stop_button.clicked.connect(self._stop)
        self.resolve_button.clicked.connect(self._resolve_target)
        self.target_edit.returnPressed.connect(self._resolve_target)
        self.arm_button.clicked.connect(self._arm_auto)
        self.scope_combo.currentTextChanged.connect(self._scope_edited)
        self.allow_edit.editingFinished.connect(self._scope_edited)
        self.deny_edit.editingFinished.connect(self._scope_edited)
        self.ai_send.clicked.connect(self._send_ai)
        self.ai_clear.clicked.connect(self.chat_view.clear_log)
        self.ai_refresh.clicked.connect(self._list_models)
        self.ai_token.connect(self._on_ai_token)
        self.ai_input.submitted.connect(self._send_ai)
        self._plan_only_toggled(self.plan_only.isChecked())

        self.ctx.project_changed.connect(lambda _p: self.refresh())
        self.ctx.findings_changed.connect(self.refresh)
        self.ctx.approvals_changed.connect(self._sync_approvals)
        self.ctx.log.connect(self._on_log)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._sample)
        interval = int(self.ctx.config.get("monitoring.interval_ms", 2000) or 2000)
        self._timer.start(max(500, interval))

    # public aliases used by the main window
    def refresh_approvals(self) -> None:
        self._sync_approvals()

    def refresh_operations(self) -> None:
        self._refresh_operations()
        self._refresh_assets()

    # --------------------------------------------------------------- telemetry
    def apply_sample(self, sample=None) -> None:
        """Render a telemetry sample supplied by the window (single source)."""
        if sample is None:
            try:
                sample = self.ctx.telemetry.sample()
            except Exception:
                return
        self._render_sample(sample)

    def _sample(self) -> None:
        self.apply_sample()

    @staticmethod
    def _show_content(empty: QWidget, content: QWidget,
                      show_content: bool = True) -> None:
        """Swap an empty state for real content, and back.

        A panel with nothing in it should say what it will hold rather than show
        a blank rectangle, but the moment real output arrives the empty state
        must disappear so it never competes with the data.
        """
        empty.setVisible(not show_content)
        content.setVisible(show_content)

    def _render_sample(self, sample) -> None:
        self._last_sample = sample
        tiles = self.tiles
        tiles["cpu"].set_value("N/A" if sample.cpu_percent is None
                               else f"{sample.cpu_percent:.1f}", 
                               None if sample.cpu_percent is None
                               else sample.cpu_percent / 100.0, unit="%")
        if sample.mem_used is not None and sample.mem_total:
            tiles["mem"].set_value(human_bytes(sample.mem_used), sample.mem_fraction,
                                   unit=f"/ {human_bytes(sample.mem_total)}")
        else:
            tiles["mem"].set_value("N/A")
        if sample.disk_fraction is not None:
            tiles["disk"].set_value(f"{sample.disk_fraction * 100:.1f}", sample.disk_fraction,
                                    unit=f"/ {human_bytes(sample.disk_total)}")
        else:
            tiles["disk"].set_value("N/A")
        if sample.net_recv is None:
            tiles["net"].set_value("N/A")
        else:
            tiles["net"].set_value(human_bytes(sample.net_recv), None, unit="/s ↓")
        self.cpu_spark.push(sample.cpu_percent)
        self.cpu_meter.set_value(None if sample.cpu_percent is None
                                 else sample.cpu_percent / 100.0)
        labels = self.sys_labels
        labels["host"].setText(sample.hostname or "—")
        labels["platform"].setText((sample.platform or "—")[:34])
        labels["uptime"].setText(human_uptime(sample.uptime))
        labels["load"].setText(" ".join(f"{v:.2f}" for v in sample.load)
                               if sample.load else "N/A")
        labels["proc"].setText(str(sample.processes) if sample.processes else "N/A")
        labels["sampled"].setText(time.strftime("%H:%M:%S"))

    # ---------------------------------------------------------------- state
    def refresh(self) -> None:
        project = self.ctx.project()
        self.scope_combo.blockSignals(True)
        self.scope_combo.setCurrentText((project.get("scope_mode") or "allowlist").upper())
        self.scope_combo.blockSignals(False)
        if not self.allow_edit.hasFocus():
            self.allow_edit.setText(", ".join(project.get("allow", [])))
        if not self.deny_edit.hasFocus():
            self.deny_edit.setText(", ".join(project.get("deny", [])))
        allow = project.get("allow", [])
        if (project.get("scope_mode") or "allowlist") != "allowlist":
            # A legacy project row still carrying "open" is not trusted: it is
            # reported as unconfigured so targets fall through to approval.
            self.scope_chip.set_text("ALLOWLIST REQUIRED", "danger")
        elif allow:
            self.scope_chip.set_text(f"{len(allow)} IN SCOPE", "ok")
        else:
            self.scope_chip.set_text("ALLOWLIST EMPTY", "warn")
        self._refresh_operations()
        self._refresh_assets()
        self._sync_approvals()
        self._refresh_auto()

    def _scope_edited(self, *_args) -> None:
        mode = self.scope_combo.currentText().lower() or "allowlist"
        allow = self._split(self.allow_edit.text())
        deny = self._split(self.deny_edit.text())
        try:
            self.ctx.update_scope(mode, allow, deny)
        except Exception as exc:
            self.ctx.notify(f"Scope not saved: {exc}", "danger")
            return
        if mode != "allowlist":
            self.scope_chip.set_text("ALLOWLIST REQUIRED", "danger")
        elif allow:
            self.scope_chip.set_text(f"{len(allow)} IN SCOPE", "ok")
        else:
            self.scope_chip.set_text("ALLOWLIST EMPTY", "warn")
        self.activity_view.append_line(f"[scope] {mode}: allow={allow} deny={deny}",
                                       "dim")

    @staticmethod
    def _split(text: str) -> list[str]:
        return [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]

    def _refresh_auto(self) -> None:
        state = self.ctx.approvals.auto_state()
        level = state.get("level", "OFF")
        index = {"OFF": 0, "SESSION": 1, "PROJECT": 2, "PERMANENT": 3}.get(level, 0)
        self.auto_combo.blockSignals(True)
        self.auto_combo.setCurrentIndex(index)
        self.auto_combo.blockSignals(False)
        self.arm_button.setText("DISARM" if level != "OFF" else "ARM")
        if level != getattr(self, "_auto_level", None):
            self._auto_level = level
            self.activity_view.append_line(
                f"[posture] auto-approve {level} tiers={state.get('tiers')}",
                "warn" if level != "OFF" else "dim")

    def _arm_auto(self) -> None:
        state = self.ctx.approvals.auto_state()
        if state.get("level", "OFF") != "OFF":
            self.ctx.approvals.kill_switch()
            self.ctx.notify("Automatic approval disarmed", "warn")
            self._refresh_auto()
            return
        selection = self.auto_combo.currentText()
        level = selection.replace("AUTO ", "").strip() or "SESSION"
        if level == "OFF":
            return
        tiers = ["T0", "T1"]
        confirmed = False
        if level in ("PROJECT", "PERMANENT"):
            if not ask(self, self.theme, "Arm automatic approval",
                       f"Automatic approval at {level} level will apply to every action "
                       "in the configured tiers without a prompt, for this project.\n\n"
                       "Tiers T0–T1 only. Anything T2 and above still asks. The kill "
                       "switch stays in the header and status bar.",
                       "ARM", tone="danger"):
                return
        try:
            self.ctx.approvals.arm_auto(level, tiers, ["UNLISTED"],
                                        project_id=self.ctx.project_id,
                                        dangerous_confirmed=confirmed)
        except Exception as exc:
            self.ctx.notify(f"Could not arm: {exc}", "danger")
            return
        self.ctx.notify(f"Automatic approval armed at {level} for {', '.join(tiers)}", "warn")
        self.ctx.play("alert")
        self._refresh_auto()

    # ---------------------------------------------------------------- actions
    def _start(self, plan_only: bool) -> None:
        if self.controller.busy():
            self.ctx.notify("An operation is already running", "warn")
            return
        target = self.target_edit.text().strip()
        if not target:
            self.ctx.notify("Enter a target before starting", "warn")
            self.target_edit.setFocus()
            return
        self._scope_edited()
        self.plan_view.clear_log()
        self.exec_view.clear_log()
        self._show_content(self.plan_empty, self.plan_view, show_content=False)
        self._show_content(self.exec_empty, self.exec_view, show_content=False)
        self.plan_panel.set_caption("scanning…")
        self.phase_label.setText("PLANNING" if plan_only else "EXECUTING")
        self.ctx.set_status("BUSY", "busy")
        self.ctx.play("submit")
        try:
            if plan_only:
                self.controller.plan(self.ctx.project_id, target)
            else:
                if not ask(self, self.theme, "Execute gated operation",
                           "Every planned action above T1 will pause for approval "
                           "before it runs. Out-of-scope targets are blocked by the "
                           "decision matrix, not by the tool's own guard.\n\n"
                           f"Target: {target}",
                           "EXECUTE", tone="danger"):
                    self.phase_label.setText("IDLE")
                    return
                self.controller.run(self.ctx.project_id, target)
        except Exception as exc:
            self.ctx.notify(f"Operation refused: {exc}", "danger")
            self.ctx.set_status("READY", "ok")
            self.phase_label.setText("IDLE")
            return
        self._set_busy(True)

    def _stop(self) -> None:
        self.controller.stop()
        self.ctx.notify("Cancellation requested", "warn")
        self.ctx.play("reject")

    def _plan_only_toggled(self, checked: bool) -> None:
        self.run_button.setEnabled(not checked and not self._busy)
        self.run_button.setToolTip(
            "Disable PLAN ONLY to execute gated actions" if checked else "")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.plan_button.setEnabled(not busy)
        self.run_button.setEnabled(not busy and not self.plan_only.isChecked())
        self.stop_button.setEnabled(busy)
        self.stop_button.setProperty("role", "danger" if busy else "ghost")
        self.stop_button.style().unpolish(self.stop_button)
        self.stop_button.style().polish(self.stop_button)

    # ---------------------------------------------------------------- events
    def on_bus_event(self, topic: str, payload) -> None:
        if topic == "log":
            text = str(payload)
            level = "info"
            if text.startswith("[blocked]") or text.startswith("[fail]"):
                level = "danger"
            elif text.startswith("[skip]") or text.startswith("[stop]"):
                level = "warn"
            elif text.startswith("[hit]") or text.startswith("[ok]"):
                level = "ok"
            self.exec_view.append_line(text, level)
            self.activity_view.append_line(text, level)
            self._show_content(self.exec_empty, self.exec_view)
        elif topic == "plan":
            self.plan_view.set_text(str(payload))
            self._show_content(self.plan_empty, self.plan_view)
            self.plan_panel.set_caption(f"planner output · {len(str(payload).splitlines())} lines")
            self.ctx.play("complete")
        elif topic == "progress":
            if isinstance(payload, dict):
                self.progress_label.setText(
                    f"SCAN {payload.get('done', 0)}/{payload.get('total', 0)}"
                    + (f" · {payload['port']} open" if payload.get("port") else ""))
        elif topic == "approval":
            if isinstance(payload, ApprovalRequest):
                self.add_approval(payload)
        elif topic == "approval-resolved":
            if isinstance(payload, ApprovalRequest):
                self._remove_approval(payload.id)
                self.ctx.notify(f"{payload.action[:60]} — {payload.status}",
                                "ok" if payload.status == "APPROVED" else "danger")
                self.ctx.play("approve" if payload.status == "APPROVED" else "reject")
        elif topic in ("operation-finished", "operation"):
            status = ""
            if isinstance(payload, dict):
                status = payload.get("status", "")
            if topic == "operation-finished":
                self._set_busy(False)
                self.phase_label.setText((status or "done").upper())
                self.ctx.set_status("READY", "ok")
                self.plan_panel.set_caption("planner output")
                self.context_refresh()
            self._refresh_operations()
            self._refresh_assets()
        elif topic == "error":
            self.exec_view.append_line(str(payload), "danger")
            self.activity_view.append_line(str(payload), "danger")
            self.ctx.notify(str(payload)[:160], "danger")

    def context_refresh(self) -> None:
        self.ctx.findings_changed.emit()

    def _on_log(self, text: str, level: str) -> None:
        self.activity_view.append_line(text, level)

    # ------------------------------------------------------------- approvals
    def _sync_approvals(self) -> None:
        pending = {request.id for request in self.ctx.approvals.pending()}
        for approval_id in list(self._approvals):
            if approval_id not in pending:
                self._remove_approval(approval_id)
        for request in self.ctx.approvals.pending():
            if request.id not in self._approvals:
                self._insert_approval(request)
        self._update_approval_visibility()

    def add_approval(self, request: ApprovalRequest) -> None:
        if request.id in self._approvals:
            return
        self._insert_approval(request)
        self._update_approval_visibility()
        self.ctx.play("alert")
        self.ctx.set_status("APPROVAL REQUIRED", "warn")

    def _insert_approval(self, request: ApprovalRequest) -> None:
        bar = ApprovalBar(request, self.theme, self.approval_scroll.widget())
        bar.approved.connect(self._approve)
        bar.rejected.connect(self._reject)
        bar.details.connect(self._approval_details)
        self.approval_layout.addWidget(bar)
        self._approvals[request.id] = bar

    def _remove_approval(self, approval_id: str) -> None:
        bar = self._approvals.pop(approval_id, None)
        if bar is not None:
            self.approval_layout.removeWidget(bar)
            bar.setParent(None)
            bar.deleteLater()
        self._update_approval_visibility()

    def _update_approval_visibility(self) -> None:
        has_any = bool(self._approvals)
        self.approval_scroll.setVisible(has_any)
        self.execution_panel.set_severity("warn" if has_any else "")
        if not has_any and not self._busy:
            self.ctx.set_status("READY", "ok")

    def _approve(self, approval_id: str, remember: str) -> None:
        try:
            self.ctx.approvals.approve(approval_id, comments="approved in OPS",
                                       remember=remember)
        except Exception as exc:
            self.ctx.notify(f"Approval failed: {exc}", "danger")
            return
        self._remove_approval(approval_id)
        self.ctx.notify("Action approved", "ok")
        self.ctx.play("approve")

    def _reject(self, approval_id: str, reason: str) -> None:
        try:
            self.ctx.approvals.reject(approval_id, comments=reason or "rejected in OPS")
        except Exception as exc:
            self.ctx.notify(f"Rejection failed: {exc}", "danger")
            return
        self._remove_approval(approval_id)
        self.ctx.notify("Action rejected", "warn")
        self.ctx.play("reject")

    def _approval_details(self, approval_id: str) -> None:
        request = self.ctx.approvals.get(approval_id)
        if not request:
            return
        body = (f"REQUEST      {request.id}\n"
                f"RAISED       {request.ts}\n"
                f"REQUESTER    {request.requester}\n"
                f"CATEGORY     {request.category}\n"
                f"TIER         {request.tier}\n"
                f"SCOPE CLASS  {request.classification}\n"
                f"TARGET       {request.target}\n"
                f"SCOPE        {request.scope}\n\n"
                f"ACTION\n{request.action}\n\n"
                f"REASON\n{request.reason}\n\n"
                f"EVIDENCE\n{request.evidence}\n\n"
                f"ROLLBACK\n{request.rollback}\n")
        show_details(self, self.theme, f"Approval · {request.tier}", body)

    # ------------------------------------------------------------- operations
    def _refresh_operations(self) -> None:
        rows = self.ctx.operations(limit=40)
        self._show_content(self.ops_empty, self.ops_table, show_content=bool(rows))
        self.ops_table.setRowCount(len(rows))
        for index, row in enumerate(rows):
            target = QTableWidgetItem(str(row.get("target", ""))[:34])
            status = QTableWidgetItem(str(row.get("status", "")).upper())
            started = QTableWidgetItem(_compact_time(row.get("started", ""))[11:])
            colour = {"completed": self.theme.palette.primary,
                      "failed": self.theme.palette.danger,
                      "stopped": self.theme.palette.amber}.get(
                          row.get("status", ""), self.theme.palette.text_dim)
            status.setForeground(QColor(colour))
            target.setForeground(QColor(self.theme.palette.text))
            started.setForeground(QColor(self.theme.palette.muted))
            self.ops_table.setItem(index, 0, target)
            self.ops_table.setItem(index, 1, status)
            self.ops_table.setItem(index, 2, started)
        self.ctx.set_status("READY" if not self._busy else "BUSY",
                            "ok" if not self._busy else "busy")

    def _open_operation(self, row: int, _column: int) -> None:
        rows = self.ctx.operations(limit=40)
        if row >= len(rows):
            return
        operation = rows[row]
        try:
            result = json.loads(operation.get("result_json") or "{}")
        except ValueError:
            result = {}
        body = (f"OPERATION  {operation.get('id')}\n"
                f"TARGET     {operation.get('target')}\n"
                f"MODE       {operation.get('mode')}\n"
                f"STATUS     {operation.get('status')}\n"
                f"STARTED    {operation.get('started')}\n"
                f"FINISHED   {operation.get('finished')}\n\n"
                f"PLAN\n{operation.get('plan') or '(none)'}\n\n"
                f"RESULT\n{json.dumps(result, indent=2)[:8000]}")
        show_details(self, self.theme, "Operation record", body)

    def _refresh_assets(self) -> None:
        try:
            assets = self.ctx.db.assets(self.ctx.project_id)
        except Exception:
            assets = []
        markers = []
        for asset in assets:
            markers.append({
                "label": asset.get("label") or asset.get("value"),
                "value": asset.get("value"),
                "lat": asset.get("lat"), "lon": asset.get("lon"),
                "status": asset.get("status", "registered"),
            })
        self.world.set_assets(markers)

    # ---------------------------------------------------------------- target
    def _resolve_target(self) -> None:
        raw = self.target_edit.text().strip()
        if not raw:
            return
        self.resolve_button.setEnabled(False)
        self.intel_labels["source"].setText("resolving…")
        engine = self.ctx.engine

        def work():
            target = engine.normalize(raw)
            tls = None
            if target.ips:
                try:
                    tls = engine.cert_probe(target.host, 443)
                except Exception:
                    tls = None
            return target, tls

        def done(result) -> None:
            target, tls = result
            self.resolve_button.setEnabled(True)
            self.intel_labels["target"].setText(target.host)
            self.intel_labels["ips"].setText(", ".join(target.ips) or "unresolved")
            self.intel_labels["ports"].setText("not scanned")
            if tls and tls.get("ok"):
                self.intel_labels["tls"].setText(
                    f"{str(tls.get('subject', '?'))[:24]} · {tls.get('expires', '')[:11]}")
            elif tls:
                self.intel_labels["tls"].setText(str(tls.get("error", "unavailable"))[:36])
            else:
                self.intel_labels["tls"].setText("not probed")
            self.intel_labels["source"].setText("DNS + TLS probe")
            self.activity_view.append_line(
                f"[resolve] {target.host} -> {', '.join(target.ips) or 'unresolved'}",
                "ok" if target.ips else "warn")
            if target.ips:
                from .security import normalise_host
                host = normalise_host(target.host)
                try:
                    self.ctx.db.add_asset(self.ctx.project_id, host)
                except Exception:
                    pass
                self._refresh_assets()
            self.ctx.play("nav")

        def failed(message: str) -> None:
            self.resolve_button.setEnabled(True)
            self.intel_labels["source"].setText("resolve failed")
            self.ctx.notify(message, "danger")

        run_async(self, work, done, failed, name="zeus-resolve")

    # ------------------------------------------------------------- assistant
    def _list_models(self) -> None:
        self.ai_refresh.setEnabled(False)
        self.ai_refresh.setText("LISTING…")

        def done(models) -> None:
            self.ai_refresh.setEnabled(True)
            self.ai_refresh.setText("LIST MODELS")
            self.ai_model.clear()
            default_model = ""
            try:
                default_model = self.ctx.ai.default_model()
            except Exception:
                default_model = ""
            for model in models:
                self.ai_model.addItem(f"{model.name} · {model.provider}", model.name)
            if not models:
                self.ai_model.addItem("no models")
            else:
                wanted = self.ai_model.findData(default_model)
                if wanted >= 0:
                    self.ai_model.setCurrentIndex(wanted)

        def failed(message: str) -> None:
            self.ai_refresh.setEnabled(True)
            self.ai_refresh.setText("LIST MODELS")
            self.ai_model.clear()
            self.ai_model.addItem("unavailable")
            self.ctx.notify(f"Model discovery failed: {message}", "warn")

        run_async(self, lambda: self.ctx.ai.list_models(), done, failed,
                  name="zeus-models")

    def _send_ai(self) -> None:
        text = self.ai_input.toPlainText().strip()
        if not text:
            return
        model = self.ai_model.currentData() or self.ai_model.currentText()
        if not model or model in ("model —", "unavailable", "no models"):
            try:
                model = self.ctx.ai.default_model()
            except Exception:
                model = ""
        if not model:
            self.ctx.notify("Select a model first (LIST MODELS)", "warn")
            return
        self.ai_input.clear()
        self.chat_view.append_line(f"YOU  {text}", "accent", timestamp=False)
        context = self._assistant_context()
        from .ai_client import SYSTEM_PROMPT, local_response
        messages = [
            {"role": "system", "content":
                SYSTEM_PROMPT + " Answer using only the supplied operational context. "
                "If the context lacks the answer, say what is missing instead of "
                "guessing. Be concise and technical."},
            {"role": "user", "content": f"{context}\n\nQUESTION\n{text}"},
        ]
        import threading
        cancel = threading.Event()
        self._ai_cancel = cancel
        provider = self.ctx.config.get("ai.provider", "bitllm")

        if provider == "openai":
            self.ctx.notify("External provider transfer requires approval", "warn")
            request = self.ctx.approvals.submit(
                project_id=self.ctx.project_id, requester="operator", category="ai",
                action=f"Send operational context to external model {model}",
                target=self.ctx.config.get("ai.external_base_url", ""), tier="T2",
                reason="Prompts leave the host only with an explicit decision.",
                evidence=f"{len(context)} characters of operational context.",
                rollback="No remote state is modified by a completion request.")
            if request.status == "PENDING":
                self.chat_view.append_line(
                    "External transfer awaits approval — see the approval bar.",
                    "warn", timestamp=False)
                self.add_approval(request)
                return
            if request.status != "APPROVED":
                # Blocked, rejected or otherwise not approved: the context never
                # leaves the host. Only an APPROVED decision may proceed.
                self.chat_view.append_line(
                    f"External transfer refused ({request.status.lower()}) — "
                    f"nothing was sent.", "danger", timestamp=False)
                return

        def work():
            if stream_enabled:
                return self.ctx.ai.chat(
                    messages, model, cancel=cancel,
                    on_token=lambda piece: self.ai_token.emit(
                        request_id, piece))
            return self.ctx.ai.chat(messages, model, cancel=cancel)

        def done(answer: str) -> None:
            if request_id != self._ai_request_seq:
                return
            self._ai_streaming = False
            reply = answer.strip() or "(empty response)"
            if stream_enabled:
                self.chat_view.finish_stream(reply, "text")
            else:
                self.chat_view.append_line(reply, "text", timestamp=False)
            self.ctx.play("complete")

        def failed(message: str) -> None:
            if request_id != self._ai_request_seq:
                return
            self._ai_streaming = False
            fallback = local_response(text, context)
            notice = f"[model unavailable · {message}]\n{fallback}"
            if stream_enabled:
                self.chat_view.finish_stream(notice, "warn")
            else:
                self.chat_view.append_line(notice, "warn", timestamp=False)
            self.ctx.notify("Model unavailable; answered offline", "warn")

        self._ai_request_seq += 1
        request_id = self._ai_request_seq
        try:
            stream_enabled = bool(self.ctx.config.get("ai.stream", True))
        except Exception:
            stream_enabled = True
        self._ai_streaming = stream_enabled
        if stream_enabled:
            self.chat_view.begin_stream()
        else:
            self.chat_view.append_line("…", "dim", timestamp=False)
        run_async(self, work, done, failed, name="zeus-ai")

    def _on_ai_token(self, request_id: int, piece: str) -> None:
        if request_id == self._ai_request_seq and self._ai_streaming:
            self.chat_view.stream_chunk(piece)

    def _assistant_context(self) -> str:
        from .ai_client import build_context
        plan = self.plan_view.toPlainText()[-4000:]
        tail = self.exec_view.toPlainText()[-4000:]
        return build_context(
            project=self.ctx.project(), target=self.target_edit.text().strip(),
            findings=self.ctx.findings(limit=20), plan=plan, execution_tail=tail,
            model=self.ai_model.currentData() or "",
            extra="Scope classification and approvals are enforced by ZEUS, not by you.")

    # -------------------------------------------------------------- filesystem
    def _fs_clicked(self, index: QModelIndex) -> None:
        path = self.fs_model.filePath(index)
        self.fs_caption.set_caption(path)
        self.activity_view.append_line(f"[fs] {path}", "dim")

    # ---------------------------------------------------------------- theme
    def set_theme(self, theme: Theme) -> None:
        self.theme = theme
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for tile in self.tiles.values():
            tile.set_theme(theme)
        for view in (self.plan_view, self.exec_view, self.chat_view,
                     self.activity_view, self.ai_input):
            view.set_theme(theme)
        self.cpu_spark.set_theme(theme)
        self.cpu_meter.set_theme(theme)
        self.world.set_theme(theme)
        self.scope_chip.set_theme(theme)
        for bar in self._approvals.values():
            bar.set_theme(theme)
        self.update()

    # -------------------------------------------------------------- responsive
    def resizeEvent(self, event) -> None:  # noqa: N802
        width = self.width()
        self.right.setVisible(width >= 1060)
        self.left.setVisible(width >= 820)
        super().resizeEvent(event)
