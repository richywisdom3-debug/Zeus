"""Main window: header, rails, stacked workspaces, status bar and event pump."""
from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import (
    QApplication, QHBoxLayout, QMainWindow, QStackedWidget, QVBoxLayout, QWidget,
)

from .constants import data_dir
from .dashboard import Dashboard
from .telemetry import human_bytes
from .theme import NAV_HEIGHT, SPACE, Theme
from .widgets.dialogs import ask, show_details
from .widgets.header import AppHeader
from .widgets.nav import DEFAULT_KEY, NavRail, PRIMARY, SECONDARY
from .widgets.projects import ProjectDialog
from .widgets.settings import SettingsDialog
from .widgets.statusbar import StatusBar
from .widgets.toast import ToastHost
from .workspaces import create as create_workspace

POLL_MS = 120
SAMPLE_MS = 1500


class Bridge(QObject):
    """Marshals worker-thread callbacks onto the GUI thread."""

    event = Signal(str, object)


class MainWindow(QMainWindow):
    def __init__(self, ctx, controller, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.controller = controller
        self.theme: Theme = ctx.theme
        self._workspaces: dict[str, QWidget] = {}
        self._seen_approvals: set[str] = set()
        self._last_sample = None
        self._last_metrics: dict = {}

        self.setWindowTitle("ZEUS — Autonomous Offensive Orchestrator")
        self.setMinimumSize(960, 620)
        self._fit_to_screen()

        central = QWidget(self)
        central.setObjectName("Root")
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.header = AppHeader(self.theme, central)
        layout.addWidget(self.header)

        body = QWidget(central)
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)
        self.nav = NavRail(self.theme, body)
        body_layout.addWidget(self.nav)
        self.stack = QStackedWidget(body)
        body_layout.addWidget(self.stack, 1)
        layout.addWidget(body, 1)

        self.status = StatusBar(self.theme, central)
        layout.addWidget(self.status)

        self.toasts = ToastHost(self.theme, central)

        # ---- event bridge ----
        self.bridge = Bridge(self)
        self.bridge.event.connect(self._on_controller_event)
        self._bind_controller()

        self._build_workspaces()
        self.nav.navigate.connect(self.show_workspace)
        self.ctx.theme_changed.connect(self.set_theme)
        self.ctx.project_changed.connect(self._on_project_changed)
        self.ctx.approvals_changed.connect(self._sync_approvals)
        self.ctx.status.connect(self.status.set_status)
        self.ctx.toast.connect(self.toasts.show_toast)
        self.header.model_clicked.connect(lambda: self.show_workspace("ops"))
        self.header.posture_clicked.connect(lambda: self.show_workspace("approvals"))
        self.header.approvals_clicked.connect(lambda: self.show_workspace("approvals"))
        self.header.settings_clicked.connect(self.open_settings)
        self.header.fullscreen_clicked.connect(self.toggle_fullscreen)

        self._poll = QTimer(self)
        self._poll.timeout.connect(self._drain_engine)
        self._poll.start(POLL_MS)
        self._sample_timer = QTimer(self)
        self._sample_timer.timeout.connect(self._sample)
        self._sample_timer.start(SAMPLE_MS)

        self._shortcuts()
        self.show_workspace(DEFAULT_KEY)
        self._smoke_ready = True
        self._on_project_changed(self.ctx.project())
        self._sample()

    # ------------------------------------------------------------------ geometry
    def _fit_to_screen(self) -> None:
        """Open as large as the screen actually allows, never larger."""
        screen = QApplication.primaryScreen()
        if screen is None:
            self.resize(1280, 800)
            return
        available = screen.availableGeometry()
        width = max(960, min(1680, available.width()))
        height = max(620, min(1050, available.height()))
        self.resize(width, height)
        self.move(available.center().x() - width // 2,
                  available.center().y() - height // 2)

    # ------------------------------------------------------------------ setup
    def _bind_controller(self) -> None:
        previous = getattr(self.controller, "sink", None)
        self._previous_sink = previous

        def sink(topic: str, payload: Any = "") -> None:
            if previous is not None:
                try:
                    previous(topic, payload)
                except Exception:
                    pass
            self.bridge.event.emit(str(topic), payload)

        self.controller.sink = sink

    def _build_workspaces(self) -> None:
        self.dashboard = Dashboard(self.ctx, self.controller, self)
        self.dashboard.open_workspace.connect(self.show_workspace)
        self.dashboard._timer.stop()  # one telemetry source: this window
        self.stack.addWidget(self.dashboard)
        self._workspaces["ops"] = self.dashboard
        self._keys: list[str] = ["ops"]

    def _shortcuts(self) -> None:
        shortcuts = {
            "Ctrl+1": "ops", "Ctrl+2": "analyst", "Ctrl+3": "payloads",
            "Ctrl+4": "evolution", "Ctrl+5": "opsec", "Ctrl+6": "system",
            "Ctrl+7": "assess", "Ctrl+8": "defense", "Ctrl+9": "reports",
            "F11": self.toggle_fullscreen, "Ctrl+,": self.open_settings,
            "Ctrl+Shift+A": lambda: self.show_workspace("approvals"),
            "Ctrl+Shift+T": lambda: self.show_workspace("terminal"),
            "Ctrl+Shift+P": lambda: self.show_workspace("payloads"),
            "Ctrl+Shift+R": lambda: self.show_workspace("reports"),
            "Ctrl+Shift+O": self._open_projects,
            "Ctrl+R": self._refresh_current,
            "Escape": self._escape,
        }
        for sequence, action in shortcuts.items():
            shortcut = QShortcut(QKeySequence(sequence), self)
            shortcut.setContext(Qt.ShortcutContext.ApplicationShortcut)
            if callable(action):
                shortcut.activated.connect(action)
            else:
                shortcut.activated.connect(
                    lambda key=action: self.show_workspace(key))

    # ------------------------------------------------------------------ views
    def show_workspace(self, key: str) -> None:
        if key not in self._workspaces:
            try:
                workspace = create_workspace(key, self.ctx, self)
            except KeyError:
                return
            except Exception as exc:  # a broken workspace must not kill the app
                from .widgets.dialogs import show_details
                show_details(self, self.theme, f"{key.upper()} unavailable",
                             f"{type(exc).__name__}: {exc}")
                return
            workspace.set_theme(self.theme)
            self.stack.addWidget(workspace)
            self._workspaces[key] = workspace
        workspace = self._workspaces[key]
        self.stack.setCurrentWidget(workspace)
        for name, button in self.nav._buttons.items():
            button.set_active(name == key)
        self.nav._current = key
        if hasattr(workspace, "on_show"):
            try:
                workspace.on_show()
            except Exception:
                pass
        self.ctx.play("nav")
        self.ctx.set_status(f"{key.upper()} workspace", "ok")

    def _refresh_current(self) -> None:
        current = self.stack.currentWidget()
        if hasattr(current, "refresh"):
            current.refresh()
        self.ctx.notify("View refreshed", "info")

    def _escape(self) -> None:
        if self.isFullScreen():
            self.toggle_fullscreen()
        else:
            self.show_workspace("ops")

    def toggle_fullscreen(self) -> None:
        self.showNormal() if self.isFullScreen() else self.showFullScreen()

    # ------------------------------------------------------------------ dialogs
    def open_settings(self) -> None:
        dialog = SettingsDialog(self.ctx, self.theme, self)
        dialog.exec()
        dialog.deleteLater()

    def _open_projects(self) -> None:
        dialog = ProjectDialog(self.ctx, self.theme, self)
        if dialog.exec() == dialog.DialogCode.Accepted and dialog.chosen:
            self.ctx.select_project(dialog.chosen)
        dialog.deleteLater()

    # ------------------------------------------------------------------ events
    def _on_project_changed(self, project: dict) -> None:
        self.header.set_engagement(project.get("name", ""),
                                   project.get("scope_mode", "allowlist"),
                                   self._target_label())
        self._sync_header()
        current = self.stack.currentWidget()
        if hasattr(current, "refresh"):
            try:
                current.refresh()
            except Exception:
                pass

    def _target_label(self) -> str:
        dashboard = self._workspaces.get("ops")
        target = getattr(dashboard, "_target", "") if dashboard else ""
        return f"target {target}" if target else "target —"

    def _sync_header(self) -> None:
        state = self.ctx.approvals.auto_state()
        self.header.set_posture(bool(state.get("armed")), state.get("level", "OFF"))
        self.status.set_auto(state.get("level", "OFF"), state.get("tiers", []))
        self.status.set_pending(len(self.ctx.pending()))
        self._sync_model()

    def _sync_model(self) -> None:
        model = ""
        try:
            model = self.ctx.ai.default_model()
        except Exception:
            model = ""
        if not model:
            model = (self.ctx.config.get("ai.roles.general", "") or
                     self.ctx.config.get("ai.bitllm_model", "") or "")
        self.header.set_model(model)

    def _sync_approvals(self) -> None:
        pending = self.ctx.pending()
        self.status.set_pending(len(pending))
        channel = getattr(self.ctx, "approval_channel", None)
        try:
            armed = self.ctx.config.get("security.desktop_control", False) is True
        except Exception:
            armed = False
        self.status.set_control(armed, len(channel.waiting()) if channel else 0)
        self.nav.set_badge("approvals", len(pending))
        fresh = [request for request in pending
                 if request.id not in self._seen_approvals]
        for request in fresh[:3]:
            self._seen_approvals.add(request.id)
            self.toasts.show_toast(
                f"Approval required: {request.action[:90]}", "warn")
            self.ctx.play("approval")
        self._seen_approvals &= {request.id for request in pending}
        dashboard = self._workspaces.get("ops")
        if dashboard is not None and hasattr(dashboard, "refresh_approvals"):
            try:
                dashboard.refresh_approvals()
            except Exception:
                pass

    def _on_controller_event(self, topic: str, payload: Any) -> None:
        dashboard = self._workspaces.get("ops")
        if dashboard is not None and hasattr(dashboard, "on_bus_event"):
            try:
                dashboard.on_bus_event(topic, payload)
            except Exception:
                pass
        if topic == "approval":
            self._sync_approvals()
        elif topic == "approval-resolved":
            self._sync_approvals()
        elif topic == "operation":
            status = ""
            if isinstance(payload, dict):
                status = payload.get("status", "")
            self.status.set_status(status or "operation", "busy")
            self.ctx.operations_changed.emit()
        elif topic == "operation-finished":
            if isinstance(payload, dict):
                state = payload.get("status", "finished")
                tone = {"completed": "ok", "failed": "danger",
                        "stopped": "warn", "planned": "ok"}.get(state, "info")
                self.status.set_status(state, tone)
                self.toasts.show_toast(
                    f"Operation {state} in {payload.get('elapsed', 0):.1f}s", tone)
            self.ctx.operations_changed.emit()
            self._refresh_operations()
        elif topic == "error":
            self.toasts.show_toast(str(payload)[:180], "danger")
            self.status.set_status("error", "danger")
        elif topic == "metrics":
            self._last_metrics = payload
        elif topic == "plan":
            self.status.set_status("plan ready", "ok")
        self._sync_header()

    def _refresh_operations(self) -> None:
        dashboard = self._workspaces.get("ops")
        if dashboard is not None and hasattr(dashboard, "refresh_operations"):
            try:
                dashboard.refresh_operations()
            except Exception:
                pass

    def _drain_engine(self) -> None:
        try:
            events = self.ctx.engine.drain()
        except Exception:
            return
        dashboard = self._workspaces.get("ops")
        for topic, payload in events:
            if dashboard is not None and hasattr(dashboard, "on_bus_event"):
                try:
                    dashboard.on_bus_event(topic, payload)
                except Exception:
                    pass

    def _sample(self) -> None:
        try:
            sample = self.ctx.telemetry.sample()
        except Exception:
            return
        self._last_sample = sample
        self.status.update_sample(sample)
        dashboard = self._workspaces.get("ops")
        if dashboard is not None and hasattr(dashboard, "apply_sample"):
            try:
                dashboard.apply_sample(sample)
            except Exception:
                pass
        try:
            total = len(self.ctx.operations(limit=100))
            active = sum(1 for op in self.ctx.operations(limit=20)
                         if op.get("status") in ("working", "scanning",
                                                 "planning", "executing"))
            self.status.set_operations(active, total)
        except Exception:
            pass

    # ------------------------------------------------------------------ theme
    def set_theme(self, theme: Theme) -> None:
        self.theme = theme
        self.header.set_theme(theme)
        self.nav.set_theme(theme)
        self.status.set_theme(theme)
        self.toasts.set_theme(theme)
        for workspace in self._workspaces.values():
            if hasattr(workspace, "set_theme"):
                try:
                    workspace.set_theme(theme)
                except Exception:
                    pass
        self.update()

    # ------------------------------------------------------------------ close
    def closeEvent(self, event) -> None:  # noqa: N802
        if getattr(self, '_closing', False):
            super().closeEvent(event)
            return
        self._closing = True
        busy = False
        try:
            busy = self.controller.busy()
        except Exception:
            pass
        if busy:
            if not ask(self, self.theme, "Operation in progress",
                       "An operation is still running. Stopping it cancels pending "
                       "approvals and terminates the worker. Close anyway?",
                       "STOP & CLOSE", tone="danger"):
                event.ignore()
                return
        try:
            self._poll.stop()
            self._sample_timer.stop()
        except Exception:
            pass
        try:
            self.controller.stop()
            self.controller.wait(2.0)
        except Exception:
            pass
        try:
            self.controller.sink = self._previous_sink
        except Exception:
            pass
        try:
            self.ctx.engine.close()
        except Exception:
            pass
        super().closeEvent(event)

    # ------------------------------------------------------------------ paint
    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.fillRect(self.rect(), QColor(self.theme.palette.bg))
        painter.end()
