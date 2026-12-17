"""CONTROL workspace: human-equivalent machine control, one approval per action.

Every button here goes through ``ctx.api`` -> ``ApiServer`` -> approval gate. A
press raises a request in the APPROVALS queue and the call parks until a human
answers it; nothing on this page can approve itself.
"""
from __future__ import annotations

import json
import threading

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFormLayout, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QPlainTextEdit, QPushButton, QSpinBox, QSplitter,
    QTabWidget, QVBoxLayout, QWidget,
)

from .base import Workspace


class _CallRunner(QObject):
    """Carry one worker-thread result back to the widget's own thread.

    Qt widgets may only be touched on the thread that owns them, so the worker
    emits a signal whose receiver lives on the workspace. The runner is kept
    alive by its signal connections until the worker finishes.
    """

    succeeded = Signal(str, str, object)
    failed = Signal(str, str, str)

    def __init__(self, owner: "ControlWorkspace", capability: str, method: str):
        super().__init__(owner)
        self.capability, self.method = capability, method
        self.succeeded.connect(owner._on_call_ok)
        self.failed.connect(owner._on_call_failed)
        owner._runners.append(self)

    def run(self, client, arguments):
        try:
            value = client.call(self.capability, self.method, **arguments)
        except Exception as exc:  # noqa: BLE001 - reported to the operator
            self.failed.emit(self.capability, self.method,
                             f"{type(exc).__name__}: {exc}")
            return
        self.succeeded.emit(self.capability, self.method, value)

    def release(self):
        """Drop this runner once its worker has delivered."""
        owner = self.parent()
        if owner is not None and self in getattr(owner, "_runners", ()):
            owner._runners.remove(self)
        self.deleteLater()


CAPABILITIES = (
    ("desktop.control", (
        "status", "foreground", "focus", "mouse_position", "mouse_move",
        "mouse_click", "mouse_drag", "mouse_scroll", "text", "key", "hotkey",
        "windows", "window_focus", "window_minimize", "window_maximize",
        "window_move", "window_close", "screenshot")),
    ("desktop.system", ("status", "processes", "kill", "open_app", "find_apps")),
    ("desktop.command", ("run",)),
)


class ControlWorkspace(Workspace):
    key = "control"
    label = "CONTROL"

    # ---- construction --------------------------------------------------
    def build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        self._exchanges = []
        self._runners: list[_CallRunner] = []
        self._apps: list[dict] = []
        self._windows: list[dict] = []
        self.tabs = QTabWidget(self)
        root.addWidget(self.tabs)
        self._input_tab()
        self._system_tab()
        self._screen_tab()
        self._approval_tab()
        self._log_tab()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1500)
        self.ctx.project_changed.connect(lambda _p: self.refresh())

    def _tab(self, title: str) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 8, 8, 8)
        self.tabs.addTab(page, title)
        return page

    def _input_tab(self):
        page = self._tab("POINTER / KEYBOARD")
        target_row = QHBoxLayout()
        target_row.addWidget(QLabel("Target window"))
        self.target_title = QLineEdit()
        self.target_title.setPlaceholderText(
            "part of the window title, e.g. Notepad — ZEUS focuses it and verifies "
            "the title before typing")
        target_row.addWidget(self.target_title, 2)
        self.target_pid = QSpinBox()
        self.target_pid.setRange(0, 999999)
        self.target_pid.setSpecialValueText("any pid")
        self.target_pid.setMaximumWidth(120)
        target_row.addWidget(QLabel("pid"))
        target_row.addWidget(self.target_pid)
        self.target_pick = QComboBox()
        self.target_pick.setMinimumWidth(220)
        self.target_pick.addItem("pick a window…", None)
        self.target_pick.activated.connect(self._pick_target)
        target_row.addWidget(self.target_pick)
        target_row.addWidget(QPushButton(
            "LIST WINDOWS", clicked=lambda: self._call("desktop.control", "windows")))
        target_row.addWidget(QPushButton(
            "READ FOREGROUND",
            clicked=lambda: self._call("desktop.control", "foreground")))
        page.layout().addLayout(target_row)
        note = QLabel(
            "Every key and click goes to the target above: it is focused, its title "
            "is read back, and the action is refused if the window is missing, "
            "ambiguous or does not come forward.")
        note.setWordWrap(True)
        page.layout().addWidget(note)

        grid = QGridLayout()
        form = QFormLayout()
        self.pointer_x = QSpinBox()
        self.pointer_x.setRange(0, 20000)
        self.pointer_y = QSpinBox()
        self.pointer_y.setRange(0, 20000)
        form.addRow("X", self.pointer_x)
        form.addRow("Y", self.pointer_y)
        grid.addLayout(form, 0, 0)
        buttons = QGridLayout()
        for column, (label, capability, method, extra) in enumerate((
            ("READ POINTER", "desktop.control", "mouse_position", {}),
            ("MOVE", "desktop.control", "mouse_move",
             lambda: {"x": self.pointer_x.value(), "y": self.pointer_y.value()}),
            ("LEFT CLICK HERE", "desktop.control", "mouse_click",
             lambda: {"x": self.pointer_x.value(), "y": self.pointer_y.value(),
                      "button": "left", "clicks": 1}),
            ("RIGHT CLICK HERE", "desktop.control", "mouse_click",
             lambda: {"x": self.pointer_x.value(), "y": self.pointer_y.value(),
                      "button": "right", "clicks": 1}),
            ("DOUBLE CLICK HERE", "desktop.control", "mouse_click",
             lambda: {"x": self.pointer_x.value(), "y": self.pointer_y.value(),
                      "button": "left", "clicks": 2}),
            ("SCROLL UP", "desktop.control", "mouse_scroll", lambda: {"amount": 3}),
            ("SCROLL DOWN", "desktop.control", "mouse_scroll", lambda: {"amount": -3}),
            ("DRAG FROM X,Y -> +200,+150", "desktop.control", "mouse_drag",
             lambda: {"x1": self.pointer_x.value(), "y1": self.pointer_y.value(),
                      "x2": self.pointer_x.value() + 200,
                      "y2": self.pointer_y.value() + 150}),
        )):
            button = QPushButton(label)
            button.clicked.connect(
                lambda _=False, c=capability, m=method, e=extra: self._call(
                    c, m, **{**(e() if callable(e) else dict(e)),
                             **self._target_args()}))
            buttons.addWidget(button, column // 2, column % 2)
        grid.addLayout(buttons, 0, 1)
        page.layout().addLayout(grid)

        keys = QHBoxLayout()
        self.key_name = QLineEdit("enter")
        self.key_name.setMaximumWidth(160)
        key_button = QPushButton("SEND KEY")
        key_button.clicked.connect(
            lambda: self._call("desktop.control", "key", name=self.key_name.text(),
                               **self._target_args()))
        self.hotkey_text = QLineEdit("ctrl+alt+t")
        self.hotkey_text.setMaximumWidth(160)
        hotkey_button = QPushButton("SEND HOTKEY")
        hotkey_button.clicked.connect(self._send_hotkey)
        keys.addWidget(QLabel("Key"))
        keys.addWidget(self.key_name)
        keys.addWidget(key_button)
        keys.addWidget(QLabel("Hotkey"))
        keys.addWidget(self.hotkey_text)
        keys.addWidget(hotkey_button)
        keys.addStretch(1)
        page.layout().addLayout(keys)

        typing = QVBoxLayout()
        self.text_payload = QPlainTextEdit()
        self.text_payload.setPlaceholderText(
            "Text typed into the TARGET window above, exactly as written (case, "
            "punctuation and Unicode are preserved). Nothing is typed until you "
            "approve it.")
        self.text_payload.setMaximumHeight(120)
        send = QPushButton("TYPE THIS TEXT INTO THE TARGET WINDOW")
        send.clicked.connect(self._send_text)
        typing.addWidget(self.text_payload)
        typing.addWidget(send)
        page.layout().addLayout(typing)

    def _target_args(self) -> dict:
        """The window arguments every keyboard and pointer action carries."""
        return {"title": self.target_title.text().strip(),
                "pid": int(self.target_pid.value())}

    def _filter_apps(self, *_args):
        """Show the installed programs that match the filter, newest index first."""
        text = self.app_filter.text().strip().lower()
        current = self.app_name.currentText()
        self.app_name.blockSignals(True)
        self.app_name.clear()
        rows = getattr(self, "_apps", []) or []
        shown = 0
        for row in rows:
            name = str(row.get("name", ""))
            if text and text not in name.lower():
                continue
            self.app_name.addItem(name)
            shown += 1
            if shown >= 400:
                break
        self.app_name.setEditText(current)
        self.app_name.blockSignals(False)

    def _launch_app(self):
        name = self.app_name.currentText().strip()
        if not name:
            self.notify("Name a program to launch", "warn")
            return
        self._call("desktop.system", "open_app", app=name)

    def _pick_target(self, index: int):
        data = self.target_pick.itemData(index)
        if isinstance(data, dict):
            self.target_title.setText(str(data.get("title", "")))
            self.target_pid.setValue(int(data.get("pid") or 0))

    def _send_text(self):
        self._call("desktop.control", "text", value=self.text_payload.toPlainText(),
                   **self._target_args())

    def _send_hotkey(self):
        keys = [part.strip() for part in
                self.hotkey_text.text().replace(" ", "").split("+") if part.strip()]
        if not keys:
            self.notify("Give a hotkey such as ctrl+alt+t", "warn")
            return
        self._call("desktop.control", "hotkey", keys=keys, **self._target_args())

    def _system_tab(self):
        page = self._tab("WINDOWS / PROCESSES")
        split = QSplitter(Qt.Orientation.Horizontal)
        windows_host = QWidget()
        windows_layout = QVBoxLayout(windows_host)
        windows_layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(QPushButton("LIST WINDOWS",
                                  clicked=lambda: self._call("desktop.control",
                                                             "windows")))
        row.addWidget(QLabel("Title"))
        self.window_title = QLineEdit()
        row.addWidget(self.window_title, 1)
        windows_layout.addLayout(row)
        self.window_list = QListWidget()
        self.window_list.currentItemChanged.connect(self._pick_window)
        windows_layout.addWidget(self.window_list)
        actions = QGridLayout()
        for index, (label, method) in enumerate((
            ("FOCUS", "window_focus"), ("MINIMISE", "window_minimize"),
            ("MAXIMISE", "window_maximize"), ("CLOSE", "window_close"),
            ("MOVE TO 100,100", "window_move"),
        )):
            button = QPushButton(label)
            if method == "window_move":
                button.clicked.connect(
                    lambda _=False: self._call("desktop.control", "window_move",
                                               title=self.window_title.text(),
                                               x=100, y=100))
            else:
                button.clicked.connect(
                    lambda _=False, m=method: self._call(
                        "desktop.control", m, title=self.window_title.text()))
            actions.addWidget(button, index // 3, index % 3)
        windows_layout.addLayout(actions)
        split.addWidget(windows_host)

        processes_host = QWidget()
        processes_layout = QVBoxLayout(processes_host)
        processes_layout.setContentsMargins(0, 0, 0, 0)
        prow = QHBoxLayout()
        prow.addWidget(QPushButton("LIST PROCESSES",
                                   clicked=lambda: self._call("desktop.system",
                                                              "processes", limit=200)))
        self.kill_button = QPushButton("END SELECTED PROCESS")
        self.kill_button.clicked.connect(self._kill_selected)
        prow.addWidget(self.kill_button)
        processes_layout.addLayout(prow)
        self.process_list = QListWidget()
        processes_layout.addWidget(self.process_list)
        launcher = QFormLayout()
        self.app_name = QComboBox()
        self.app_name.setEditable(True)
        self.app_name.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.app_name.setMinimumWidth(260)
        self.app_name.lineEdit().setPlaceholderText(
            "type a program name, e.g. notepad, vlc, chrome")
        self.app_filter = QLineEdit()
        self.app_filter.setPlaceholderText("filter installed programs")
        self.app_filter.textChanged.connect(self._filter_apps)
        launcher.addRow("Launch", self.app_name)
        launcher.addRow("Filter", self.app_filter)
        self.app_note = QLabel(
            "Programs come from the Start Menu, PATH and the registry. ZEUS starts "
            "exactly one match, never a shell, and focuses the window it opened.")
        self.app_note.setWordWrap(True)
        launcher.addRow(self.app_note)
        launch_row = QHBoxLayout()
        launch = QPushButton("LAUNCH PROGRAM")
        launch.clicked.connect(self._launch_app)
        rescan = QPushButton("RESCAN PROGRAMS")
        rescan.clicked.connect(lambda: self._call("desktop.system", "find_apps",
                                                  refresh=True))
        launch_row.addWidget(launch)
        launch_row.addWidget(rescan)
        launch_row.addStretch(1)
        launcher.addRow(launch_row)
        processes_layout.addLayout(launcher)
        command_row = QHBoxLayout()
        self.command_text = QLineEdit()
        self.command_text.setPlaceholderText("one local command, refused if irreversible")
        command_row.addWidget(self.command_text, 1)
        run_button = QPushButton("RUN COMMAND")
        run_button.clicked.connect(self._run_command)
        command_row.addWidget(run_button)
        processes_layout.addLayout(command_row)
        split.addWidget(processes_host)
        split.setSizes([420, 420])
        page.layout().addWidget(split)

    def _screen_tab(self):
        page = self._tab("SCREEN")
        row = QHBoxLayout()
        self.region = QLineEdit()
        self.region.setPlaceholderText("full screen, or x,y,w,h")
        row.addWidget(self.region, 1)
        capture = QPushButton("CAPTURE SCREENSHOT")
        capture.clicked.connect(
            lambda: self._call("desktop.control", "screenshot",
                               region=self.region.text()))
        row.addWidget(capture)
        page.layout().addLayout(row)
        self.screenshot_label = QLabel("No capture yet.")
        self.screenshot_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.screenshot_label.setMinimumHeight(240)
        self.screenshot_label.setStyleSheet(
            "border: 1px solid #2a2f35; color: #6b7480;")
        page.layout().addWidget(self.screenshot_label, 1)

    def _approval_tab(self):
        page = self._tab("APPROVALS / STATUS")
        self.status_label = QLabel("Connecting…")
        self.status_label.setWordWrap(True)
        page.layout().addWidget(self.status_label)
        row = QHBoxLayout()
        self.enable_box = QCheckBox("Enable desktop control (security.desktop_control)")
        self.enable_box.setChecked(self._enabled())
        self.enable_box.toggled.connect(self._toggle_enabled)
        row.addWidget(self.enable_box)
        row.addWidget(QPushButton("SHOW SETTINGS FILE",
                                  clicked=self._show_settings_file))
        row.addStretch(1)
        page.layout().addLayout(row)
        self.waiting_list = QListWidget()
        page.layout().addWidget(self.waiting_list, 1)
        self.capability_list = QListWidget()
        page.layout().addWidget(self.capability_list, 1)

    def _log_tab(self):
        page = self._tab("RESULT LOG")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        page.layout().addWidget(self.log)

    # ---- plumbing ------------------------------------------------------
    def _client(self):
        """The boundary client, or None with a logged reason."""
        client = getattr(self.ctx, "api", None)
        if client is None:
            self._record("boundary unavailable: " + str(
                getattr(self.ctx, "api_error", "ctx.api is None")))
        return client

    def _record(self, message: str):
        self.log.appendPlainText(message)

    def _call(self, capability: str, method: str, **arguments):
        """Ask the boundary. It decides, gates, runs and audits."""
        client = self._client()
        if client is None:
            return
        self._record(f"→ {capability}.{method} {json.dumps(arguments, default=str)}")
        runner = _CallRunner(self, capability, method)
        threading.Thread(
            target=runner.run, args=(client, arguments), daemon=True,
            name=f"zeus-control-{method}").start()

    def _on_call_ok(self, capability: str, method: str, value):
        self._record(f"← {capability}.{method} ok: "
                     f"{json.dumps(value, default=str)[:1500]}")
        self._handle_result(capability, method, value)

    def _on_call_failed(self, capability: str, method: str, detail: str):
        self._record(f"← {capability}.{method} refused: {detail}")
        self.ctx.notify(f"{capability}.{method}: {detail}", "warn")

    def _handle_result(self, capability: str, method: str, value):
        if method == "windows" and isinstance(value, list):
            self._windows = value
            self.window_list.clear()
            self.target_pick.clear()
            self.target_pick.addItem("pick a window…", None)
            for row in value:
                item = QListWidgetItem(f"[{row.get('pid')}] {row.get('title')}")
                item.setData(Qt.ItemDataRole.UserRole, row.get("title", ""))
                self.window_list.addItem(item)
                self.target_pick.addItem(f"[{row.get('pid')}] {row.get('title')}",
                                         {"title": row.get("title", ""),
                                          "pid": row.get("pid", 0)})
        elif method == "foreground" and isinstance(value, dict):
            self._record(f"foreground: [{value.get('pid')}] {value.get('title')}")
            if value.get("title"):
                self.target_title.setText(str(value["title"]))
                self.target_pid.setValue(int(value.get("pid") or 0))
        elif method == "find_apps" and isinstance(value, list):
            self._apps = value
            self._filter_apps()
        elif method == "open_app" and isinstance(value, dict):
            window = value.get("window") or {}
            if window.get("title"):
                self.target_title.setText(str(window["title"]))
                self.target_pid.setValue(int(window.get("pid") or 0))
            warning = value.get("window_warning")
            if warning:
                self._record(f"launch warning: {warning}")
                self.ctx.notify(str(warning), "warn")
            else:
                self._record(f"launched {value.get('label')} (pid {value.get('pid')}), "
                             f"target set to {value.get('window', {}).get('title')}")
        elif method == "processes" and isinstance(value, list):
            self._processes = value
            self.process_list.clear()
            for row in value[:400]:
                item = QListWidgetItem(f"{row.get('pid')} · {row.get('name')} · "
                                       f"{row.get('memory_mb')} MB")
                item.setData(Qt.ItemDataRole.UserRole, row.get("pid"))
                self.process_list.addItem(item)
        elif method == "screenshot" and isinstance(value, dict):
            self._show_screenshot(value.get("path", ""))
        elif method == "status" and isinstance(value, dict):
            self.status_label.setText(json.dumps(value, indent=2)[:4000])
        self._exchanges.append((capability, method, value))

    def _kill_selected(self):
        item = self.process_list.currentItem()
        if item is None:
            self.notify("Select a process first", "warn")
            return
        pid = item.data(Qt.ItemDataRole.UserRole)
        if not self.confirm("END PROCESS",
                            f"Terminate PID {pid}? This cannot be undone.", "END IT"):
            return
        self._call("desktop.system", "kill", pid=int(pid))

    def _run_command(self):
        text = self.command_text.text()
        if not text:
            return
        if not self.confirm("RUN COMMAND", f"Run this once?\n\n{text}", "RUN IT"):
            return
        self._call("desktop.command", "run", command=text)

    def _pick_window(self, item, _previous=None):
        if item is not None:
            self.window_title.setText(item.data(Qt.ItemDataRole.UserRole) or "")

    def _show_screenshot(self, path: str):
        self._screenshot_path = path
        if not path:
            self.screenshot_label.setText("Capture failed: no path returned.")
            return
        from PySide6.QtGui import QPixmap
        pixmap = QPixmap(path)
        if pixmap.isNull():
            self.screenshot_label.setText(f"Capture saved but unreadable: {path}")
            return
        self.screenshot_label.setPixmap(pixmap.scaled(
            900, 520, Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation))
        self.screenshot_label.setToolTip(path)

    def _enabled(self) -> bool:
        try:
            return self.ctx.config.get("security.desktop_control", False) is True
        except Exception:
            return False

    def _toggle_enabled(self, checked: bool):
        self.ctx.config.set("security.desktop_control", bool(checked))
        state = "enabled" if checked else "disabled"
        self.ctx.notify(f"Desktop control {state}. Every action still needs approval.",
                        "ok" if checked else "warn")
        self._record(f"settings -> security.desktop_control = {bool(checked)}")

    def _show_settings_file(self):
        path = getattr(self.ctx.config, "path", None)
        self._record(f"settings file: {path}")

    def refresh(self):
        """Live gate state, read through the boundary where one exists."""
        channel = getattr(self.ctx, "approval_channel", None)
        snapshot = channel.snapshot() if channel is not None else {}
        self.waiting_list.clear()
        for row in snapshot.get("waiting") or []:
            self.waiting_list.addItem(
                f"{row['capability']} · {json.dumps(row['arguments'], default=str)[:160]}")
        self.status_label.setText(
            f"channel: {'connected' if snapshot.get('connected') else 'MISSING'}"
            f" · raised {snapshot.get('raised', 0)}"
            f" · granted {snapshot.get('granted', 0)}"
            f" · refused {snapshot.get('denied', 0)}"
            f" · waiting {self.waiting_list.count()}"
            + (f"\nlast error: {snapshot['last_error']}"
               if snapshot.get("last_error") else ""))
        client = getattr(self.ctx, "api", None)
        if client is None:
            return
        if self.tabs.currentIndex() == 3:
            try:
                catalogue = client.catalogue()
            except Exception:
                return
            if self.capability_list.count() != len(catalogue):
                self.capability_list.clear()
                for row in catalogue:
                    if not row["capability"].startswith("desktop."):
                        continue
                    mark = "✓" if row["granted"] else "·"
                    gate = "APPROVAL" if row["requires_human"] else "open"
                    self.capability_list.addItem(
                        f"{mark} {row['capability']} · {gate} · "
                        f"{len(row['methods'])} methods")

    def closeEvent(self, event):
        self.timer.stop()
        super().closeEvent(event)
