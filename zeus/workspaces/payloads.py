"""PAYLOADS workspace: render, inspect and stage payloads under approval."""
from __future__ import annotations

import subprocess
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QPushButton, QSplitter, QSpinBox, QVBoxLayout, QWidget,
)

from ..constants import data_dir
from ..theme import SPACE, Theme
from ..widgets.common import Chip, MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from ..widgets.tasks import run_async
from .base import Workspace
from .gating import gated


class PayloadsWorkspace(Workspace):
    key = "payloads"
    label = "PAYLOADS"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        setup = Panel("Callback", self.theme, caption="lhost / lport")
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        self.lhost = QLineEdit()
        self.lhost.setPlaceholderText("attacker address reachable by the target")
        self.lport = QSpinBox()
        self.lport.setRange(1, 65535)
        self.lport.setValue(4444)
        self.detect = QPushButton("DETECT LOCAL")
        self.detect.setProperty("role", "ghost")
        self.listen_button = QPushButton("START LISTENER")
        self.listen_button.setProperty("role", "primary")
        self.stop_button = QPushButton("STOP LISTENER")
        self.stop_button.setProperty("role", "ghost")
        self.stop_button.setEnabled(False)
        grid.addWidget(MicroLabel("LHOST"), 0, 0)
        grid.addWidget(self.lhost, 0, 1, 1, 3)
        grid.addWidget(MicroLabel("LPORT"), 1, 0)
        grid.addWidget(self.lport, 1, 1)
        grid.addWidget(self.detect, 1, 3)
        grid.addWidget(self.listen_button, 2, 0, 1, 2)
        grid.addWidget(self.stop_button, 2, 2, 1, 2)
        setup.add_layout(grid)
        self.listener_label = QLabel("listener: stopped")
        self.listener_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        self.listener_label.setStyleSheet(
            f"color: {self.theme.palette.text_dim}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        setup.add(self.listener_label)
        session_row = QHBoxLayout()
        session_row.setSpacing(SPACE["xs"])
        self.session_combo = QComboBox()
        self.session_combo.setMinimumWidth(150)
        self.session_combo.setEnabled(False)
        self.send_input = QLineEdit()
        self.send_input.setPlaceholderText("command for the selected callback session")
        self.send_input.setEnabled(False)
        self.send_button = QPushButton("SEND")
        self.send_button.setProperty("role", "ghost")
        self.send_button.setEnabled(False)
        session_row.addWidget(MicroLabel("SESSION"))
        session_row.addWidget(self.session_combo)
        session_row.addWidget(self.send_input, 1)
        session_row.addWidget(self.send_button)
        setup.add_layout(session_row)
        root.addWidget(setup)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        catalogue_panel = Panel("Catalogue", self.theme, caption="engine renderers")
        self.kinds = QListWidget(catalogue_panel.body)
        self.kinds.setAlternatingRowColors(False)
        catalogue_panel.add(self.kinds, 1)
        splitter.addWidget(catalogue_panel)

        preview_panel = Panel("Payload", self.theme, caption="rendered")
        self.preview = LogView(self.theme, max_blocks=400, wrap=True, timestamp=False,
                               read_only=True)
        preview_panel.add(self.preview, 1)
        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE["xs"])
        self.copy_button = QPushButton("COPY")
        self.copy_button.setProperty("role", "ghost")
        self.stage_button = QPushButton("STAGE ALL")
        self.stage_button.setProperty("role", "primary")
        self.msf_button = QPushButton("MSFVENOM")
        self.msf_button.setProperty("role", "danger")
        buttons.addWidget(self.copy_button)
        buttons.addStretch(1)
        buttons.addWidget(self.msf_button)
        buttons.addWidget(self.stage_button)
        preview_panel.add_layout(buttons)
        self.msf_kind = QComboBox()
        self.msf_kind.addItems(["linux-x64", "win-x64", "php"])
        preview_panel.add(self.msf_kind)
        splitter.addWidget(preview_panel)
        splitter.setSizes([260, 720])
        root.addWidget(splitter, 1)

        log_panel = Panel("Output", self.theme, caption="engine events")
        self.log = LogView(self.theme, max_blocks=1500, wrap=True)
        log_panel.add(self.log, 1)
        root.addWidget(log_panel, 1)

        self.path_chip = Chip("STAGING: —", self.theme, "neutral")
        root.addWidget(self.path_chip)

        self._kinds: list[str] = []
        self._listener_seen: dict[str, int] = {}
        self._session_ids: tuple[str, ...] = ()
        self.detect.clicked.connect(self._detect_local)
        self.kinds.currentTextChanged.connect(self._render_selected)
        self.lhost.textChanged.connect(self._render_selected)
        self.lport.valueChanged.connect(self._render_selected)
        self.copy_button.clicked.connect(self._copy)
        self.stage_button.clicked.connect(self._stage)
        self.msf_button.clicked.connect(self._msfvenom)
        self.listen_button.clicked.connect(self._start_listener)
        self.stop_button.clicked.connect(self._stop_listener)
        self.send_button.clicked.connect(self._send_listener)
        self.send_input.returnPressed.connect(self._send_listener)
        self._listener_timer = QTimer(self)
        self._listener_timer.setInterval(750)
        self._listener_timer.timeout.connect(self._poll_listener)
        self._listener_timer.start()
        self._load_catalogue()
        self._detect_local()

    # ---- catalogue ----
    def _load_catalogue(self) -> None:
        try:
            shells = dict(self.ctx.engine.engine.SHELLS)
            msf = dict(self.ctx.engine.engine.MSF)
        except Exception:
            shells, msf = {}, {}
        self._kinds = list(shells)
        self.kinds.clear()
        for kind in self._kinds:
            item = QListWidgetItem(kind)
            item.setToolTip(f"{(shells.get(kind) or '')[:200]}")
            self.kinds.addItem(item)
        self.log.append_line(
            f"[catalogue] {len(shells)} scripted payloads, {len(msf)} msfvenom formats",
            "dim")
        if self._kinds:
            self.kinds.setCurrentRow(0)
        self.msf_kind.clear()
        self.msf_kind.addItems(list(msf) or ["linux-x64", "win-x64", "php"])

    def _params(self) -> tuple[str, int] | None:
        host = self.lhost.text().strip()
        port = int(self.lport.value())
        if not host:
            self.notify("Set LHOST before rendering", "warn")
            return None
        self._refresh_listener_label()
        return host, port

    def _render_selected(self, *_args) -> None:
        params = self._params()
        kind = self.kinds.currentItem().text() if self.kinds.currentItem() else ""
        if not params or not kind:
            return
        host, port = params
        try:
            rendered = self.ctx.engine.payloads(host, port).get(kind, "")
        except Exception as exc:
            self.preview.set_text(f"render failed: {exc}")
            return
        self.preview.clear_log()
        self.preview.append_line(rendered, "text", timestamp=False)
        self.preview.append_line("", "dim", timestamp=False)
        self.preview.append_line(
            "Scripted payloads are inert text until executed on a target. Staging or "
            "generating a binary is recorded and approved.", "dim", timestamp=False)

    def _detect_local(self) -> None:
        best = ""
        try:
            for interface in self.ctx.telemetry.interfaces():
                address = interface.get("ipv4") or ""
                if address and not address.startswith("127."):
                    best = address
                    if not interface["name"].lower().startswith(("lo", "docker", "veth")):
                        break
        except Exception:
            best = ""
        if best:
            self.lhost.setText(best)
            self.log.append_line(f"[detect] using {best} from host interfaces", "ok")
        else:
            self.log.append_line("[detect] no non-loopback IPv4 interface found", "warn")

    def _copy(self) -> None:
        from PySide6.QtWidgets import QApplication
        text = self.preview.toPlainText()
        if not text:
            return
        QApplication.clipboard().setText(text)
        self.notify("Payload copied to clipboard", "ok")

    # ---- native callback listener ----
    def _refresh_listener_label(self) -> None:
        try:
            status = self.ctx.engine.listener_status()
        except Exception as exc:
            self.listener_label.setText(f"listener: unavailable ({exc})")
            return
        if status.get("running"):
            self.listener_label.setText(
                f"listener: {status.get('host') or '0.0.0.0'}:{status.get('port')} "
                f"({status.get('mode') or 'direct'}, native Python socket)")
        else:
            self.listener_label.setText("listener: stopped")

    def _set_listener_controls(self, running: bool) -> None:
        self.listen_button.setEnabled(not running)
        self.stop_button.setEnabled(running)

    def _start_listener(self) -> None:
        port = int(self.lport.value())
        self.listen_button.setEnabled(False)
        run_async(self, lambda: self.ctx.engine.start_listener(port=port),
                  self._listener_started, self._listener_failed,
                  name="zeus-listener-start")

    def _listener_started(self, result: dict) -> None:
        if result.get("ok"):
            self._set_listener_controls(True)
            self._refresh_listener_label()
            self.log.append_line(
                f"[listener] bound {result.get('host')}:{result.get('port')} "
                f"({result.get('mode')})", "ok")
            self.notify(f"Listener bound on {result.get('host')}:{result.get('port')}",
                        "ok")
        else:
            self._set_listener_controls(False)
            self._refresh_listener_label()
            self.log.append_line(
                f"[listener] failed: {result.get('message')}", "danger")
            self.notify(result.get("message") or "listener failed", "danger")

    def _listener_failed(self, error: str) -> None:
        self._set_listener_controls(False)
        self.log.append_line(f"[listener] error: {error}", "danger")
        self.notify("listener error; see output", "danger")

    def _stop_listener(self) -> None:
        self.stop_button.setEnabled(False)
        run_async(self, self.ctx.engine.stop_listener,
                  self._listener_stopped, self._listener_failed,
                  name="zeus-listener-stop")

    def _listener_stopped(self, result: dict) -> None:
        self._set_listener_controls(False)
        self._refresh_listener_label()
        self.session_combo.clear()
        self.session_combo.setEnabled(False)
        self.send_input.setEnabled(False)
        self.send_button.setEnabled(False)
        self._session_ids = ()
        self.log.append_line("[listener] stopped", "dim")
        self.notify("Listener stopped", "ok")

    def _poll_listener(self) -> None:
        try:
            status = self.ctx.engine.listener_status()
        except Exception:
            return
        running = bool(status.get("running"))
        self._set_listener_controls(running)
        self._refresh_listener_label()
        sessions = list(status.get("sessions") or [])
        ids = tuple(str(s.get("id") or "") for s in sessions)
        if ids != self._session_ids:
            current = self.session_combo.currentData()
            self._session_ids = ids
            self.session_combo.blockSignals(True)
            self.session_combo.clear()
            for session in sessions:
                sid = str(session.get("id") or "")
                peer = str(session.get("peer") or "")
                self.session_combo.addItem(f"{sid} {peer}".strip(), sid)
            if current in ids:
                self.session_combo.setCurrentIndex(ids.index(current))
            self.session_combo.blockSignals(False)
        has_sessions = bool(sessions)
        self.session_combo.setEnabled(has_sessions)
        self.send_input.setEnabled(has_sessions)
        self.send_button.setEnabled(has_sessions)
        for session in sessions:
            sid = str(session.get("id") or "")
            if not sid:
                continue
            text = self.ctx.engine.listener_received(sid)
            previous = self._listener_seen.get(sid, 0)
            if len(text) > previous:
                chunk = text[previous:].strip()
                if chunk:
                    self.log.append_line(f"[{sid}] {chunk}", "text")
                self._listener_seen[sid] = len(text)

    def _send_listener(self) -> None:
        sid = str(self.session_combo.currentData() or "")
        data = self.send_input.text()
        if not sid or not data:
            self.notify("Select a session and type a command", "warn")
            return
        try:
            result = self.ctx.engine.listener_send(sid, data)
        except Exception as exc:
            self.notify(f"send failed: {exc}", "danger")
            return
        if result.get("ok"):
            self.log.append_line(f"[{sid}] >> {data}", "ok")
            self.send_input.clear()
        else:
            self.notify(result.get("message") or "send failed", "danger")

    # ---- staging (gated) ----
    def _stage(self) -> None:
        params = self._params()
        if not params:
            return
        host, port = params
        gated(
            self.ctx, self,
            action=f"Write all scripted payloads for {host}:{port} to the staging directory",
            tier="T3", target=host, category="payload",
            reason="Generating callback artefacts on disk is a deliberate, auditable step.",
            evidence=f"Renderer: engine PayloadFactory\nCallback: {host}:{port}\n"
                     f"Output: {data_dir() / 'engine' / 'payloads'}",
            rollback="Delete the generated files; nothing on any target is modified.",
            work=lambda: self.ctx.engine.write_payloads(host, port),
            on_done=self._staged)

    def _staged(self, paths) -> None:
        names = [Path(path).name for path in paths]
        self.log.append_line(f"[staged] {len(names)} files: {', '.join(names)}", "ok")
        self.path_chip.set_text(f"STAGED {len(names)} FILES", "ok")
        self.notify(f"{len(names)} payload files staged", "ok")
        self.ctx.play("complete")

    def _msfvenom(self) -> None:
        params = self._params()
        if not params:
            return
        host, port = params
        kind = self.msf_kind.currentText()
        if not self.ctx.engine.engine.have("msfvenom"):
            self.notify("msfvenom is not installed on this host", "danger")
            self.log.append_line("[msfvenom] binary not found in PATH", "danger")
            return
        argv, out_path = self.ctx.engine.msfvenom(kind, host, port)

        def build():
            result = subprocess.run(argv, capture_output=True, text=True, timeout=300)
            return result, out_path

        def done(result) -> None:
            completed, path = result
            if completed.returncode == 0:
                self.log.append_line(f"[msfvenom] built {path}", "ok")
                self.notify(f"Binary built: {path}", "ok")
            else:
                self.log.append_line(
                    f"[msfvenom] exit {completed.returncode}: "
                    f"{(completed.stderr or completed.stdout)[:400]}", "danger")
                self.notify("msfvenom failed; see output panel", "danger")

        gated(
            self.ctx, self,
            action=f"Generate {kind} meterpreter payload via msfvenom for {host}:{port}",
            tier="T3", target=host, category="payload",
            reason="Compiling an implant binary is a high-consequence, auditable action.",
            evidence="Command: " + " ".join(argv),
            rollback=f"Delete {out_path}.",
            work=build, on_done=done)

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for view in (self.preview, self.log):
            view.set_theme(theme)
        self.path_chip.set_theme(theme)
