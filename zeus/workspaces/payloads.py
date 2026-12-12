"""PAYLOADS workspace: render, inspect and stage payloads under approval."""
from __future__ import annotations

import subprocess
from pathlib import Path

from PySide6.QtCore import Qt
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
        grid.addWidget(MicroLabel("LHOST"), 0, 0)
        grid.addWidget(self.lhost, 0, 1, 1, 3)
        grid.addWidget(MicroLabel("LPORT"), 1, 0)
        grid.addWidget(self.lport, 1, 1)
        grid.addWidget(self.detect, 1, 3)
        setup.add_layout(grid)
        self.listener_label = QLabel("listener command: —")
        self.listener_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        self.listener_label.setStyleSheet(
            f"color: {self.theme.palette.text_dim}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        setup.add(self.listener_label)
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
        self.detect.clicked.connect(self._detect_local)
        self.kinds.currentTextChanged.connect(self._render_selected)
        self.lhost.textChanged.connect(self._render_selected)
        self.lport.valueChanged.connect(self._render_selected)
        self.copy_button.clicked.connect(self._copy)
        self.stage_button.clicked.connect(self._stage)
        self.msf_button.clicked.connect(self._msfvenom)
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
        self.listener_label.setText(f"listener command: nc -lvnp {port}  "
                                    f"(run in your own terminal)")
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
