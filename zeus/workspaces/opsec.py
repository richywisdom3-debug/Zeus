"""OPSEC workspace: anonymity posture, leak checks and certificate probes."""
from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QSpinBox, QVBoxLayout, QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import Chip, MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from ..widgets.tasks import run_async
from .base import Workspace
from .gating import gated

MODES = ("direct", "tor", "proxy")


class OpsecWorkspace(Workspace):
    key = "opsec"
    label = "OPSEC"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        posture = Panel("Transit", self.theme, caption="opsec engine")
        grid = QGridLayout()
        grid.setHorizontalSpacing(SPACE["md"])
        grid.setVerticalSpacing(SPACE["xs"])
        self.mode = QComboBox()
        self.mode.addItems(list(MODES))
        self.region = QLineEdit()
        self.region.setPlaceholderText("proxy pool region (optional)")
        self.apply = QPushButton("APPLY")
        self.apply.setProperty("role", "primary")
        self.check = QPushButton("CHECK")
        self.check.setProperty("role", "ghost")
        self.status_chip = Chip("UNKNOWN", self.theme, "neutral")
        grid.addWidget(MicroLabel("MODE"), 0, 0)
        grid.addWidget(self.mode, 0, 1)
        grid.addWidget(MicroLabel("REGION"), 1, 0)
        grid.addWidget(self.region, 1, 1)
        grid.addWidget(self.apply, 0, 2)
        grid.addWidget(self.check, 1, 2)
        grid.addWidget(self.status_chip, 0, 3)
        posture.add_layout(grid)
        self.proxy_label = QLabel("proxy —")
        self.proxy_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse)
        self.proxy_label.setStyleSheet(
            f"color: {self.theme.palette.text_dim}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        posture.add(self.proxy_label)
        root.addWidget(posture)

        row = QHBoxLayout()
        row.setSpacing(SPACE["sm"])

        leak_panel = Panel("Leak guard", self.theme, caption="real egress test")
        self.leak_button = QPushButton("RUN LEAK CHECK")
        self.leak_button.setProperty("role", "primary")
        leak_panel.add(self.leak_button)
        self.leak_view = LogView(self.theme, max_blocks=600, wrap=True,
                                 timestamp=False, read_only=True)
        leak_panel.add(self.leak_view, 1)
        row.addWidget(leak_panel, 1)

        tls_panel = Panel("TLS probe", self.theme, caption="certificate facts")
        tls_form = QHBoxLayout()
        tls_form.setSpacing(SPACE["xs"])
        self.tls_host = QLineEdit()
        self.tls_host.setPlaceholderText("host")
        self.tls_port = QSpinBox()
        self.tls_port.setRange(1, 65535)
        self.tls_port.setValue(443)
        self.tls_button = QPushButton("PROBE")
        self.tls_button.setProperty("role", "ghost")
        tls_form.addWidget(self.tls_host, 1)
        tls_form.addWidget(self.tls_port)
        tls_form.addWidget(self.tls_button)
        tls_panel.add_layout(tls_form)
        self.tls_view = LogView(self.theme, max_blocks=400, wrap=True,
                                timestamp=False, read_only=True)
        tls_panel.add(self.tls_view, 1)
        row.addWidget(tls_panel, 1)
        root.addLayout(row, 1)

        audit_panel = Panel("Audit", self.theme, caption="opsec-relevant events")
        self.audit = LogView(self.theme, max_blocks=800, wrap=True, timestamp=False)
        audit_panel.add(self.audit, 1)
        root.addWidget(audit_panel, 1)

        self.apply.clicked.connect(self._apply)
        self.check.clicked.connect(self._check)
        self.leak_button.clicked.connect(self._leak)
        self.tls_button.clicked.connect(self._probe)

    def refresh(self) -> None:
        opsec = self.ctx.engine.opsec
        self.mode.setCurrentText(getattr(opsec, "mode", "direct"))
        self.region.setText(getattr(opsec, "region", "") or "")
        try:
            proxy = opsec.https_proxy()
        except Exception:
            proxy = ""
        self.proxy_label.setText(f"proxy {proxy or 'none'} · "
                                 f"http {opsec.http_proxy() or 'none'}")
        self._load_audit()

    def _load_audit(self) -> None:
        rows = self.ctx.db.query(
            "SELECT actor,event,detail,ts FROM audit WHERE event LIKE 'opsec%' "
            "OR event LIKE 'auto_approve%' OR event LIKE 'genome%' "
            "ORDER BY id DESC LIMIT 40")
        self.audit.clear_log()
        for row in reversed(rows):
            self.audit.append_line(f"{row['ts'][:19]}  {row['event']}  "
                                   f"{str(row['detail'])[:140]}", "dim", timestamp=False)

    def _apply(self) -> None:
        opsec = self.ctx.engine.opsec
        opsec.mode = self.mode.currentText()
        opsec.region = self.region.text().strip()
        self.ctx.db.audit("operator", "opsec.mode", {"mode": opsec.mode,
                                                     "region": opsec.region})
        self.refresh()
        self.notify(f"Transit mode {opsec.mode}", "ok")

    def _check(self) -> None:
        try:
            ok, message = self.ctx.engine.opsec.check()
        except Exception as exc:
            self.status_chip.set_text("ERROR", "danger")
            self.notify(str(exc), "danger")
            return
        self.status_chip.set_text("READY" if ok else "DEGRADED",
                                  "ok" if ok else "warn")
        self.notify(message, "ok" if ok else "warn")
        self.ctx.db.audit("operator", "opsec.check", {"ok": ok, "detail": message})

    def _leak(self) -> None:
        self.leak_button.setEnabled(False)
        self.leak_view.clear_log()
        self.leak_view.append_line("contacting egress and DNS endpoints…", "dim",
                                   timestamp=False)

        def done(result: dict) -> None:
            self.leak_button.setEnabled(True)
            for key, value in result.items():
                tone = "warn" if (isinstance(value, bool) and value) else "dim"
                self.leak_view.append_line(f"{key:<16}{value}", tone, timestamp=False)
            self.ctx.db.audit("operator", "opsec.leak_check", result)

        def failed(message: str) -> None:
            self.leak_button.setEnabled(True)
            self.leak_view.append_line(f"failed: {message}", "danger", timestamp=False)

        gated(self.ctx, self,
              action="Probe egress IP and DNS resolvers to detect leaks",
              tier="T1", category="opsec",
              reason="Outbound requests identify this host to third-party services.",
              evidence="Endpoints: api.ipify.org, cloudflare-dns.com",
              work=self.ctx.engine.leak_check, on_done=done, on_error=failed)

    def _probe(self) -> None:
        host = self.tls_host.text().strip()
        if not host:
            self.notify("Enter a host", "warn")
            return
        port = int(self.tls_port.value())
        self.tls_button.setEnabled(False)
        self.tls_view.clear_log()
        self.tls_view.append_line(f"connecting to {host}:{port}…", "dim", timestamp=False)

        def done(result: dict) -> None:
            self.tls_button.setEnabled(True)
            for key in ("ok", "version", "subject", "issuer", "expires", "error"):
                value = result.get(key, "")
                if value in ("", None):
                    continue
                tone = "danger" if key == "error" and value else "dim"
                self.tls_view.append_line(f"{key:<10}{value}", tone, timestamp=False)
            self.ctx.db.audit("operator", "opsec.cert_probe",
                              {"host": host, "port": port, "ok": result.get("ok")})

        def failed(message: str) -> None:
            self.tls_button.setEnabled(True)
            self.tls_view.append_line(f"failed: {message}", "danger", timestamp=False)

        gated(self.ctx, self,
              action=f"TLS certificate probe against {host}:{port}",
              tier="T1", target=host, category="opsec",
              reason="TLS handshakes to a target are an active, attributable action.",
              evidence="Engine cert_probe (verified context)",
              work=lambda: self.ctx.engine.cert_probe(host, port),
              on_done=done, on_error=failed)

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.status_chip.set_theme(theme)
        for view in (self.leak_view, self.tls_view, self.audit):
            view.set_theme(theme)
