"""TERMINAL workspace: gated operator console with a fixed, real verb set."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace
from .gating import gated

VERBS = {
    "help": "list available verbs",
    "status": "engagement posture and pending approvals",
    "scope": "print the authorised allow and deny lists",
    "audit": "verify the audit hash chain",
    "findings": "severity counts for this engagement",
    "genome": "print planner genome values",
    "probe <host>[:port]": "normalise a target and read its TLS certificate",
    "scan <host> [timeout]": "tier-1 connect scan, then planner expansion",
    "payloads <lhost> <lport>": "preview the payload catalogue (no files written)",
    "stage <lhost> <lport>": "tier-3 write of staged payloads to the data directory",
    "leak": "tier-1 egress and DNS leak test",
    "vpn status": "tunnel status, interfaces and recent OpenVPN log",
    "vpn route <host>": "show which interface a target address routes through",
    "vpn up <config> [auth]": "tier-4 start OpenVPN .ovpn or WireGuard .conf",
    "vpn down": "tier-4 stop the recorded tunnel",
    "clear": "clear this console",
}

HISTORY_LIMIT = 200


class TerminalWorkspace(Workspace):
    key = "terminal"
    label = "TERMINAL"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        self.console_panel = Panel("Operator console", self.theme,
                                   caption="gated verbs · no raw shell")
        self.log = LogView(self.theme, max_blocks=4000, wrap=True, timestamp=True)
        self.console_panel.add(self.log, 1)

        row = QHBoxLayout()
        row.setSpacing(SPACE["xs"])
        prompt = MicroLabel("zeus ›")
        self.input = QLineEdit()
        self.input.setPlaceholderText("type a verb, or `help`")
        self.input.setStyleSheet(
            f"QLineEdit {{ background-color: {self.theme.palette.terminal_bg};"
            f" border: 1px solid {self.theme.palette.border};"
            f" font-family: '{self.theme.typography.mono}';"
            f" font-size: {self.theme.typography.body_size}pt;"
            f" padding: 6px 8px; }}")
        self.send = QPushButton("RUN")
        self.send.setProperty("role", "primary")
        row.addWidget(prompt)
        row.addWidget(self.input, 1)
        row.addWidget(self.send)
        self.console_panel.add_layout(row)

        verbs_panel = Panel("Verbs", self.theme, caption="every entry reaches real code")
        for verb, description in VERBS.items():
            line = QHBoxLayout()
            line.setSpacing(SPACE["sm"])
            label = MicroLabel(verb)
            label.setStyleSheet(
                f"color: {self.theme.palette.primary}; font-family:"
                f" '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.micro_size}pt;")
            text = MicroLabel(description)
            text.setStyleSheet(
                f"color: {self.theme.palette.text_dim}; font-size:"
                f" {self.theme.typography.micro_size}pt;")
            label.setMinimumWidth(210)
            line.addWidget(label)
            line.addWidget(text)
            line.addStretch(1)
            verbs_panel.add_layout(line)
        root.addWidget(self.console_panel, 3)
        root.addWidget(verbs_panel, 2)

        self._history: list[str] = []
        self._cursor = 0
        self._busy = False
        self.input.returnPressed.connect(self._submit)
        self.send.clicked.connect(self._submit)
        self.input.installEventFilter(self)

    def refresh(self) -> None:
        if self.log.toPlainText().strip():
            return
        self.log.append_line("ZEUS operator console ready", "info")
        project = self.ctx.project()
        self.log.append_line(f"engagement: {project.get('name', '—')} · "
                             f"scope mode {project.get('scope_mode', 'allowlist')}",
                             "dim")
        self.log.append_line("type `help` for the verb list", "dim")

    # ---- input plumbing ----
    def eventFilter(self, obj, event):  # noqa: N802
        if obj is self.input and event.type() == event.Type.KeyPress:
            key = event.key()
            if key == Qt.Key.Key_Up and self._history:
                self._cursor = max(0, self._cursor - 1)
                self.input.setText(self._history[self._cursor])
                return True
            if key == Qt.Key.Key_Down and self._history:
                self._cursor = min(len(self._history), self._cursor + 1)
                self.input.setText("" if self._cursor == len(self._history)
                                   else self._history[self._cursor])
                return True
        return super().eventFilter(obj, event)

    def _submit(self) -> None:
        line = self.input.text().strip()
        if not line or self._busy:
            return
        self.input.clear()
        self._history.append(line)
        self._cursor = len(self._history)
        self.log.append_line(f"zeus › {line}", "accent")
        self._dispatch(line)

    def _dispatch(self, line: str) -> None:
        parts = line.split()
        verb = parts[0].lower()
        args = parts[1:]
        if verb == "help":
            for name, description in VERBS.items():
                self.log.append_line(f"  {name:<26}{description}", "dim", timestamp=False)
            return
        if verb == "clear":
            self.log.clear_log()
            return
        if verb == "status":
            self._status()
            return
        if verb == "scope":
            project = self.ctx.project()
            self.log.append_line(f"mode      {project.get('scope_mode')}", "dim",
                                 timestamp=False)
            self.log.append_line(f"allow     {', '.join(project.get('allow', [])) or '—'}",
                                 "dim", timestamp=False)
            self.log.append_line(f"deny      {', '.join(project.get('deny', [])) or '—'}",
                                 "dim", timestamp=False)
            return
        if verb == "audit":
            ok, length = self.ctx.db.verify_audit()
            self.log.append_line(f"audit chain {'intact' if ok else 'BROKEN'} · "
                                 f"{length} records", "ok" if ok else "danger")
            return
        if verb == "findings":
            findings = self.ctx.findings(limit=1000)
            counts: dict[str, int] = {}
            for finding in findings:
                counts[finding.get("severity", "info")] = counts.get(
                    finding.get("severity", "info"), 0) + 1
            self.log.append_line(" · ".join(f"{k} {v}" for k, v in sorted(counts.items()))
                                 or "no findings recorded", "dim", timestamp=False)
            return
        if verb == "genome":
            genome = self.ctx.engine.genome
            for name, value in genome.genes.items():
                self.log.append_line(f"  {name:<18}{value}", "dim", timestamp=False)
            return
        if verb == "probe":
            if not args:
                self._usage("probe <host>[:port]")
                return
            host, port = args[0], 443
            if ":" in host:
                host, _, port_text = host.rpartition(":")
                if port_text.isdigit():
                    port = int(port_text)
            self._busy = True
            self._scoped(action=f"TLS probe of {host}:{port}", tier="T1",
                         target=host, category="recon",
                         reason="Active connection to the target host.",
                         work=lambda: self.ctx.engine.cert_probe(host, port),
                         on_done=self._probe_done, on_error=self._fail)
            return
        if verb == "scan":
            if not args:
                self._usage("scan <host> [timeout]")
                return
            host = args[0]
            timeout = float(args[1]) if len(args) > 1 and args[1].replace(".", "", 1).isdigit() else 1.0
            self._busy = True
            self._scoped(action=f"Connect scan of {host}", tier="T1",
                         target=host, category="recon",
                         reason="Enumeration packets leave this host.",
                         work=lambda: self._scan_work(host, timeout),
                         on_done=self._scan_done, on_error=self._fail)
            return
        if verb == "payloads":
            if len(args) < 2:
                self._usage("payloads <lhost> <lport>")
                return
            self._busy = True
            gated(self.ctx, self, action="Render payload catalogue preview",
                  tier="T2", target=f"{args[0]}:{args[1]}", category="payload",
                  reason="Payloads embed a caller address and target port.",
                  work=lambda: self.ctx.engine.payloads(args[0], int(args[1])),
                  on_done=self._payloads_done, on_error=self._fail)
            return
        if verb == "stage":
            if len(args) < 2:
                self._usage("stage <lhost> <lport>")
                return
            self._busy = True
            gated(self.ctx, self, action=f"Write staged payloads for {args[0]}:{args[1]}",
                  tier="T3", target=f"{args[0]}:{args[1]}", category="payload",
                  reason="Persisting payload files is a tier-3 staging action.",
                  work=lambda: self.ctx.engine.write_payloads(args[0], int(args[1])),
                  on_done=self._staged_done, on_error=self._fail)
            return
        if verb == "leak":
            self._busy = True
            gated(self.ctx, self, action="Egress and DNS leak test", tier="T1",
                  category="opsec",
                  reason="Outbound requests identify this host.",
                  work=self.ctx.engine.leak_check,
                  on_done=self._leak_done, on_error=self._fail)
            return
        if verb == "vpn":
            self._vpn_dispatch(args)
            return
        self.log.append_line(f"unknown verb {verb!r} — type `help`", "warn")

    def _vpn_dispatch(self, args: list[str]) -> None:
        from ..widgets.tasks import run_async

        manager = getattr(self.ctx, "vpn", None)
        if manager is None:
            self._fail("VPN manager is unavailable")
            return
        sub = (args[0].lower() if args else "status")
        if sub == "status":
            self._busy = True
            run_async(self, manager.status, self._vpn_status_done,
                      self._fail, name="zeus-vpn-status")
            return
        if sub in ("capabilities", "caps", "cap"):
            self._busy = True
            run_async(self, manager.capabilities, self._vpn_status_done,
                      self._fail, name="zeus-vpn-caps")
            return
        if sub == "route":
            if len(args) < 2:
                self._usage("vpn route <host>")
                return
            self._busy = True
            run_async(self, lambda: manager.route(args[1]),
                      self._vpn_status_done, self._fail, name="zeus-vpn-route")
            return
        if sub == "up":
            if len(args) < 2:
                self._usage("vpn up <config> [auth_file]")
                return
            config = args[1]
            auth = args[2] if len(args) > 2 else None
            self._busy = True
            gated(self.ctx, self,
                  action=f"Start VPN tunnel from {config}",
                  tier="T4", target=config, category="network",
                  reason="Starting a tunnel changes host routes and exposes a "
                         "new network interface for this engagement.",
                  evidence=f"config={config} auth={'yes' if auth else 'no'}",
                  work=lambda: manager.up(config, auth_file=auth),
                  on_done=self._vpn_done, on_error=self._fail)
            return
        if sub == "down":
            self._busy = True
            gated(self.ctx, self,
                  action="Stop the active VPN tunnel", tier="T4",
                  target="local:vpn", category="network",
                  reason="Stopping a tunnel removes host routes and can drop "
                         "active target connectivity.",
                  evidence=f"config={self.ctx.project().get('name', '')}",
                  work=manager.down,
                  on_done=self._vpn_done, on_error=self._fail)
            return
        self._usage("vpn status | vpn route <host> | vpn up <config> [auth] | vpn down")

    def _vpn_status_done(self, result: dict) -> None:
        self._busy = False
        if not isinstance(result, dict):
            self.log.append_line(str(result), "dim", timestamp=False)
            return
        if result.get("ok") is False:
            self.log.append_line(f"error: {result.get('error', 'VPN request failed')}",
                                 "danger", timestamp=False)
            return
        for key in ("running", "kind", "interface", "pid", "config", "privileged",
                    "privilege", "can_create_tunnel", "target", "address",
                    "tunneled", "source", "gateway", "raw", "error"):
            if key not in result:
                continue
            value = result[key]
            if value in ("", None):
                continue
            tone = "ok" if key == "running" and value else (
                "warn" if key == "error" else "dim")
            self.log.append_line(f"  {key:<18}{value}", tone, timestamp=False)
        for iface in result.get("tunnels", []) or []:
            self.log.append_line(
                f"  tunnel             {iface.get('interface', '')} "
                f"{iface.get('address', '')}", "ok", timestamp=False)
        tools = result.get("tools")
        if isinstance(tools, dict):
            self.log.append_line(
                "  tools              " + ", ".join(
                    f"{name}={'yes' if value is True or (isinstance(value, str) and value) else 'no'}"
                    for name, value in tools.items()), "dim", timestamp=False)
        for line in (result.get("log_tail") or [])[-5:]:
            self.log.append_line(f"  log                {line}", "dim", timestamp=False)

    def _vpn_done(self, result: dict) -> None:
        self._vpn_status_done(result)
        if isinstance(result, dict) and result.get("ok"):
            self.notify("VPN tunnel updated", "ok")

    # ---- verb implementations ----
    def _scoped(self, *, action: str, tier: str, target: str, reason: str,
                work, on_done, on_error, category: str = "operation") -> None:
        """Run ``work`` only after the scope guard permits this exact target.

        In-scope targets proceed immediately; anything else needs a human
        decision for that target before a packet is sent or a command runs.
        """
        from ..widgets.tasks import run_async

        scope = getattr(self.ctx, "scope", None)

        def adjudicate():
            if scope is None:
                from ..security import ScopeDenied

                raise ScopeDenied("no execution scope is installed")
            return scope.require(self.ctx.project_id, target, action, tier,
                                 reason=reason, category=category)

        def permitted(decision) -> None:
            self.log.append_line(f"[scope] {decision.reason}", "ok", timestamp=False)
            run_async(self, work, on_done, on_error, name="zeus-terminal-work")

        def refused(message: str) -> None:
            self.log.append_line(f"[scope] refused: {message}", "danger",
                                 timestamp=False)
            on_error(message)

        run_async(self, adjudicate, permitted, refused, name="zeus-terminal-scope")

    def _status(self) -> None:
        project = self.ctx.project()
        pending = len(self.ctx.approvals.pending())
        state = self.ctx.approvals.auto_state()
        self.log.append_line(f"engagement   {project.get('name')}", "dim", timestamp=False)
        self.log.append_line(f"operator     {self.ctx.operator()}", "dim", timestamp=False)
        self.log.append_line(f"approvals    {pending} pending · auto {state.get('level')}",
                             "dim", timestamp=False)
        self.log.append_line(f"findings     {len(self.ctx.findings(limit=1000))}", "dim",
                             timestamp=False)
        self.log.append_line(f"data         {self.ctx.db.path}", "dim", timestamp=False)

    def _scan_work(self, host: str, timeout: float):
        result = self.ctx.engine.scan(host, timeout=timeout)
        tasks = self.ctx.engine.plan(result.target, result.findings)
        return result, tasks

    def _scan_done(self, payload) -> None:
        self._busy = False
        result, tasks = payload
        for finding in result.findings:
            self.log.append_line(
                f"  {finding.get('port'):>5}  {finding.get('service', ''):<12}"
                f"{finding.get('product', '')}", "dim", timestamp=False)
        self.log.append_line(f"{len(result.ports)} open ports · {len(tasks)} actions",
                             "ok")
        for task in tasks:
            tier = self.ctx.engine.task_tier(task)
            self.log.append_line(f"  {tier}  {getattr(task, 'name', '')}", "dim",
                                 timestamp=False)
        self.ctx.play("complete")

    def _probe_done(self, result: dict) -> None:
        self._busy = False
        for key in ("ok", "version", "subject", "issuer", "expires", "error"):
            value = result.get(key)
            if value in ("", None):
                continue
            self.log.append_line(f"  {key:<9}{value}",
                                 "danger" if key == "error" and value else "dim",
                                 timestamp=False)

    def _payloads_done(self, payloads: dict) -> None:
        self._busy = False
        for name in payloads:
            self.log.append_line(f"  {name}", "dim", timestamp=False)
        self.log.append_line(f"{len(payloads)} payload builders available", "ok")

    def _staged_done(self, paths) -> None:
        self._busy = False
        for path in (paths or []):
            self.log.append_line(f"  wrote {path}", "dim", timestamp=False)
        self.notify("Payloads staged", "ok")

    def _leak_done(self, result: dict) -> None:
        self._busy = False
        for key, value in result.items():
            self.log.append_line(f"  {key:<14}{value}", "dim", timestamp=False)

    def _fail(self, message: str) -> None:
        self._busy = False
        self.log.append_line(f"error: {message}", "danger")

    def _usage(self, text: str) -> None:
        self.log.append_line(f"usage: {text}", "warn")

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        self.console_panel.set_theme(theme)
        self.log.set_theme(theme)
        self.input.setStyleSheet(
            f"QLineEdit {{ background-color: {theme.palette.terminal_bg};"
            f" border: 1px solid {theme.palette.border};"
            f" font-family: '{theme.typography.mono}';"
            f" font-size: {theme.typography.body_size}pt;"
            f" padding: 6px 8px; }}")
