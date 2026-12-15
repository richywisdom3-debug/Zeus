"""DEFENSE workspace: posture, remediation tracking and hardening checks."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QGridLayout, QHBoxLayout, QLabel, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from .. import self_protection, zdeg
from ..theme import SPACE, Theme
from ..widgets.charts import RadialGauge
from ..widgets.common import Chip, MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace

# zeus/workspaces/defense.py -> repository root
REPO_ROOT = Path(__file__).resolve().parents[2]


class DefenseWorkspace(Workspace):
    key = "defense"
    label = "DEFENSE"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        top = QHBoxLayout()
        top.setSpacing(SPACE["sm"])
        posture = Panel("Posture", self.theme, caption="post-exploitation view")
        gauges = QHBoxLayout()
        gauges.setSpacing(SPACE["md"])
        self.risk_gauge = RadialGauge(self.theme, "RISK")
        self.coverage_gauge = RadialGauge(self.theme, "CONFIDENCE")
        gauges.addWidget(self.risk_gauge)
        gauges.addWidget(self.coverage_gauge)
        posture.add_layout(gauges)
        self.counts_row = QHBoxLayout()
        self.counts_row.setSpacing(SPACE["xs"])
        self.chips: dict[str, Chip] = {}
        for severity in ("critical", "high", "medium", "low", "info"):
            chip = Chip(f"{severity} 0", self.theme,
                        "danger" if severity == "critical" else
                        "warn" if severity in ("high", "medium") else "neutral")
            self.chips[severity] = chip
            self.counts_row.addWidget(chip)
        self.counts_row.addStretch(1)
        posture.add_layout(self.counts_row)
        top.addWidget(posture, 1)

        hardening = Panel("Hardening", self.theme, caption="computed from live state")
        self.checks = LogView(self.theme, max_blocks=400, wrap=True, timestamp=False,
                              read_only=True)
        hardening.add(self.checks, 1)
        self.recheck = QPushButton("RECHECK")
        self.recheck.setProperty("role", "ghost")
        hardening.add(self.recheck)
        top.addWidget(hardening, 1)
        root.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        splitter.setHandleWidth(6)

        remediation = Panel("Remediation queue", self.theme, caption="open high-severity items")
        self.table = QTableWidget(0, 4, remediation.body)
        self.table.setHorizontalHeaderLabels(["SEVERITY", "FINDING", "ASSET", "VERIFICATION"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setDefaultSectionSize(21)
        self.table.setColumnWidth(0, 86)
        self.table.setColumnWidth(1, 320)
        self.table.setColumnWidth(2, 170)
        self.table.horizontalHeader().setStretchLastSection(True)
        remediation.add(self.table, 1)
        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE["xs"])
        self.remediate = QPushButton("MARK REMEDIATED")
        self.remediate.setProperty("role", "primary")
        self.reopen = QPushButton("REOPEN")
        self.reopen.setProperty("role", "ghost")
        buttons.addStretch(1)
        buttons.addWidget(self.reopen)
        buttons.addWidget(self.remediate)
        remediation.add_layout(buttons)
        splitter.addWidget(remediation)

        indicators = Panel("Indicators", self.theme, caption="recorded IOCs")
        self.indicator_table = QTableWidget(0, 4, indicators.body)
        self.indicator_table.setHorizontalHeaderLabels(["TYPE", "VALUE", "SOURCE", "SEEN"])
        self.indicator_table.verticalHeader().setVisible(False)
        self.indicator_table.setShowGrid(False)
        self.indicator_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.indicator_table.verticalHeader().setDefaultSectionSize(21)
        self.indicator_table.setColumnWidth(0, 100)
        self.indicator_table.setColumnWidth(1, 300)
        self.indicator_table.setColumnWidth(2, 160)
        self.indicator_table.horizontalHeader().setStretchLastSection(True)
        indicators.add(self.indicator_table, 1)
        splitter.addWidget(indicators)

        protection = Panel("Self-protection", self.theme,
                           caption="integrity, secrets and release gate")
        self.protection_log = LogView(self.theme, max_blocks=300, wrap=True,
                                      timestamp=False, read_only=True)
        protection.add(self.protection_log, 1)
        protect_buttons = QHBoxLayout()
        protect_buttons.setSpacing(SPACE["xs"])
        self.baseline_button = QPushButton("RECORD BASELINE")
        self.baseline_button.setProperty("role", "ghost")
        self.gate_button = QPushButton("RUN GATE")
        self.gate_button.setProperty("role", "ghost")
        protect_buttons.addStretch(1)
        protect_buttons.addWidget(self.baseline_button)
        protect_buttons.addWidget(self.gate_button)
        protection.add_layout(protect_buttons)
        splitter.addWidget(protection)
        splitter.setSizes([300, 200, 240])
        root.addWidget(splitter, 1)

        self._rows: list[dict] = []
        self.recheck.clicked.connect(self.refresh)
        self.remediate.clicked.connect(lambda: self._set_verification("remediated"))
        self.reopen.clicked.connect(lambda: self._set_verification("unverified"))
        self.baseline_button.clicked.connect(self._record_baseline)
        self.gate_button.clicked.connect(self._run_gate)
        self.ctx.findings_changed.connect(self.refresh)

    def refresh(self) -> None:
        findings = self.ctx.findings(limit=500)
        counts = {key: 0 for key in self.chips}
        for finding in findings:
            severity = finding.get("severity", "info")
            counts[severity] = counts.get(severity, 0) + 1
        for severity, chip in self.chips.items():
            chip.set_text(f"{severity} {counts.get(severity, 0)}")
        weighted = (counts.get("critical", 0) * 4 + counts.get("high", 0) * 3
                    + counts.get("medium", 0) * 2 + counts.get("low", 0))
        total = max(1, len(findings))
        self.risk_gauge.set_value(min(1.0, weighted / (total * 4)), f"{weighted}")
        confidences = [float(f.get("confidence") or 0) for f in findings]
        average = sum(confidences) / len(confidences) if confidences else 0.0
        self.coverage_gauge.set_value(average, f"{average * 100:.0f}%")

        queue = [f for f in findings
                 if f.get("severity") in ("critical", "high", "medium")
                 and f.get("verification") != "remediated"]
        self._rows = queue
        self.table.setRowCount(len(queue))
        for row, finding in enumerate(queue):
            severity = finding.get("severity", "info")
            cells = [(severity.upper(), {
                "critical": self.theme.palette.danger,
                "high": self.theme.palette.danger,
                "medium": self.theme.palette.amber,
            }.get(severity, self.theme.palette.text_dim)),
                (str(finding.get("title", ""))[:90], self.theme.palette.text),
                (str(finding.get("asset", "")), self.theme.palette.text_dim),
                (str(finding.get("verification", "unverified")),
                 self.theme.palette.primary
                 if finding.get("verification") == "remediated"
                 else self.theme.palette.muted)]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(text)
                item.setForeground(QColor(colour))
                self.table.setItem(row, column, item)

        try:
            indicators = self.ctx.db.indicators(limit=200)
        except Exception:
            indicators = []
        self.indicator_table.setRowCount(len(indicators))
        for row, indicator in enumerate(indicators):
            cells = [indicator.get("type", ""), indicator.get("value", ""),
                     indicator.get("source", ""), str(indicator.get("last_seen", ""))[:19]]
            for column, text in enumerate(cells):
                item = QTableWidgetItem(str(text))
                if column == 0:
                    item.setForeground(QColor(self.theme.palette.info))
                self.indicator_table.setItem(row, column, item)

        self._run_hardening()
        self._run_self_protection()

    def _record_baseline(self) -> None:
        """Re-baseline protected files after an intentional, reviewed change."""
        try:
            monitor = self_protection.IntegrityMonitor(self.ctx.db.conn, REPO_ROOT)
            states = monitor.record_baseline()
        except Exception as exc:
            self.notify(f"baseline failed: {exc}", "warn")
            return
        monitor.log_event("baseline", "*", f"{len(states)} files recorded")
        self.ctx.db.audit("operator", "integrity.baseline",
                          {"files": len(states), "root": str(REPO_ROOT)})
        self.notify(f"integrity baseline recorded for {len(states)} files", "ok")
        self._run_self_protection()

    def _run_gate(self) -> None:
        """Run ZDEG and show exactly why it passed or failed."""
        try:
            result = zdeg.run_gate(REPO_ROOT)
        except Exception as exc:
            self.protection_log.clear_log()
            self.protection_log.append_line(f"gate error: {exc}", "danger",
                                             timestamp=False)
            self.notify("release gate could not run", "warn")
            return
        self.protection_log.clear_log()
        for name, ok, detail in result.checks:
            self.protection_log.append_line(
                f"{'PASS' if ok else 'FAIL'}  {name:<24}{detail}",
                "ok" if ok else "danger", timestamp=False)
        counts = result.counts()
        self.protection_log.append_line(
            "violations: " + (", ".join(f"{k}={v}" for k, v in counts.items())
                              or "none"), "dim", timestamp=False)
        for violation in result.blocking()[:12]:
            self.protection_log.append_line("  " + violation.render(), "warn",
                                            timestamp=False)
        self.notify("release gate passed" if result.passed
                    else "release gate BLOCKED", "ok" if result.passed else "warn")

    def _run_self_protection(self) -> None:
        """Surface integrity and posture state without ever trusting it blindly."""
        log = self.protection_log
        if log.toPlainText().strip():
            return  # a gate run owns the panel until the next explicit action
        try:
            values = {
                "verify_tls": bool(self.ctx.config.get("network.verify_tls", True)),
                "ai_provider": self.ctx.config.get("ai.provider", ""),
                "ai_external_base_url": self.ctx.config.get("ai.external_base_url", ""),
                "auto_approve": self.ctx.approvals.armed(),
                "auto_level": self.ctx.approvals.auto_state().get("level", "OFF"),
            }
            report = self_protection.assess(
                self.ctx.db.conn, REPO_ROOT, values,
                chain_verifier=lambda _conn: self.ctx.db.verify_audit())
        except Exception as exc:
            log.clear_log()
            log.append_line(f"self-protection unavailable: {exc}", "warn",
                            timestamp=False)
            return
        log.clear_log()
        log.append_line(f"posture {report.score():.0%}  {report.verdict()}", 
                        "ok" if report.score() >= 0.9 else "warn", timestamp=False)
        if report.integrity is not None:
            log.append_line("integrity: " + report.integrity.summary(),
                            "ok" if report.integrity.clean else "danger",
                            timestamp=False)
        for finding in report.findings[:10]:
            log.append_line(f"[{finding.severity.upper()}] {finding.code}: "
                            f"{finding.detail}", 
                            "danger" if finding.severity in ("critical", "high")
                            else "warn", timestamp=False)
        if not report.findings:
            log.append_line("no self-protection findings", "ok", timestamp=False)

    def _run_hardening(self) -> None:
        project = self.ctx.project()
        findings = self.ctx.findings(limit=500)
        checks: list[tuple[str, bool, str]] = []
        checks.append(("auto-approval disabled",
                       not self.ctx.approvals.armed(),
                       "level " + self.ctx.approvals.auto_state().get("level", "OFF")))
        checks.append(("allowlist configured", bool(project.get("allow")),
                       f"{len(project.get('allow', []))} entries"))
        checks.append(("denylist configured", bool(project.get("deny")),
                       f"{len(project.get('deny', []))} entries"))
        try:
            ok, length = self.ctx.db.verify_audit()
        except Exception as exc:
            ok, length = False, str(exc)
        checks.append(("audit chain intact", bool(ok), f"{length} records"))
        checks.append(("reports reviewed",
                       not any(r.get("status") in ("DRAFT", "IN REVIEW")
                               for r in self.ctx.db.reports()),
                       f"{len(self.ctx.db.reports())} records"))
        severe = sum(1 for f in findings if f.get("severity") in ("critical", "high"))
        checks.append(("no open critical/high items", severe == 0, f"{severe} open"))
        checks.append(("credential vault", self.ctx.engine.vault is not None,
                       "initialised" if self.ctx.engine.vault is not None else "unavailable"))
        checks.append(("TLS verification", bool(self.ctx.config.get("network.verify_tls", True)),
                       "network.verify_tls"))
        self.checks.clear_log()
        failed = 0
        for name, ok, detail in checks:
            if not ok:
                failed += 1
            self.checks.append_line(f"{'PASS' if ok else 'ATTN'}  {name:<28}{detail}",
                                    "ok" if ok else "warn", timestamp=False)
        self.checks.append_line("", "dim", timestamp=False)
        self.checks.append_line(f"{len(checks) - failed}/{len(checks)} posture checks pass",
                                "ok" if not failed else "warn", timestamp=False)

    def _set_verification(self, state: str) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows or rows[0].row() >= len(self._rows):
            self.notify("Select a finding", "warn")
            return
        finding = self._rows[rows[0].row()]
        with self.ctx.db.transaction() as conn:
            conn.execute("UPDATE findings SET verification=? WHERE id=?",
                         (state, finding["id"]))
        self.ctx.db.audit("operator", "finding.verification",
                          {"id": finding["id"], "state": state,
                           "title": finding.get("title", "")})
        self.notify(f"{finding.get('title', '')[:40]} → {state}", "ok")
        self.ctx.findings_changed.emit()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.risk_gauge.set_theme(theme)
        self.coverage_gauge.set_theme(theme)
        for chip in self.chips.values():
            chip.set_theme(theme)
        self.checks.set_theme(theme)
        self.protection_log.set_theme(theme)
