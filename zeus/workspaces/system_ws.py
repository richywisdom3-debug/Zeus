"""SYSTEM workspace: host telemetry, processes, interfaces and self-checks."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QUrl, Qt
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QGridLayout, QHBoxLayout, QLabel, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..constants import app_root, data_dir
from ..telemetry import HAVE_PSUTIL, human_bytes, human_uptime
from ..theme import SPACE, Theme
from ..widgets.charts import Meter, RadialGauge
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from .base import Workspace

TOOLS = ("nmap", "nc", "openssl", "hydra", "sqlmap", "msfvenom", "curl", "tor",
         "wg", "ffuf", "gobuster", "nikto")


class SystemWorkspace(Workspace):
    key = "system"
    label = "SYSTEM"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        metrics = Panel("Host", self.theme, caption="measured")
        gauge_row = QHBoxLayout()
        gauge_row.setSpacing(SPACE["md"])
        self.cpu_gauge = RadialGauge(self.theme, "CPU")
        self.mem_gauge = RadialGauge(self.theme, "MEMORY")
        self.disk_gauge = RadialGauge(self.theme, "DISK")
        for gauge in (self.cpu_gauge, self.mem_gauge, self.disk_gauge):
            gauge_row.addWidget(gauge)
        metrics.add_layout(gauge_row)
        self.cpu_meter = Meter(self.theme)
        self.mem_meter = Meter(self.theme)
        self.disk_meter = Meter(self.theme)
        for meter in (self.cpu_meter, self.mem_meter, self.disk_meter):
            metrics.add(meter)
        self.info = QGridLayout()
        self.info.setHorizontalSpacing(SPACE["md"])
        self.info.setVerticalSpacing(2)
        self.info_labels: dict[str, QLabel] = {}
        for index, key in enumerate(("hostname", "platform", "python", "uptime",
                                     "load", "processes", "interfaces", "data")):
            caption = MicroLabel(key.replace("_", " "), metrics.body)
            value = QLabel("—", metrics.body)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setStyleSheet(
                f"color: {self.theme.palette.text_dim}; font-family:"
                f" '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.micro_size}pt;")
            self.info.addWidget(caption, index // 2, (index % 2) * 2,
                                Qt.AlignmentFlag.AlignTop)
            self.info.addWidget(value, index // 2, (index % 2) * 2 + 1)
            self.info_labels[key] = value
        metrics.add_layout(self.info)
        root.addWidget(metrics)

        splitter = QSplitter(Qt.Orientation.Vertical, self)
        splitter.setHandleWidth(6)

        processes_panel = Panel("Processes", self.theme, caption="psutil")
        self.sort_by = QComboBox()
        self.sort_by.addItems(["BY CPU", "BY MEMORY"])
        self.sort_by.setMaximumWidth(130)
        processes_panel.add_action(self.sort_by)
        self.process_table = QTableWidget(0, 4, processes_panel.body)
        self.process_table.setHorizontalHeaderLabels(["PID", "NAME", "CPU %", "MEM %"])
        self.process_table.verticalHeader().setVisible(False)
        self.process_table.setShowGrid(False)
        self.process_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.process_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows)
        self.process_table.verticalHeader().setDefaultSectionSize(20)
        self.process_table.setColumnWidth(0, 72)
        self.process_table.setColumnWidth(1, 300)
        self.process_table.setColumnWidth(2, 72)
        self.process_table.horizontalHeader().setStretchLastSection(True)
        processes_panel.add(self.process_table, 1)
        splitter.addWidget(processes_panel)

        diagnostics = Panel("Diagnostics", self.theme, caption="non-destructive checks")
        tools_row = QHBoxLayout()
        tools_row.setSpacing(SPACE["xs"])
        self.check_button = QPushButton("RUN CHECKS")
        self.check_button.setProperty("role", "primary")
        self.refresh_button = QPushButton("REFRESH")
        self.refresh_button.setProperty("role", "ghost")
        self.open_data = QPushButton("OPEN DATA DIRECTORY")
        self.open_data.setProperty("role", "ghost")
        tools_row.addWidget(self.check_button)
        tools_row.addWidget(self.refresh_button)
        tools_row.addWidget(self.open_data)
        tools_row.addStretch(1)
        diagnostics.add_layout(tools_row)
        self.diag = LogView(self.theme, max_blocks=600, wrap=True, timestamp=False)
        diagnostics.add(self.diag, 1)
        splitter.addWidget(diagnostics)

        performance = Panel("Execution performance", self.theme,
                            caption="measured, live")
        self.perf_grid = QGridLayout()
        self.perf_grid.setHorizontalSpacing(SPACE["md"])
        self.perf_grid.setVerticalSpacing(2)
        self.perf_labels: dict[str, QLabel] = {}
        metrics = (("tasks", "TASKS COMPLETED"), ("rate", "TASKS / SEC"),
                   ("latency", "AVG TASK LATENCY"), ("p95", "P95 TASK LATENCY"),
                   ("cache", "CACHE HIT RATE"), ("scan", "PORT SCAN WALL TIME"),
                   ("workers", "SCAN CONCURRENCY"), ("ports", "PORTS PROBED"))
        for index, (key, caption) in enumerate(metrics):
            label = MicroLabel(caption)
            value = QLabel("—")
            value.setStyleSheet(
                f"color: {self.theme.palette.primary}; font-family:"
                f" '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.body_size}pt;")
            self.perf_grid.addWidget(label, index // 2, (index % 2) * 2)
            self.perf_grid.addWidget(value, index // 2, (index % 2) * 2 + 1)
            self.perf_labels[key] = value
        performance.add_layout(self.perf_grid)
        self.perf_note = MicroLabel(
            "Counters cover this process only. Latency is measured around the "
            "real operation, never estimated.")
        performance.add(self.perf_note)
        splitter.addWidget(performance)

        isolation = Panel("Process isolation", self.theme, caption="enforced vs unavailable")
        self.isolation_grid = QGridLayout()
        self.isolation_grid.setHorizontalSpacing(SPACE["md"])
        self.isolation_grid.setVerticalSpacing(2)
        self.isolation_labels: dict[str, QLabel] = {}
        controls = (("workdir", "TEMPORARY WORKDIR"), ("env", "ENVIRONMENT"),
                    ("timeout", "WALL-CLOCK TIMEOUT"), ("output", "OUTPUT CAP"),
                    ("job", "JOB OBJECT"), ("rlimits", "POSIX RLIMITS"),
                    ("privdrop", "PRIVILEGE DROP"), ("netns", "NETWORK NAMESPACE"),
                    ("jail", "FILESYSTEM JAIL"))
        for index, (key, caption) in enumerate(controls):
            label = MicroLabel(caption)
            value = QLabel("—")
            value.setStyleSheet(
                f"color: {self.theme.palette.text_dim}; font-family:"
                f" '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.body_size}pt;")
            self.isolation_grid.addWidget(label, index // 3, (index % 3) * 2)
            self.isolation_grid.addWidget(value, index // 3, (index % 3) * 2 + 1)
            self.isolation_labels[key] = value
        isolation.add_layout(self.isolation_grid)
        self.isolation_note = MicroLabel(
            "Controls marked unavailable are shown as unavailable, never assumed. "
            "A test run is scope-gated and audited.")
        isolation.add(self.isolation_note)
        self.isolation_button = QPushButton("VERIFY ISOLATION")
        self.isolation_button.setProperty("role", "ghost")
        isolation.add(self.isolation_button)
        splitter.addWidget(isolation)
        splitter.setSizes([240, 200, 170, 170])
        root.addWidget(splitter, 1)

        self.check_button.clicked.connect(self._run_checks)
        self.refresh_button.clicked.connect(self.refresh)
        self.open_data.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(data_dir()))))
        self.sort_by.currentTextChanged.connect(self._fill_processes)
        self.isolation_button.clicked.connect(self._verify_isolation)
        self.ctx.theme_changed.connect(self._theme_changed)

    def refresh(self) -> None:
        sample = self.ctx.telemetry.sample()
        cpu = sample.cpu_percent
        self.cpu_gauge.set_value((cpu or 0) / 100.0, "N/A" if cpu is None else f"{cpu:.0f}%")
        self.cpu_meter.set_value(None if cpu is None else cpu / 100.0)
        if sample.mem_fraction is not None:
            self.mem_gauge.set_value(sample.mem_fraction,
                                     f"{sample.mem_fraction * 100:.0f}%")
            self.mem_meter.set_value(sample.mem_fraction)
        else:
            self.mem_gauge.set_value(0.0, "N/A")
            self.mem_meter.set_value(None)
        if sample.disk_fraction is not None:
            self.disk_gauge.set_value(sample.disk_fraction,
                                      f"{sample.disk_fraction * 100:.0f}%")
            self.disk_meter.set_value(sample.disk_fraction)
        else:
            self.disk_gauge.set_value(0.0, "N/A")
            self.disk_meter.set_value(None)
        labels = self.info_labels
        labels["hostname"].setText(sample.hostname or "—")
        labels["platform"].setText(sample.platform or "—")
        labels["python"].setText(platform.python_version())
        labels["uptime"].setText(human_uptime(sample.uptime))
        labels["load"].setText(" ".join(f"{v:.2f}" for v in sample.load)
                               if sample.load else "N/A")
        labels["processes"].setText(str(sample.processes) if sample.processes else "N/A")
        try:
            count = len(self.ctx.telemetry.interfaces())
        except Exception:
            count = 0
        labels["interfaces"].setText(str(count))
        labels["data"].setText(str(data_dir()))
        self._fill_processes()
        self._refresh_performance()
        self._refresh_isolation()

    def _refresh_isolation(self) -> None:
        """Show which controls the platform enforces; never imply the others."""
        try:
            status = self.ctx.engine.isolation_status()
        except Exception:
            return
        caps = status.get("capabilities", {})
        values = {
            "workdir": ("on", True), "env": ("allowlist", True),
            "timeout": ("on", True), "output": ("capped", True),
            "job": ("on", caps.get("job_objects", False)),
            "rlimits": ("on" if caps.get("posix_rlimits") else "n/a",
                        caps.get("posix_rlimits", False)),
            "privdrop": ("root" if caps.get("privilege_drop") else "n/a",
                         caps.get("privilege_drop", False)),
            "netns": ("on" if caps.get("network_isolation") else "unavailable",
                      caps.get("network_isolation", False)),
            "jail": ("on" if caps.get("filesystem_jail") else "unavailable",
                     caps.get("filesystem_jail", False)),
        }
        for key, (text, ok) in values.items():
            label = self.isolation_labels[key]
            label.setText(text.upper())
            label.setStyleSheet(
                f"color: {self.theme.palette.primary if ok else self.theme.palette.text_dim};"
                f" font-family: '{self.theme.typography.mono}'; font-size:"
                f" {self.theme.typography.body_size}pt;")

    def _verify_isolation(self) -> None:
        """Run one harmless command through the sandbox and report the result."""
        self.isolation_button.setEnabled(False)
        self.diag.append_line("running isolated probe…", "dim", timestamp=False)

        def work():
            return self.ctx.engine.isolator().run(
                [sys.executable, "-c",
                 "import os; print(os.getcwd()); print(os.environ.get('ZEUS_ISOLATED'))"],
                purpose="SYSTEM workspace: verify isolation")

        def done(run) -> None:
            self.isolation_button.setEnabled(True)
            self.diag.append_line(f"probe exit {run.exit_status} in "
                                  f"{run.elapsed:.2f}s", "ok" if run.ok else "warn",
                                  timestamp=False)
            for control in run.controls_applied:
                self.diag.append_line(f"APPLIED      {control}", "ok", timestamp=False)
            for control in run.controls_unavailable:
                self.diag.append_line(f"UNAVAILABLE  {control}", "dim", timestamp=False)
            self.diag.append_line(
                f"workdir removed: {not Path(run.workdir).exists()}", "ok",
                timestamp=False)
            self._refresh_isolation()

        def failed(message: str) -> None:
            self.isolation_button.setEnabled(True)
            self.diag.append_line(f"probe refused: {message}", "danger", timestamp=False)

        run_async(self, work, done, failed, name="zeus-isolation-probe")

    def _refresh_performance(self) -> None:
        try:
            snapshot = self.ctx.engine.performance()
        except Exception:
            return
        counters = snapshot.get("counters", {})
        timings = snapshot.get("timings", {})
        task = timings.get("task_execute") or timings.get("task") or {}
        scan = timings.get("port_scan") or {}
        self.perf_labels["tasks"].setText(str(int(counters.get("task_completed", 0))))
        self.perf_labels["rate"].setText(f"{snapshot.get('tasks_per_second', 0):.2f}")
        self.perf_labels["latency"].setText(
            f"{task.get('avg', 0) * 1000:.0f} ms" if task.get("count") else "—")
        self.perf_labels["p95"].setText(
            f"{task.get('p95', 0) * 1000:.0f} ms" if task.get("count") else "—")
        self.perf_labels["cache"].setText(f"{snapshot.get('cache_hit_rate', 0) * 100:.0f}%")
        self.perf_labels["scan"].setText(
            f"{scan.get('avg', 0):.2f} s" if scan.get("count") else "—")
        self.perf_labels["workers"].setText(str(snapshot.get("concurrency", "—")))
        self.perf_labels["ports"].setText(str(int(counters.get("ports_probed", 0))))

    def _fill_processes(self, *_args) -> None:
        sort_by = "mem" if self.sort_by.currentText() == "BY MEMORY" else "cpu"
        try:
            rows = self.ctx.telemetry.processes(limit=60, sort_by=sort_by)
        except Exception:
            rows = []
        self.process_table.setRowCount(len(rows))
        for row, process in enumerate(rows):
            cells = [str(process["pid"]), process["name"], f"{process['cpu']:.1f}",
                     f"{process['mem']:.1f}"]
            for column, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if column >= 2:
                    item.setForeground(QColor(self.theme.palette.text_dim))
                self.process_table.setItem(row, column, item)

    def _run_checks(self) -> None:
        self.check_button.setEnabled(False)
        self.diag.clear_log()
        self.diag.append_line("running non-destructive checks…", "dim", timestamp=False)

        def work() -> list[tuple[str, bool, str]]:
            checks: list[tuple[str, bool, str]] = []
            try:
                ok, length = self.ctx.db.verify_audit()
                checks.append(("audit chain", bool(ok), f"{length} records"))
            except Exception as exc:
                checks.append(("audit chain", False, str(exc)))
            checks.append(("database file", Path(self.ctx.db.path).exists(),
                           str(self.ctx.db.path)))
            vault = self.ctx.engine.vault
            checks.append(("credential vault", vault is not None,
                           "unavailable" if vault is None else "initialised"))
            engine = self.ctx.engine.engine
            checks.append(("wordlists", True,
                           str(getattr(engine, "WORDLISTS", "—"))))
            for tool in TOOLS:
                available = False
                try:
                    available = engine.have(tool)
                except Exception:
                    available = shutil.which(tool) is not None
                checks.append((f"tool {tool}", available,
                               shutil.which(tool) or "not in PATH"))
            try:
                usage = shutil.disk_usage(str(data_dir()))
                checks.append(("free space", usage.free > 50 * 1024 * 1024,
                               human_bytes(usage.free)))
            except Exception as exc:
                checks.append(("free space", False, str(exc)))
            checks.append(("psutil", HAVE_PSUTIL, "telemetry source"))
            checks.append(("secret store", self.ctx.secrets.available(),
                           self.ctx.secrets.mode))
            checks.append(("reportlab", _module_available("reportlab"), "pdf output"))
            return checks

        def done(checks) -> None:
            self.check_button.setEnabled(True)
            failures = 0
            for name, ok, detail in checks:
                if not ok:
                    failures += 1
                self.diag.append_line(f"{'PASS' if ok else 'FAIL'}  {name:<18}{detail}",
                                      "ok" if ok else "danger", timestamp=False)
            self.diag.append_line("", "dim", timestamp=False)
            self.diag.append_line(
                f"{len(checks) - failures}/{len(checks)} checks passed", 
                "ok" if not failures else "warn", timestamp=False)
            self.notify("Checks complete" if not failures
                        else f"{failures} checks need attention",
                        "ok" if not failures else "warn")

        def failed(message: str) -> None:
            self.check_button.setEnabled(True)
            self.diag.append_line(f"checks failed: {message}", "danger", timestamp=False)

        run_async(self, work, done, failed, name="zeus-checks")

    def _theme_changed(self, theme: Theme) -> None:
        self.set_theme(theme)

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        for gauge in (self.cpu_gauge, self.mem_gauge, self.disk_gauge):
            gauge.set_theme(theme)
        for meter in (self.cpu_meter, self.mem_meter, self.disk_meter):
            meter.set_theme(theme)
        self.diag.set_theme(theme)


def _module_available(name: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(name) is not None
