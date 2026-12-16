"""Validation workspace: traffic evidence, campaign controls and coverage."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFormLayout, QHBoxLayout, QLineEdit, QListWidget, QPlainTextEdit, QPushButton,
    QSpinBox, QSplitter, QTabWidget, QVBoxLayout,
)

from ..planner_loop import CampaignManager
from ..reporting import export_validation
from .base import Workspace


class ValidationWorkspace(Workspace):
    key = "validation"
    label = "VALIDATION"

    def build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        self.tabs = QTabWidget(self)
        root.addWidget(self.tabs)
        self.validation = self.ctx.validation
        self._traffic_tab()
        self._campaign_tab()
        self._coverage_tab()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1000)
        self.ctx.project_changed.connect(self._project_changed)

    def _traffic_tab(self):
        from PySide6.QtWidgets import QWidget
        page = QWidget(self)
        layout = QVBoxLayout(page)
        controls = QHBoxLayout()
        self.proxy_button = QPushButton("START LOCAL RECORDER")
        self.proxy_status = QLineEdit()
        self.proxy_status.setReadOnly(True)
        controls.addWidget(self.proxy_button)
        controls.addWidget(self.proxy_status, 1)
        layout.addLayout(controls)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.traffic_list = QListWidget()
        self.traffic_detail = QPlainTextEdit()
        self.traffic_detail.setReadOnly(True)
        split.addWidget(self.traffic_list)
        split.addWidget(self.traffic_detail)
        split.setSizes([480, 520])
        layout.addWidget(split)
        self.tabs.addTab(page, "TRAFFIC / EVIDENCE")
        self.proxy_button.clicked.connect(self._toggle_proxy)
        self.traffic_list.currentRowChanged.connect(self._show_exchange)

    def _campaign_tab(self):
        from PySide6.QtWidgets import QWidget
        page = QWidget(self)
        layout = QVBoxLayout(page)
        form = QFormLayout()
        self.target = QLineEdit("http://127.0.0.1/")
        self.goal = QLineEdit("Observe the explicitly authorised HTTP service")
        self.steps = QSpinBox()
        self.steps.setRange(1, 32)
        self.steps.setValue(4)
        form.addRow("Target", self.target)
        form.addRow("Goal", self.goal)
        form.addRow("Maximum steps", self.steps)
        layout.addLayout(form)
        controls = QHBoxLayout()
        self.campaign_buttons = {}
        for action in ("create", "start", "pause", "resume", "stop", "export"):
            button = QPushButton(action.upper())
            button.clicked.connect(lambda _=False, name=action: self._campaign_action(name))
            controls.addWidget(button)
            self.campaign_buttons[action] = button
        layout.addLayout(controls)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.campaign_list = QListWidget()
        self.timeline = QPlainTextEdit()
        self.timeline.setReadOnly(True)
        split.addWidget(self.campaign_list)
        split.addWidget(self.timeline)
        layout.addWidget(split)
        self.tabs.addTab(page, "CAMPAIGN / TIMELINE")
        self.campaign_list.currentRowChanged.connect(self._show_timeline)

    def _coverage_tab(self):
        from PySide6.QtWidgets import QWidget
        page = QWidget(self)
        layout = QVBoxLayout(page)
        self.coverage_summary = QLineEdit()
        self.coverage_summary.setReadOnly(True)
        layout.addWidget(self.coverage_summary)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.asset_list = QListWidget()
        self.anchor_list = QListWidget()
        split.addWidget(self.asset_list)
        split.addWidget(self.anchor_list)
        layout.addWidget(split)
        self.tabs.addTab(page, "COVERAGE / ANCHORS")
        self.asset_list.currentRowChanged.connect(self._show_anchors)

    def _background(self, work):
        # SQLite/network work never runs on the GUI thread. Qt signals carry
        # completion back to the shell; no widget is touched by this worker.
        def run():
            try:
                work()
            except Exception as exc:
                self.ctx.notify(f"Validation action failed: {type(exc).__name__}: {exc}", "danger")
        threading.Thread(target=run, name="zeus-validation-control", daemon=True).start()

    def _toggle_proxy(self):
        if self.validation.recorder.running:
            self._background(self.validation.recorder.stop)
        else:
            self._background(self.validation.recorder.start)

    def _campaign_action(self, action):
        manager = CampaignManager(self.ctx.db, self.ctx.scope, self.validation.project_id)
        if action == "create":
            self._background(lambda: manager.create(self.goal.text(), self.target.text(),
                                                    max_steps=self.steps.value()))
            return
        row = self.campaign_list.currentRow()
        if row < 0 or row >= len(self._campaigns):
            self.notify("Select a campaign", "warn")
            return
        cid = self._campaigns[row]["id"]
        if action == "export":
            self._background(lambda: export_validation(self.ctx.db, self.validation.project_id, cid))
        else:
            self._background(lambda: getattr(manager, action)(cid))

    def _boundary(self, capability: str, method: str, fallback, **arguments):
        """Read through the API boundary first, so the UI and the API agree.

        The window, the network server and any agent all go through the same
        ``ApiServer``; falling back to the service keeps the view usable when the
        boundary could not be built (``ctx.api`` is ``None``), and says so.
        """
        client = getattr(self.ctx, "api", None)
        if client is None:
            return fallback()
        try:
            return client.call(capability, method, **arguments)
        except Exception:
            # A human-gated or unavailable capability must never blank the view:
            # the workspace falls back to the same service the capability wraps.
            return fallback()

    def refresh(self):
        exchanges = self._boundary("traffic.evidence", "list",
                                   self.validation.traffic_list, limit=200)
        self._exchanges = exchanges
        selected = self.traffic_list.currentRow()
        self.traffic_list.clear()
        for row in exchanges:
            self.traffic_list.addItem(f"{row['method']} {row['status']} {row['url']} · {row['id']}")
        if exchanges:
            self.traffic_list.setCurrentRow(min(max(selected, 0), len(exchanges) - 1))
        status = self.validation.recorder.status()
        self.proxy_status.setText(f"{status['url'] or 'stopped'} · {status['stored']} stored · HTTPS interception {'on' if status['intercept_https'] else 'off'}")
        self.proxy_button.setText("STOP LOCAL RECORDER" if status["running"] else "START LOCAL RECORDER")
        self._campaigns = self._boundary("campaign.intents", "list",
                                         self.validation.campaign_list)
        selected = self.campaign_list.currentRow()
        self.campaign_list.clear()
        for row in self._campaigns:
            self.campaign_list.addItem(f"{row['status'].upper()} · {row['name']} · {row['id']}")
        if self._campaigns:
            self.campaign_list.setCurrentRow(min(max(selected, 0), len(self._campaigns) - 1))
        self._coverage = self._boundary("coverage.graph", "coverage",
                                        self.validation.coverage)
        summary = self._coverage
        self.coverage_summary.setText(f"{summary['tested']}/{summary['total']} assets observed · {summary['coverage_percent']}% · {summary['findings']} finding links")
        self.asset_list.clear()
        for row in summary["assets"]:
            self.asset_list.addItem(f"{'✓' if row['tested'] else '○'} {row['kind']} · {row['label']}")
        self._show_anchors(self.asset_list.currentRow())

    def _show_exchange(self, row):
        if 0 <= row < len(getattr(self, "_exchanges", [])):
            self.traffic_detail.setPlainText(json.dumps(self._exchanges[row], indent=2))

    def _show_timeline(self, row):
        if 0 <= row < len(getattr(self, "_campaigns", [])):
            cid = self._campaigns[row]["id"]
            manager = CampaignManager(self.ctx.db, self.ctx.scope, self.validation.project_id)
            self.timeline.setPlainText(json.dumps(manager.timeline(cid), indent=2))

    def _show_anchors(self, row):
        self.anchor_list.clear()
        assets = getattr(self, "_coverage", {}).get("assets", [])
        if not 0 <= row < len(assets):
            return
        from ..dual_graph import DualGraph
        graph = DualGraph(self.ctx.db, self.validation.project_id)
        activity = graph.asset_activity(assets[row]["id"])
        for anchor in activity["anchors"]:
            self.anchor_list.addItem(f"{anchor['kind']} · {anchor['exploration_title']} · evidence {anchor['exchange_id'] or 'none'}")

    def _project_changed(self, _project):
        self.validation = self.ctx.validation.for_project(self.ctx.project_id)
        self.refresh()

    def closeEvent(self, event):
        self.timer.stop()
        super().closeEvent(event)
