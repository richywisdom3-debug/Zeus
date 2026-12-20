"""MISSION workspace: the durable conversational research mission.

Shows what the AI ASSISTANT conversation is working on when the operator says
"start", "continue" or names a host: the objective, the active programme, every
asset and its scope classification, the decisions that wait in APPROVALS and
what ZEUS will do next. The page never grants anything; ACTIVE/PAUSE
buttons only move mission status, and every scope decision is taken in the
APPROVALS workspace.
"""
from __future__ import annotations

import json

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

from ..theme import SPACE
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Page


class MissionWorkspace(Page):
    key = "mission"
    label = "MISSION"

    def build_page(self) -> None:
        header = Panel("Mission", self.theme, caption="durable state behind the assistant")
        self.state_label = QLabel("No active mission. Say 'start hackerone' in the "
                                  "AI ASSISTANT, or describe an in-scope host.")
        self.state_label.setWordWrap(True)
        header.add(self.state_label, 0)
        controls = QHBoxLayout()
        controls.setSpacing(SPACE["xs"])
        self.continue_button = QPushButton("CONTINUE")
        self.pause_button = QPushButton("PAUSE")
        self.refresh_button = QPushButton("REFRESH")
        for button in (self.continue_button, self.pause_button, self.refresh_button):
            controls.addWidget(button)
        controls.addStretch(1)
        header.add_layout(controls, 0)
        self.column.add(header, 0)

        progress = Panel("Progress", self.theme, caption="recorded mission state")
        self.progress_summary = QLabel("No mission loaded.")
        self.progress_summary.setWordWrap(True)
        progress.add(self.progress_summary, 0)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFormat("%p% complete")
        progress.add(self.progress_bar, 0)

        self.progress = LogView(self.theme, max_blocks=2000, read_only=True,
                                timestamp=False, wrap=True)
        self.progress.setMinimumHeight(180)
        progress.add(self.progress, 1)
        self.column.add(progress, 1)

        ledger = Panel("Assets", self.theme, caption="scope classification")
        self.assets = LogView(self.theme, max_blocks=2000, read_only=True,
                              timestamp=False, wrap=False)
        self.assets.setMinimumHeight(140)
        ledger.add(self.assets, 1)
        self.column.add(ledger, 1)

        events = Panel("Timeline", self.theme, caption="mission events")
        self.events = LogView(self.theme, max_blocks=2000, read_only=True,
                              timestamp=False, wrap=True)
        self.events.setMinimumHeight(120)
        events.add(self.events, 1)
        self.column.add(events, 1)

        self.continue_button.clicked.connect(lambda: self._intent("continue"))
        self.pause_button.clicked.connect(lambda: self._intent("pause"))
        self.refresh_button.clicked.connect(self.refresh)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self.refresh)
        self._timer.start(3000)

    # ---- data ---------------------------------------------------------
    def _snapshot(self) -> dict:
        engine = getattr(self.ctx, "mission", None)
        if engine is None:
            return {"active": False}
        try:
            engine.reconcile()
            return engine.snapshot()
        except Exception:
            return {"active": False}

    def _progress_fraction(self, snap: dict) -> tuple[int, str]:
        status = str(snap.get("status") or "active")
        assets = list(snap.get("assets") or [])
        counts = snap.get("counts") or {}
        total = len(assets) or sum(int(v) for v in counts.values())
        in_scope = int(counts.get("in_scope", 0))
        pending = int(counts.get("pending_approval", 0))
        blocked = int(counts.get("blocked", 0))

        if not snap.get("active"):
            return 0, "No active mission."

        if status == "completed":
            return 100, f"COMPLETE · {in_scope or total}/{total or 0} assets in scope."

        if total <= 0:
            return 0, "No assets recorded yet."

        fraction = in_scope / total
        percent = int(round(fraction * 100))
        if pending:
            summary = (f"{in_scope}/{total} in scope · {pending} pending approval")
        elif blocked:
            summary = (f"{in_scope}/{total} in scope · {blocked} blocked")
        else:
            summary = f"{in_scope}/{total} in scope"
        if status == "paused":
            summary += " · paused"
        return percent, summary

    def refresh(self) -> None:
        snap = self._snapshot()
        if not snap.get("active"):
            self.state_label.setText(
                "No active mission. Say 'start hackerone' in the AI ASSISTANT, "
                "or describe an in-scope host.")
            self.progress_summary.setText("No active mission.")
            self.progress_bar.setValue(0)
            self.progress.clear_log()
            self.assets.clear_log()
            self.events.clear_log()
            return
        programme = snap.get("programme") or "—"
        self.state_label.setText(
            f"{snap.get('name', 'Mission')} · {snap.get('status', 'active')} · "
            f"programme {programme} · last action: "
            f"{snap.get('last_action') or 'none recorded'}")
        percent, summary = self._progress_fraction(snap)
        self.progress_summary.setText(summary)
        self.progress_bar.setValue(percent)
        self.progress_bar.setFormat(f"{percent}% complete")

        engine = getattr(self.ctx, "mission", None)
        text = engine.progress_text() if engine is not None else ""
        self.progress.clear_log()
        for line in text.splitlines():
            self.progress.append_line(line, "info")
        self.assets.clear_log()
        for asset in snap.get("assets", []):
            approval = f"  approval {asset.get('approval_id')}" if asset.get(
                "approval_id") else ""
            self.assets.append_line(
                f"{asset.get('host', ''):40}  {asset.get('status', ''):18}"
                f"  {asset.get('classification', '')}{approval}")
        self.events.clear_log()
        for event in snap.get("events", []):
            try:
                detail = json.dumps(json.loads(event.get("detail_json") or "{}"),
                                    sort_keys=True)
            except Exception:
                detail = str(event.get("detail_json") or "")
            self.events.append_line(
                f"{event.get('ts', '')}  {event.get('kind', '')}  {detail[:240]}")

    # ---- intents ------------------------------------------------------
    def _intent(self, action: str) -> None:
        engine = getattr(self.ctx, "mission", None)
        if engine is None:
            self.notify("Mission engine is not installed", "warn")
            return
        try:
            if action == "continue":
                active = engine.active()
                if active is None:
                    engine.start()
                elif active.get("status") == "paused":
                    engine.set_status("active")
                # Arrange recorded assets/findings/allowlist into the mission
                # automatically; the operator never has to name anything.
                engine.arrange()
                engine.reconcile()
            elif action == "pause":
                engine.set_status("paused")
        except Exception as exc:
            self.notify(f"Mission {action} failed: {exc}", "danger")
            return
        self.refresh()
