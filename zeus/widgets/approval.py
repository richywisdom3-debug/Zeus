"""Inline approval bar: decisions are taken where the action originates."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from ..security import ApprovalRequest
from ..theme import Theme
from .common import Chip


class ApprovalBar(QFrame):
    approved = Signal(str, str)
    rejected = Signal(str, str)
    details = Signal(str)

    def __init__(self, request: ApprovalRequest, theme: Theme,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.request = request
        self._theme = theme
        self.setObjectName("ApprovalBar")
        self.setStyleSheet(
            f"QFrame#ApprovalBar {{ background-color: {theme.palette.panel_alt};"
            f" border: 1px solid {theme.palette.amber}; }}")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 8, 12, 8)
        outer.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        marker = QLabel("APPROVAL REQUIRED", self)
        marker.setStyleSheet(
            f"color: {theme.palette.amber}; font-family: '{theme.typography.sans}';"
            f"font-size: {theme.typography.micro_size}pt; font-weight: 800;"
            " letter-spacing: 1.4px;")
        self.tier_chip = Chip(request.tier, theme,
                              "danger" if request.tier in ("T4", "T5")
                              else "warn" if request.tier in ("T2", "T3") else "info", self)
        self.class_chip = Chip(request.classification, theme,
                               "danger" if request.classification == "DENYLISTED" else "neutral",
                               self)
        self.age = QLabel("0s", self)
        self.age.setStyleSheet(
            f"color: {theme.palette.muted}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt;")
        top.addWidget(marker)
        top.addWidget(self.tier_chip)
        top.addWidget(self.class_chip)
        top.addStretch(1)
        top.addWidget(self.age)
        outer.addLayout(top)

        self.action = QLabel(request.action, self)
        self.action.setWordWrap(True)
        self.action.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.action.setStyleSheet(
            f"color: {theme.palette.text}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.body_size}pt;")
        outer.addWidget(self.action)

        scope = QLabel(f"SCOPE  {request.scope or request.target}   ·   "
                       f"REQUESTER {request.requester}", self)
        scope.setStyleSheet(
            f"color: {theme.palette.muted}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt; letter-spacing: 0.4px;")
        outer.addWidget(scope)

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.reject_btn = QPushButton("REJECT", self)
        self.reject_btn.setProperty("role", "danger")
        self.reject_btn.setToolTip("Reject this request (Ctrl+Shift+Backspace)")
        self.details_btn = QPushButton("DETAILS", self)
        self.details_btn.setProperty("role", "ghost")
        self.remember_btn = QPushButton("APPROVE & REMEMBER", self)
        self.approve_btn = QPushButton("APPROVE", self)
        self.approve_btn.setProperty("role", "primary")
        self.approve_btn.setToolTip("Approve this request only (Enter)")
        for button in (self.details_btn, self.reject_btn, self.remember_btn,
                       self.approve_btn):
            buttons.addWidget(button)
        outer.addLayout(buttons)

        self.approve_btn.clicked.connect(lambda: self.approved.emit(self.request.id, ""))
        self.remember_btn.clicked.connect(lambda: self.approved.emit(self.request.id, "target"))
        self.reject_btn.clicked.connect(lambda: self.rejected.emit(self.request.id, ""))
        self.details_btn.clicked.connect(lambda: self.details.emit(self.request.id))

    def set_age(self, seconds: float) -> None:
        self.age.setText(f"WAITING {int(seconds)}s")

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.setStyleSheet(
            f"QFrame#ApprovalBar {{ background-color: {theme.palette.panel_alt};"
            f" border: 1px solid {theme.palette.amber}; }}")

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.approved.emit(self.request.id, "")
            return
        super().keyPressEvent(event)
