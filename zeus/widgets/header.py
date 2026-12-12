"""Application header: identity, engagement state, model and posture."""
from __future__ import annotations

import time

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QSizePolicy, QToolButton, QWidget,
)

from ..theme import HEADER_HEIGHT, Theme
from .common import Chip, Dot, IconButton


def draw_emblem(painter: QPainter, rect: QRectF, colour: QColor,
                accent: QColor) -> None:
    """Angular mark: a shield containing a lightning spine and two wings."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.translate(rect.topLeft())
    scale = rect.width() / 32.0
    painter.scale(scale, scale)

    shield = QPainterPath()
    shield.moveTo(16, 1)
    shield.lineTo(29, 6)
    shield.lineTo(29, 17)
    shield.lineTo(16, 31)
    shield.lineTo(3, 17)
    shield.lineTo(3, 6)
    shield.closeSubpath()
    painter.setPen(QPen(colour, 1.6))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(shield)

    spine = QPainterPath()
    spine.moveTo(16, 7)
    spine.lineTo(11, 16)
    spine.lineTo(16, 16)
    spine.lineTo(13, 25)
    spine.lineTo(21, 14)
    spine.lineTo(16, 14)
    spine.lineTo(19, 7)
    spine.closeSubpath()
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(accent)
    painter.drawPath(spine)

    painter.setPen(QPen(QColor(colour.red(), colour.green(), colour.blue(), 110), 1))
    painter.drawLine(QPointF(6, 9), QPointF(11, 9))
    painter.drawLine(QPointF(21, 9), QPointF(26, 9))
    painter.drawLine(QPointF(6, 20), QPointF(9, 20))
    painter.drawLine(QPointF(23, 20), QPointF(26, 20))
    painter.restore()


class AppHeader(QWidget):
    model_clicked = Signal()
    posture_clicked = Signal()
    approvals_clicked = Signal()
    settings_clicked = Signal()
    fullscreen_clicked = Signal()

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self.setFixedHeight(HEADER_HEIGHT)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(54, 8, 14, 8)
        layout.setSpacing(12)

        self.brand = QLabel("ZEUS", self)
        self.version = QLabel("v9.3", self)
        self.tagline = QLabel("AUTONOMOUS OFFENSIVE ORCHESTRATOR", self)
        self.rule = QWidget(self)
        self.rule.setFixedSize(1, 22)

        self.project = QLabel("NO PROJECT", self)
        self.scope = Chip("ALLOWLIST", theme, "neutral", self)
        self.target = QLabel("target —", self)

        self.pending = QToolButton(self)
        self.pending.setText("0")
        self.pending.setToolTip("Pending approvals")
        self.pending.setCursor(Qt.CursorShape.PointingHandCursor)

        self.posture = QToolButton(self)
        self.posture.setText("DISARMED")
        self.posture.setToolTip("Automatic approval posture")
        self.posture.setCursor(Qt.CursorShape.PointingHandCursor)

        self.model_button = QToolButton(self)
        self.model_button.setText("MODEL —")
        self.model_button.setToolTip("Selected model (click to change)")
        self.model_button.setCursor(Qt.CursorShape.PointingHandCursor)

        self.state_dot = Dot(theme.palette.primary, 7, self)
        self.clock = QLabel("--:--:--", self)

        self.settings_button = IconButton("settings", theme, "Settings", self)
        self.fullscreen_button = IconButton("system", theme,
                                            "Toggle full screen (F11)", self)

        layout.addWidget(self.brand)
        layout.addWidget(self.version)
        layout.addWidget(self.rule)
        layout.addWidget(self.tagline)
        layout.addSpacing(18)
        layout.addWidget(self.state_dot)
        layout.addWidget(self.project)
        layout.addWidget(self.scope)
        layout.addWidget(self.target)
        layout.addStretch(1)
        layout.addWidget(self.model_button)
        layout.addWidget(self.posture)
        layout.addWidget(self.pending)
        layout.addWidget(self.clock)
        layout.addWidget(self.settings_button)
        layout.addWidget(self.fullscreen_button)

        self.model_button.clicked.connect(self.model_clicked)
        self.posture.clicked.connect(self.posture_clicked)
        self.pending.clicked.connect(self.approvals_clicked)
        self.settings_button.clicked.connect(self.settings_clicked)
        self.fullscreen_button.clicked.connect(self.fullscreen_clicked)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self._tick()
        self.set_theme(theme)

    def _tick(self) -> None:
        self.clock.setText(time.strftime("%H:%M:%S"))

    def set_engagement(self, project: str, scope_mode: str, target: str) -> None:
        self.project.setText((project or "NO PROJECT").upper())
        # Only a genuine allowlist reads as healthy; anything else (including a
        # legacy "open" value) is a warning, never silently trusted.
        mode = (scope_mode or "").lower()
        self.scope.set_text("ALLOWLIST" if mode == "allowlist" else "SCOPE REVIEW",
                            "ok" if mode == "allowlist" else "warn")
        self.target.setText(target or "target —")

    def set_model(self, name: str) -> None:
        self.model_button.setText(f"MODEL {name.upper()}" if name else "MODEL —")

    def set_posture(self, armed: bool, level: str = "OFF") -> None:
        self.posture.setText("ARMED" if armed else "DISARMED")
        self.posture.setProperty("armed", armed)
        self.state_dot.set_colour(self._theme.palette.danger if armed
                                  else self._theme.palette.primary)
        self.posture.setStyleSheet(self._posture_style(armed))

    def set_pending(self, count: int) -> None:
        self.pending.setText(str(count))
        colour = self._theme.palette.amber if count else self._theme.palette.muted
        self.pending.setStyleSheet(
            f"QToolButton {{ color: {colour}; border: 1px solid"
            f" {self._theme.palette.amber if count else self._theme.palette.border};"
            " padding: 2px 8px; font-family: '%s'; font-size: %dpt; font-weight: 700; }}"
            % (self._theme.typography.mono, self._theme.typography.micro_size))

    def _posture_style(self, armed: bool) -> str:
        p = self._theme.palette
        colour = p.danger if armed else p.text_dim
        border = p.danger if armed else p.border
        return (f"QToolButton {{ color: {colour}; border: 1px solid {border};"
                f" padding: 2px 8px; font-family: '{self._theme.typography.sans}';"
                f" font-size: {self._theme.typography.micro_size}pt; font-weight: 700;"
                " letter-spacing: 1px; }")

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        t = theme.typography
        p = theme.palette
        self.brand.setStyleSheet(
            f"color: {p.primary_bright}; font-family: '{t.display}';"
            f"font-size: {t.display_size}pt; font-weight: 800; letter-spacing: 5px;")
        self.version.setStyleSheet(
            f"color: {p.muted}; font-family: '{t.mono}'; font-size: {t.micro_size}pt;")
        self.tagline.setStyleSheet(
            f"color: {p.text_dim}; font-family: '{t.sans}'; font-size: {t.micro_size - 1}pt;"
            " letter-spacing: 1.6px;")
        self.rule.setStyleSheet(f"background-color: {p.border};")
        self.project.setStyleSheet(
            f"color: {p.text}; font-family: '{t.sans}'; font-size: {t.label_size}pt;"
            " font-weight: 700; letter-spacing: 0.8px;")
        self.target.setStyleSheet(
            f"color: {p.primary}; font-family: '{t.mono}'; font-size: {t.micro_size}pt;")
        self.clock.setStyleSheet(
            f"color: {p.text_dim}; font-family: '{t.mono}'; font-size: {t.label_size}pt;"
            " letter-spacing: 1px;")
        self.model_button.setStyleSheet(
            f"QToolButton {{ color: {p.text_dim}; border: 1px solid {p.border};"
            f" padding: 3px 10px; font-family: '{t.mono}';"
            f" font-size: {t.micro_size}pt; }}"
            f"QToolButton:hover {{ color: {p.primary}; border-color: {p.border_active}; }}")
        self.posture.setStyleSheet(self._posture_style(self.posture.text() == "ARMED"))
        self.pending.setStyleSheet(
            f"QToolButton {{ color: {p.muted}; border: 1px solid {p.border};"
            f" padding: 2px 8px; font-family: '{t.mono}';"
            f" font-size: {t.micro_size}pt; font-weight: 700; }}")
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), QColor(p.bg_raised))
        gradient = QColor(p.primary)
        gradient.setAlpha(20)
        painter.fillRect(QRectF(0, self.height() - 1, self.width(), 1), QColor(p.border))
        painter.fillRect(QRectF(0, 0, self.width(), 1), gradient)

        draw_emblem(painter, QRectF(16, self.height() / 2 - 13, 28, 26),
                    QColor(p.primary), QColor(p.primary_bright))
        painter.end()
