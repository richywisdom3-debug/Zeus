"""Bottom status bar: measured system state, posture and pending work."""
from __future__ import annotations

import time

from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QLabel, QWidget

from ..telemetry import SystemSample, human_bytes, human_rate
from ..theme import STATUSBAR_HEIGHT, Theme
from .common import Chip, Dot


class _Stat(QWidget):
    def __init__(self, caption: str, theme: Theme, width: int = 108,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._caption = caption
        self._value = "--"
        self._fraction: float | None = None
        self._theme = theme
        self.setFixedWidth(width)
        self.setFixedHeight(STATUSBAR_HEIGHT - 12)

    def set_value(self, value: str, fraction: float | None = None) -> None:
        self._value = value
        self._fraction = fraction
        self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p = self._theme.palette
        t = self._theme.typography
        painter.setFont(t.font("micro", spacing=0.9))
        painter.setPen(QColor(p.muted))
        painter.drawText(QRectF(0, 0, self.width(), 12),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self._caption.upper())
        painter.setFont(t.font("mono"))
        painter.setPen(QColor(p.text))
        painter.drawText(QRectF(0, 10, self.width(), 14),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self._value)
        if self._fraction is not None:
            y = self.height() - 2
            painter.fillRect(QRectF(0, y, self.width(), 2), QColor(p.grid))
            colour = QColor(p.primary)
            if self._fraction >= 0.9:
                colour = QColor(p.danger)
            elif self._fraction >= 0.78:
                colour = QColor(p.amber)
            painter.fillRect(QRectF(0, y, self.width() * max(0.0, min(1.0, self._fraction)), 2),
                             colour)
        painter.end()


class StatusBar(QWidget):
    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self.setFixedHeight(STATUSBAR_HEIGHT)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 6, 14, 6)
        layout.setSpacing(16)

        self.brand = QLabel("ZEUS", self)
        self.version = QLabel("v9.3", self)
        self.state_dot = Dot(theme.palette.primary, 7, self)
        self.state_label = QLabel("READY", self)
        self.state_label.setStyleSheet(
            f"color: {theme.palette.primary}; font-family: '{theme.typography.sans}';"
            f"font-size: {theme.typography.micro_size}pt; font-weight: 700; letter-spacing: 1.2px;")

        self.cpu = _Stat("CPU", theme, 92, self)
        self.mem = _Stat("MEM", theme, 108, self)
        self.disk = _Stat("DISK", theme, 100, self)
        self.net = _Stat("NET", theme, 132, self)

        self.ops_label = QLabel("0 ACTIVE OPS", self)
        self.pending_chip = Chip("0 PENDING", theme, "neutral", self)
        self.control_chip = Chip("CONTROL OFF", theme, "neutral", self)
        self.auto_chip = Chip("AUTO-APPROVE OFF", theme, "neutral", self)
        self.clock = QLabel("", self)

        layout.addWidget(self.brand)
        layout.addWidget(self.version)
        layout.addSpacing(6)
        layout.addWidget(self.state_dot)
        layout.addWidget(self.state_label)
        layout.addSpacing(8)
        layout.addWidget(self.cpu)
        layout.addWidget(self.mem)
        layout.addWidget(self.disk)
        layout.addWidget(self.net)
        layout.addStretch(1)
        layout.addWidget(self.ops_label)
        layout.addWidget(self.pending_chip)
        layout.addWidget(self.control_chip)
        layout.addWidget(self.auto_chip)
        layout.addSpacing(4)
        layout.addWidget(self.clock)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick_clock)
        self._timer.start(1000)
        self.set_theme(theme)
        self._tick_clock()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.brand.setStyleSheet(
            f"color: {theme.palette.primary_bright}; font-family: '{theme.typography.display}';"
            f"font-size: {theme.typography.label_size + 2}pt; font-weight: 800;"
            " letter-spacing: 3px;")
        self.version.setStyleSheet(
            f"color: {theme.palette.muted}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt;")
        self.ops_label.setStyleSheet(
            f"color: {theme.palette.text_dim}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt; letter-spacing: 0.6px;")
        self.clock.setStyleSheet(
            f"color: {theme.palette.text_dim}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt;")
        self.state_label.setStyleSheet(
            f"color: {theme.palette.primary}; font-family: '{theme.typography.sans}';"
            f"font-size: {theme.typography.micro_size}pt; font-weight: 700; letter-spacing: 1.2px;")
        for stat in (self.cpu, self.mem, self.disk, self.net):
            stat.set_theme(theme)
        for chip in (self.pending_chip, self.control_chip, self.auto_chip):
            chip.set_theme(theme)
        self.update()

    def _tick_clock(self) -> None:
        self.clock.setText(time.strftime("%H:%M:%S"))

    def update_sample(self, sample: SystemSample) -> None:
        cpu = sample.cpu_percent
        self.cpu.set_value("N/A" if cpu is None else f"{cpu:4.1f}%",
                           None if cpu is None else cpu / 100.0)
        if sample.mem_used is not None and sample.mem_total:
            self.mem.set_value(f"{human_bytes(sample.mem_used)}/{human_bytes(sample.mem_total)}",
                               sample.mem_fraction)
        else:
            self.mem.set_value("N/A")
        if sample.disk_fraction is not None:
            self.disk.set_value(f"{sample.disk_fraction * 100:4.1f}%", sample.disk_fraction)
        else:
            self.disk.set_value("N/A")
        if sample.net_recv is None and sample.net_sent is None:
            self.net.set_value("N/A")
        else:
            self.net.set_value(f"↓{human_rate(sample.net_recv)} ↑{human_rate(sample.net_sent)}")

    def set_status(self, text: str, tone: str = "ok") -> None:
        p = self._theme.palette
        colour = {"ok": p.primary, "warn": p.amber, "danger": p.danger,
                  "busy": p.info}.get(tone, p.text_dim)
        self.state_label.setText(text.upper())
        self.state_label.setStyleSheet(
            f"color: {colour}; font-family: '{self._theme.typography.sans}';"
            f"font-size: {self._theme.typography.micro_size}pt; font-weight: 700;"
            " letter-spacing: 1.2px;")
        self.state_dot.set_colour(colour)

    def set_pending(self, count: int) -> None:
        if count:
            self.pending_chip.set_text(f"{count} PENDING", "warn")
        else:
            self.pending_chip.set_text("0 PENDING", "neutral")

    def set_control(self, enabled: bool, waiting: int = 0) -> None:
        """Whether machine control is on, and how many calls are parked on it."""
        if not enabled:
            self.control_chip.set_text("CONTROL OFF", "neutral")
        elif waiting:
            self.control_chip.set_text(f"CONTROL · {waiting} AWAITING", "warn")
        else:
            self.control_chip.set_text("CONTROL ARMED", "ok")

    def set_auto(self, level: str, tiers: list[str] | None = None) -> None:
        if level == "OFF":
            self.auto_chip.set_text("AUTO-APPROVE OFF", "neutral")
        else:
            suffix = f" {'/'.join(tiers or [])}" if tiers else ""
            self.auto_chip.set_text(f"AUTO {level}{suffix}", "danger"
                                    if level in ("PROJECT", "PERMANENT") else "warn")

    def set_operations(self, active: int, total: int = 0) -> None:
        self.ops_label.setText(f"{active} ACTIVE OPS" + (f" · {total} TOTAL" if total else ""))

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.fillRect(self.rect(), QColor(p.panel))
        painter.setPen(QPen(QColor(p.border), 1))
        painter.drawLine(0, 0, self.width(), 0)
        painter.end()
