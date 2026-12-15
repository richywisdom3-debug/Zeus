"""Data graphics drawn with QPainter: sparklines, histograms and meters."""
from __future__ import annotations

from collections import deque

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

from ..theme import Theme


class Sparkline(QWidget):
    """Rolling series line for a real sampled metric."""

    def __init__(self, theme: Theme, capacity: int = 64, colour: str | None = None,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._values: deque[float] = deque(maxlen=capacity)
        self._colour = colour
        self._maximum = 100.0
        self.setMinimumHeight(26)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def push(self, value: float | None) -> None:
        if value is None:
            return
        self._values.append(float(value))
        self.update()

    def clear(self) -> None:
        self._values.clear()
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
        colour = QColor(self._colour or p.primary)
        rect = QRectF(self.rect()).adjusted(0, 2, -1, -2)

        painter.setPen(QPen(QColor(p.grid), 1))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())

        if len(self._values) < 2:
            painter.setPen(QColor(p.muted))
            painter.setFont(self._theme.typography.font("micro"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, "AWAITING SAMPLES")
            painter.end()
            return

        values = list(self._values)
        top = max(self._maximum, max(values) * 1.15, 1.0)
        step = rect.width() / max(1, len(values) - 1)
        points = [
            QPointF(rect.left() + i * step,
                    rect.bottom() - (min(v, top) / top) * rect.height())
            for i, v in enumerate(values)
        ]

        fill = QPainterPath()
        fill.moveTo(points[0].x(), rect.bottom())
        for point in points:
            fill.lineTo(point)
        fill.lineTo(points[-1].x(), rect.bottom())
        fill.closeSubpath()
        gradient = QLinearGradient(0, rect.top(), 0, rect.bottom())
        top_colour = QColor(colour)
        top_colour.setAlpha(64)
        bottom_colour = QColor(colour)
        bottom_colour.setAlpha(0)
        gradient.setColorAt(0.0, top_colour)
        gradient.setColorAt(1.0, bottom_colour)
        painter.fillPath(fill, gradient)

        line = QPainterPath(points[0])
        for point in points[1:]:
            line.lineTo(point)
        painter.setPen(QPen(colour, 1.3))
        painter.drawPath(line)
        painter.setBrush(colour)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(points[-1], 2.2, 2.2)
        painter.end()


class Histogram(QWidget):
    """Fixed-bucket activity histogram, fed by real events."""

    def __init__(self, theme: Theme, buckets: int = 28, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._buckets = [0] * buckets
        self.setMinimumHeight(34)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def push(self, amount: int = 1) -> None:
        self._buckets.pop(0)
        self._buckets.append(max(0, amount))
        self.update()

    def set_series(self, values: list[int]) -> None:
        n = len(self._buckets)
        self._buckets = (values[-n:] + [0] * n)[-n:]
        self.update()

    def total(self) -> int:
        return sum(self._buckets)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        p = self._theme.palette
        rect = QRectF(self.rect())
        peak = max(1, max(self._buckets))
        gap = 2
        width = max(2.0, (rect.width() - gap * (len(self._buckets) - 1)) / len(self._buckets))
        for i, value in enumerate(self._buckets):
            x = rect.left() + i * (width + gap)
            height = (value / peak) * (rect.height() - 4) if value else 0
            height = max(1.5 if value else 0.0, height)
            colour = QColor(p.primary if value < peak else p.primary_bright)
            if value == 0:
                colour = QColor(p.grid)
            colour.setAlpha(210 if value else 160)
            painter.fillRect(QRectF(x, rect.bottom() - height, width, height), colour)
        painter.end()


class Meter(QWidget):
    """Segmented horizontal meter for utilisation values."""

    SEGMENTS = 24

    def __init__(self, theme: Theme, colour: str | None = None,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._fraction: float | None = None
        self._colour = colour
        self.setFixedHeight(8)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_value(self, fraction: float | None) -> None:
        self._fraction = None if fraction is None else max(0.0, min(1.0, fraction))
        self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        p = self._theme.palette
        rect = QRectF(self.rect())
        gap = 2
        width = max(2.0, (rect.width() - gap * (self.SEGMENTS - 1)) / self.SEGMENTS)
        active = int(round((self._fraction or 0.0) * self.SEGMENTS))
        for i in range(self.SEGMENTS):
            x = rect.left() + i * (width + gap)
            if self._fraction is None:
                colour = QColor(p.muted)
                colour.setAlpha(50)
            elif i < active:
                base = self._colour or p.primary
                if self._fraction >= 0.92:
                    base = p.danger
                elif self._fraction >= 0.8:
                    base = p.amber
                colour = QColor(base)
            else:
                colour = QColor(p.grid)
            painter.fillRect(QRectF(x, rect.top(), width, rect.height()), colour)
        painter.end()


class RadialGauge(QWidget):
    """Arc gauge for a bounded real value (risk score, coverage)."""

    def __init__(self, theme: Theme, label: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._fraction: float = 0.0
        self._text = "--"
        self._label = label
        self.setMinimumSize(96, 96)

    def set_value(self, fraction: float, text: str) -> None:
        self._fraction = max(0.0, min(1.0, fraction))
        self._text = text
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
        side = min(self.width(), self.height()) - 8
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        painter.setPen(QPen(QColor(p.grid), 5))
        painter.drawArc(rect, 225 * 16, -270 * 16)
        colour = QColor(p.primary)
        if self._fraction >= 0.8:
            colour = QColor(p.amber)
        if self._fraction >= 0.95:
            colour = QColor(p.danger)
        painter.setPen(QPen(colour, 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
        painter.drawArc(rect, 225 * 16, int(-270 * 16 * self._fraction))
        painter.setPen(QColor(p.text))
        font = self._theme.typography.font("mono", bold=True)
        font.setPointSize(self._theme.typography.value_size + 3)
        painter.setFont(font)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._text)
        if self._label:
            painter.setFont(self._theme.typography.font("micro", spacing=1.0))
            painter.setPen(QColor(p.muted))
            painter.drawText(QRectF(rect.left(), rect.center().y() + 14, rect.width(), 16),
                             Qt.AlignmentFlag.AlignCenter, self._label.upper())
        painter.end()
