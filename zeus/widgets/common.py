"""Small shared UI primitives used across every workspace."""
from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget,
)

from ..icons import icon
from ..theme import SPACE, Theme


class MicroLabel(QLabel):
    def __init__(self, text: str, parent: QWidget | None = None):
        super().__init__(text.upper(), parent)
        self.setObjectName("MicroLabel")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)


class FieldLabel(QLabel):
    def __init__(self, text: str, parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName("FieldLabel")
        self.setMinimumWidth(84)


class ValueLabel(QLabel):
    def __init__(self, text: str = "", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName("Value")
        self.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)


def separator(theme: Theme, horizontal: bool = True) -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine if horizontal else QFrame.Shape.VLine)
    line.setFixedHeight(1 if horizontal else 0)
    line.setFixedWidth(0 if horizontal else 1)
    line.setStyleSheet(f"background-color: {theme.palette.grid}; border: none;")
    return line


class Rule(QWidget):
    """One-pixel rule with an optional bright leading segment."""

    def __init__(self, theme: Theme, accent_fraction: float = 0.0,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.theme = theme
        self.accent_fraction = accent_fraction
        self.setFixedHeight(1)

    def set_theme(self, theme: Theme) -> None:
        self.theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        p = self.theme.palette
        painter.fillRect(self.rect(), QColor(p.grid))
        if self.accent_fraction > 0:
            width = int(self.width() * min(1.0, self.accent_fraction))
            painter.fillRect(0, 0, width, 1, QColor(p.primary))
        painter.end()


class Dot(QWidget):
    """Status dot with an optional pulse driven by real state only."""

    def __init__(self, colour: str = "#41CD91", size: int = 8,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._colour = QColor(colour)
        self._size = size
        self._glow = 0.0
        self.setFixedSize(size + 8, size + 8)

    def set_colour(self, colour: str | QColor) -> None:
        self._colour = QColor(colour)
        self.update()

    def set_glow(self, value: float) -> None:
        self._glow = max(0.0, min(1.0, value))
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        cx, cy = self.width() / 2, self.height() / 2
        if self._glow > 0:
            halo = QColor(self._colour)
            halo.setAlpha(int(90 * self._glow))
            painter.setBrush(halo)
            painter.setPen(Qt.PenStyle.NoPen)
            r = self._size / 2 + 4 * self._glow
            painter.drawEllipse(QRectF(cx - r, cy - r, r * 2, r * 2))
        painter.setBrush(self._colour)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QRectF(cx - self._size / 2, cy - self._size / 2,
                                   self._size, self._size))
        painter.end()


class Chip(QWidget):
    """Compact status chip: tier, severity, classification."""

    def __init__(self, text: str, theme: Theme, tone: str = "neutral",
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._text = text.upper()
        self._theme = theme
        self._tone = tone
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        font = theme.typography.font("micro", bold=True, spacing=0.8)
        self._font = font
        metrics = self.fontMetrics()
        self.setFixedHeight(18)
        self.setMinimumWidth(metrics.horizontalAdvance(self._text) + 16)

    def set_text(self, text: str, tone: str | None = None) -> None:
        self._text = text.upper()
        if tone:
            self._tone = tone
        self.setMinimumWidth(self.fontMetrics().horizontalAdvance(self._text) + 16)
        self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def _colours(self) -> tuple[QColor, QColor]:
        p = self._theme.palette
        tone = self._tone
        if tone == "danger":
            return QColor(p.danger), QColor(255, 77, 77, 34)
        if tone == "warn":
            return QColor(p.amber), QColor(255, 200, 87, 30)
        if tone == "ok":
            return QColor(p.primary), QColor(65, 205, 145, 28)
        if tone == "info":
            return QColor(p.info), QColor(94, 200, 255, 26)
        return QColor(p.muted), QColor(255, 255, 255, 8)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        fg, bg = self._colours()
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        painter.setPen(QPen(fg, 1))
        painter.setBrush(bg)
        painter.drawRect(rect)
        painter.setPen(fg)
        painter.setFont(self._font)
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._text)
        painter.end()


class IconButton(QPushButton):
    def __init__(self, glyph: str, theme: Theme, tooltip: str = "",
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self.setFixedSize(28, 26)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlat(True)
        self.setToolTip(tooltip)
        self.setIcon(icon(glyph, theme.palette.primary))
        self.setIconSize(QSize(15, 15))
        self.setStyleSheet("QPushButton { border: 1px solid transparent; padding: 0; }"
                           f"QPushButton:hover {{ border-color: {theme.palette.border}; }}")

    def set_glyph(self, glyph: str) -> None:
        self.setIcon(icon(glyph, self._theme.palette.primary))


class Field(QWidget):
    """Label + editor pair on one horizontal line."""

    def __init__(self, label: str, editor: QWidget, theme: Theme,
                 parent: QWidget | None = None, label_width: int = 88):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE["sm"])
        self.label = FieldLabel(label)
        self.label.setMinimumWidth(label_width)
        self.label.setMaximumWidth(label_width)
        layout.addWidget(self.label)
        layout.addWidget(editor, 1)
        self.editor = editor

    def set_label_width(self, width: int) -> None:
        self.label.setMinimumWidth(width)
        self.label.setMaximumWidth(width)


class StatTile(QWidget):
    """Compact KPI tile: caption, value, unit and a proportional bar."""

    def __init__(self, caption: str, theme: Theme, unit: str = "",
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._caption = caption
        self._value = "--"
        self._unit = unit
        self._fraction: float | None = None
        self._theme = theme
        self.setMinimumHeight(46)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_value(self, value: str, fraction: float | None = None,
                  unit: str | None = None) -> None:
        self._value = value
        self._fraction = fraction
        if unit is not None:
            self._unit = unit
        self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = self._theme
        p = t.palette
        rect = QRectF(self.rect()).adjusted(0, 0, -1, -1)

        painter.setFont(t.typography.font("micro", spacing=1.0))
        painter.setPen(QColor(p.muted))
        painter.drawText(rect.adjusted(0, 0, 0, -26), Qt.AlignmentFlag.AlignLeft
                         | Qt.AlignmentFlag.AlignVCenter, self._caption.upper())

        painter.setFont(t.typography.font("value", bold=True))
        painter.setPen(QColor(p.primary_bright if self._fraction is not None
                              else p.text_dim))
        text_rect = rect.adjusted(0, 12, 0, -6)
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignLeft
                         | Qt.AlignmentFlag.AlignVCenter, self._value)
        if self._unit:
            painter.setFont(t.typography.font("micro"))
            painter.setPen(QColor(p.muted))
            painter.drawText(text_rect, Qt.AlignmentFlag.AlignRight
                             | Qt.AlignmentFlag.AlignVCenter, self._unit)

        bar_rect = QRectF(0, self.height() - 5, self.width() - 1, 2)
        painter.fillRect(bar_rect, QColor(p.grid))
        if self._fraction is not None:
            fill = QColor(p.primary if self._fraction < 0.85 else p.amber)
            if self._fraction >= 0.95:
                fill = QColor(p.danger)
            painter.fillRect(QRectF(bar_rect.x(), bar_rect.y(),
                                    bar_rect.width() * max(0.0, min(1.0, self._fraction)),
                                    bar_rect.height()), fill)
        painter.end()


class EmptyState(QWidget):
    """What a panel shows before it holds data.

    A blank rectangle tells the operator nothing and reads as unfinished. This
    states what the panel will contain and what fills it. Deliberately quiet:
    it must never compete with real data once that arrives.
    """

    def __init__(self, glyph: str, title: str, detail: str, theme: Theme,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(SPACE["sm"])
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._glyph = glyph
        self._theme = theme
        self._icon = QLabel()
        self._icon.setPixmap(icon(glyph, theme.palette.muted, 30).pixmap(30, 30))
        self._icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._title = QLabel(title)
        self._title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._title.setWordWrap(True)
        self._title.setStyleSheet(
            f"color: {theme.palette.text_dim}; font-weight: 600; letter-spacing: 0.6px;")
        self._detail = QLabel(detail)
        self._detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # Wrapped text must be allowed to be narrower than its ideal width, and
        # its minimum height must follow the wrap or the label is cut off at the
        # bottom of a short panel (the text asks for one long line, gets the
        # column width, and the surplus lines fall outside the widget).
        self._detail.setWordWrap(True)
        self._detail.setSizePolicy(QSizePolicy.Policy.Ignored,
                                   QSizePolicy.Policy.Preferred)
        self._detail.setMinimumWidth(100)
        self._detail.setStyleSheet(
            f"color: {theme.palette.muted}; font-family: '{theme.typography.mono}';"
            f"font-size: {max(8, theme.typography.micro_size)}pt;")
        layout.addWidget(self._icon)
        layout.addWidget(self._title)
        layout.addWidget(self._detail)

    def resizeEvent(self, event) -> None:  # noqa: N802
        """Grow the wrapped label to the height its current width needs.

        A wrapped QLabel does not tell the layout how tall it must be, so in a
        short panel the trailing lines fall outside the widget. Only ever grows:
        reducing the height here squeezes the text and clips it further.
        """
        super().resizeEvent(event)
        width = max(40, self._detail.width())
        needed = self._detail.heightForWidth(width)
        if needed > self._detail.height():
            self._detail.setMinimumHeight(needed)


class MetricRow(QWidget):
    """Label / value row with a dotted leader, used in dense readouts."""

    def __init__(self, label: str, theme: Theme, value: str = "--",
                 parent: QWidget | None = None):
        super().__init__(parent)
        self._label = label.upper()
        self._value = value
        self._theme = theme
        self.setFixedHeight(20)

    def set_value(self, value: str) -> None:
        if value != self._value:
            self._value = value
            self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        t = self._theme
        p = t.palette
        painter.setFont(t.typography.font("micro", spacing=0.8))
        painter.setPen(QColor(p.muted))
        label_width = painter.fontMetrics().horizontalAdvance(self._label) + 6
        painter.drawText(QRectF(0, 0, label_width, self.height()),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self._label)
        # dotted leader
        dot_y = self.height() / 2
        x = label_width + 4
        pen = QPen(QColor(p.grid), 1, Qt.PenStyle.DotLine)
        painter.setPen(pen)
        painter.drawLine(int(x), int(dot_y), int(self.width() - 4), int(dot_y))
        painter.setFont(t.typography.font("value"))
        painter.setPen(QColor(p.text))
        painter.drawText(QRectF(0, 0, self.width(), self.height()),
                         Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                         self._value)


__all__ = ["MicroLabel", "FieldLabel", "ValueLabel", "EmptyState", "separator"]
