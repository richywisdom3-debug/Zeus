"""Primary and secondary navigation rails."""
from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QHBoxLayout, QSizePolicy, QToolButton, QWidget,
)

from ..icons import paint_glyph
from ..theme import NAV_HEIGHT, Theme

PRIMARY = [
    ("ops", "OPS", "terminal"),
    ("analyst", "ANALYST", "intel"),
    ("payloads", "PAYLOADS", "payload"),
    ("evolution", "EVOLUTION", "helix"),
    ("crypto", "CRYPTOGRAPHY", "lock"),
    ("opsec", "OPSEC", "shield"),
    ("system", "SYSTEM", "system"),
]

SECONDARY = [
    ("assess", "ASSESS", "assess"),
    ("defense", "DEFENSE", "defense"),
    ("reports", "REPORTS", "report"),
    ("tasks", "TASKS", "tasks"),
    ("intel", "INTEL", "globe"),
    ("knowledge", "VAULT", "book"),
    ("graph", "GRAPH", "graph"),
    ("explorer", "EXPLORER", "code"),
    ("approvals", "APPROVALS", "approvals"),
    ("terminal", "TERMINAL", "terminal"),
]


class NavButton(QToolButton):
    """Icon + micro-caps label with a filled active state."""

    def __init__(self, key: str, label: str, glyph: str, theme: Theme,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.key = key
        self.label = label
        self.glyph = glyph
        self._theme = theme
        self._active = False
        self._hover = False
        self.setCheckable(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextUnderIcon)
        self.setText(label)
        self.setIconSize(QSize(16, 16))
        self.setFixedHeight(NAV_HEIGHT - 8)
        self.setMinimumWidth(78)
        self.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        self.setStyleSheet("QToolButton { border: none; background: transparent; }")
        self._refresh_font()

    def _refresh_font(self) -> None:
        font = self._theme.typography.font("micro", bold=True, spacing=1.0)
        self.setFont(font)

    def set_active(self, active: bool) -> None:
        self._active = active
        self.update()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self._refresh_font()
        self.update()

    def enterEvent(self, event) -> None:  # noqa: N802
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect())

        if self._active:
            fill = QColor(p.selection)
            painter.fillRect(rect, fill)
            painter.fillRect(QRectF(rect.left(), rect.top(), rect.width(), 2),
                             QColor(p.primary_bright))
        elif self._hover:
            painter.fillRect(rect, QColor(p.panel_alt))

        icon_colour = p.primary_bright if self._active else (
            p.primary if self._hover else p.text_dim)
        glyph_rect = QRectF(rect.center().x() - 8, rect.top() + 9, 16, 16)
        paint_glyph(painter, self.glyph, glyph_rect, QColor(icon_colour), 1.3)

        painter.setFont(self.font())
        painter.setPen(QColor(p.primary_bright if self._active else
                             (p.text if self._hover else p.muted)))
        painter.drawText(QRectF(rect.left(), glyph_rect.bottom() + 1,
                                rect.width(), rect.bottom() - glyph_rect.bottom() - 2),
                         Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter,
                         self.label)
        painter.end()

    def sizeHint(self) -> QSize:
        width = max(78, self.fontMetrics().horizontalAdvance(self.label) + 22)
        return QSize(width, NAV_HEIGHT - 8)


class NavRail(QWidget):
    navigate = Signal(str)

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._buttons: dict[str, NavButton] = {}
        self._current = "ops"

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(2)
        for key, label, glyph in PRIMARY:
            button = NavButton(key, label, glyph, theme, self)
            button.clicked.connect(lambda _=False, k=key: self.select(k))
            outer.addWidget(button)
            self._buttons[key] = button
        outer.addSpacing(14)
        divider = QWidget(self)
        divider.setFixedWidth(1)
        divider.setStyleSheet(f"background-color: {theme.palette.grid};")
        outer.addWidget(divider)
        outer.addSpacing(10)
        for key, label, glyph in SECONDARY:
            button = NavButton(key, label, glyph, theme, self)
            button.setMinimumWidth(70)
            button.clicked.connect(lambda _=False, k=key: self.select(k))
            outer.addWidget(button)
            self._buttons[key] = button
        outer.addStretch(1)
        self.setFixedHeight(NAV_HEIGHT)
        self._buttons["ops"].set_active(True)

    def select(self, key: str) -> None:
        if key not in self._buttons:
            return
        self._buttons[self._current].set_active(False)
        self._current = key
        self._buttons[key].set_active(True)
        self.navigate.emit(key)

    def current(self) -> str:
        return self._current

    def set_badge(self, key: str, count: int) -> None:
        button = self._buttons.get(key)
        if not button:
            return
        button.setToolTip(f"{button.label} — {count} pending" if count
                          else button.label)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        for button in self._buttons.values():
            button.set_theme(theme)
        self.update()
