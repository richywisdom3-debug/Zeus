"""Left navigation sidebar: every workspace lives here, grouped by role."""
from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame, QLabel, QScrollArea, QSizePolicy, QToolButton, QVBoxLayout, QWidget,
)

from ..icons import paint_glyph
from ..theme import SPACE, Theme

SIDEBAR_WIDTH = 196

# key, label, glyph. "chat" is the landing view (served by MainWindow because it
# merges live assistant state); everything else is a registered workspace.
PRIMARY = [
    ("chat", "AI ASSISTANT", "helix"),
    ("ops", "OPS", "terminal"),
    ("analyst", "ANALYST", "intel"),
    ("payloads", "PAYLOADS", "payload"),
    ("evolution", "EVOLUTION", "evolution"),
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
    ("control", "CONTROL", "system"),
    ("terminal", "TERMINAL", "terminal"),
    ("validation", "VALIDATION", "graph"),
    # Optional second service. The page opens without ARTEX and states that ZEUS
    # runs normally until a connection is configured.
    ("artex", "ARTEX", "globe"),
]

GROUPS = [
    ("COMMAND", PRIMARY),
    ("OPERATIONS", SECONDARY),
]

DEFAULT_KEY = "chat"


class NavButton(QToolButton):
    """Icon + label row with a filled selected state and an optional badge."""

    def __init__(self, key: str, label: str, glyph: str, theme: Theme,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.key = key
        self.label = label
        self.glyph = glyph
        self._theme = theme
        self._active = False
        self._hover = False
        self._badge = 0
        self.setCheckable(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setText(label)
        self.setFixedHeight(34)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setStyleSheet("QToolButton { border: none; background: transparent; }")
        self._refresh_font()

    def _refresh_font(self) -> None:
        self.setFont(self._theme.typography.font("micro", bold=True, spacing=0.8))

    def label_text(self) -> str:
        if self._badge:
            return f"{self.label}  ·  {self._badge}"
        return self.label

    def set_badge(self, count: int) -> None:
        self._badge = int(count)
        self.setToolTip(f"{self.label} — {count} pending" if count else self.label)
        self.update()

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
            painter.fillRect(rect, QColor(p.selection))
            painter.fillRect(QRectF(rect.left(), rect.top(), 2, rect.height()),
                             QColor(p.primary_bright))
        elif self._hover:
            painter.fillRect(rect, QColor(p.panel_alt))

        icon_colour = p.primary_bright if self._active else (
            p.primary if self._hover else p.text_dim)
        glyph_rect = QRectF(rect.left() + 10, rect.center().y() - 7, 14, 14)
        paint_glyph(painter, self.glyph, glyph_rect, QColor(icon_colour), 1.3)

        painter.setFont(self.font())
        painter.setPen(QColor(p.primary_bright if self._active else
                             (p.text if self._hover else p.muted)))
        painter.drawText(QRectF(glyph_rect.right() + 10, rect.top(),
                                rect.width() - glyph_rect.right() - 16, rect.height()),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self.label_text())
        painter.end()

    def sizeHint(self) -> QSize:
        return QSize(SIDEBAR_WIDTH - 2 * SPACE["sm"], 34)


class NavRail(QWidget):
    """Vertical sidebar listing every workspace, grouped by role."""

    navigate = Signal(str)

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._buttons: dict[str, NavButton] = {}
        self._current = DEFAULT_KEY
        self.setObjectName("NavSidebar")
        self.setFixedWidth(SIDEBAR_WIDTH)
        self.setMinimumHeight(240)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        root.addWidget(scroll, 1)

        content = QWidget()
        column = QVBoxLayout(content)
        column.setContentsMargins(SPACE["xs"], SPACE["sm"], SPACE["xs"], SPACE["sm"])
        column.setSpacing(1)

        for group_title, entries in GROUPS:
            column.addWidget(self._caption(group_title, top=SPACE["sm"]))
            for key, label, glyph in entries:
                button = NavButton(key, label, glyph, theme, content)
                button.clicked.connect(lambda _=False, k=key: self.select(k))
                column.addWidget(button)
                self._buttons[key] = button

        column.addStretch(1)
        scroll.setWidget(content)
        self._buttons[DEFAULT_KEY].set_active(True)

    def _caption(self, text: str, top: int = 0) -> QLabel:
        label = QLabel(text)
        label.setFont(self._theme.typography.font("micro", bold=True, spacing=1.4))
        label.setStyleSheet(
            f"color: {self._theme.palette.muted}; background: transparent;"
            f" padding: {top}px {SPACE['xs']}px {SPACE['xs']}px {SPACE['xs']}px;")
        return label

    # ---- selection ----
    def select(self, key: str) -> None:
        if key not in self._buttons:
            return
        self.set_current(key)
        self.navigate.emit(key)

    def set_current(self, key: str) -> None:
        """Highlight ``key`` without emitting (used when MainWindow navigates)."""
        if key not in self._buttons:
            return
        previous = self._buttons.get(self._current)
        if previous is not None:
            previous.set_active(False)
        self._current = key
        self._buttons[key].set_active(True)

    def current(self) -> str:
        return self._current

    def set_badge(self, key: str, count: int) -> None:
        button = self._buttons.get(key)
        if button:
            button.set_badge(count)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        for button in self._buttons.values():
            button.set_theme(theme)
        self.update()
