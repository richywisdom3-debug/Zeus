"""Panel chrome and the application stage backdrop.

The panel is the single structural unit of the interface: an outlined surface
with 45-degree chamfers, corner brackets, a micro-caps title row and a rule.
"""
from __future__ import annotations

from PySide6.QtCore import (
    Property, QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt, Signal,
)
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget,
)

from ..theme import GUTTER, SPACE, Theme
from .common import MicroLabel, Rule


def chamfer_path(rect: QRectF, chamfer: float = 12.0,
                 corners: tuple[str, ...] = ("tr", "bl")) -> QPainterPath:
    path = QPainterPath()
    x, y, w, h = rect.x(), rect.y(), rect.width(), rect.height()
    c = min(chamfer, w / 2, h / 2)
    path.moveTo(x, y)
    if "tr" in corners:
        path.lineTo(x + w - c, y)
        path.lineTo(x + w, y + c)
    else:
        path.lineTo(x + w, y)
    if "br" in corners:
        path.lineTo(x + w, y + h - c)
        path.lineTo(x + w - c, y + h)
    else:
        path.lineTo(x + w, y + h)
    if "bl" in corners:
        path.lineTo(x + c, y + h)
        path.lineTo(x, y + h - c)
    else:
        path.lineTo(x, y + h)
    if "tl" in corners:
        path.lineTo(x, y + c)
        path.lineTo(x + c, y)
    else:
        path.lineTo(x, y)
    path.closeSubpath()
    return path


class Panel(QFrame):
    """Outlined surface with title row, caption slot and optional actions.

    ``tier`` controls how much chrome the surface earns. Not every panel is
    equally important, and drawing them all with the same outline, brackets and
    accent rule flattens the hierarchy the interface needs:

    * ``"primary"`` - the surface the operator works in right now: full outline,
      corner brackets, accent rule.
    * ``"standard"`` (default) - a normal panel: outline and accent rule, no
      brackets.
    * ``"quiet"`` - supporting readouts: no outline at all, separated by space
      instead of a box, so the eye is not asked to read ten identical frames.
    """

    activated = Signal()

    def __init__(self, title: str, theme: Theme, caption: str = "",
                 parent: QWidget | None = None, *, dense: bool = False,
                 scroll: bool = False, chamfer: float = 12.0,
                 brackets: bool | None = None, tier: str = "standard"):
        super().__init__(parent)
        # The tier is known before setObjectName, because the stylesheet gives
        # #Panel a solid fill: a quiet panel must not inherit it or it would
        # still paint a box even though paintEvent draws nothing.
        self._tier = tier if tier in ("primary", "standard", "quiet") else "standard"
        self.setObjectName("PanelQuiet" if self._tier == "quiet" else "Panel")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self._theme = theme
        self._title = title.upper()
        self._caption = caption.upper()
        self._dense = dense
        self._chamfer = chamfer
        # Brackets default per tier; an explicit argument still wins.
        self._brackets = (self._tier == "primary") if brackets is None else brackets
        self._hover = 0.0
        self._active = False
        self._severity = ""
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(SPACE["md"] + 2, SPACE["sm"] + 2,
                                 SPACE["md"] + 2, SPACE["sm"] + 2)
        outer.setSpacing(SPACE["xs"] if dense else SPACE["sm"])

        self.header = QWidget(self)
        self.header.setFixedHeight(18 if dense else 20)
        header_layout = QHBoxLayout(self.header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(SPACE["sm"])
        self.title_label = QLabel(self._title, self.header)
        self.title_label.setObjectName("PanelTitle")
        self.caption_label = QLabel(self._caption, self.header)
        self.caption_label.setObjectName("PanelCaption")
        self.caption_label.setAlignment(Qt.AlignmentFlag.AlignRight
                                        | Qt.AlignmentFlag.AlignVCenter)
        self.actions = QWidget(self.header)
        self.actions_layout = QHBoxLayout(self.actions)
        self.actions_layout.setContentsMargins(0, 0, 0, 0)
        self.actions_layout.setSpacing(SPACE["xs"])
        header_layout.addWidget(self.title_label, 0)
        header_layout.addStretch(1)
        header_layout.addWidget(self.caption_label, 0)
        header_layout.addWidget(self.actions, 0)
        outer.addWidget(self.header)

        self.rule = Rule(theme, accent_fraction=0.18, parent=self)
        outer.addWidget(self.rule)

        self.body = QWidget(self)
        self.body.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.body_layout = QVBoxLayout(self.body)
        self.body_layout.setContentsMargins(0, SPACE["xs"], 0, 0)
        self.body_layout.setSpacing(SPACE["sm"])
        outer.addWidget(self.body, 1)
        self.set_theme(theme)
        self._anim = QPropertyAnimation(self, b"hoverProgress", self)
        self._anim.setDuration(120)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    # ---- API ----
    def set_title(self, text: str) -> None:
        self._title = text.upper()
        self.title_label.setText(self._title)

    def set_caption(self, text: str) -> None:
        self._caption = text.upper()
        self.caption_label.setText(self._caption)

    def set_active(self, active: bool) -> None:
        if self._active != active:
            self._active = active
            self.update()

    def set_severity(self, severity: str) -> None:
        self._severity = severity
        self.update()

    def add_action(self, widget: QWidget) -> None:
        self.actions_layout.addWidget(widget)

    def add(self, widget: QWidget, stretch: int = 0) -> None:
        self.body_layout.addWidget(widget, stretch)

    def add_layout(self, layout, stretch: int = 0) -> None:
        self.body_layout.addLayout(layout, stretch)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.rule.set_theme(theme)
        # Accent is a hierarchy signal, not decoration. Primary surfaces get the
        # emerald title; supporting readouts use neutral text so the eye is drawn
        # to the surface being worked in rather than to ten equal headings.
        title_colour = (theme.palette.primary if self._tier in ("primary", "standard")
                        else theme.palette.text_dim)
        self.title_label.setStyleSheet(
            f"color: {title_colour}; font-family: '{theme.typography.sans}';"
            f"font-size: {theme.typography.title_size}pt; font-weight: 700;"
            " letter-spacing: 1.1px;")
        self.caption_label.setStyleSheet(
            f"color: {theme.palette.muted}; font-family: '{theme.typography.mono}';"
            f"font-size: {theme.typography.micro_size}pt; letter-spacing: 0.5px;")
        # The accent rule on a quiet panel would rebuild the very frame it drops.
        self.rule.setVisible(self._tier != "quiet")
        self.update()

    # ---- hover animation ----
    def _get_hover(self) -> float:
        return self._hover

    def _set_hover(self, value: float) -> None:
        self._hover = value
        self.update()

    hoverProgress = Property(float, _get_hover, _set_hover)

    def enterEvent(self, event) -> None:  # noqa: N802
        self.activated.emit()
        if self._theme.reduced_motion:
            self._set_hover(1.0)
        else:
            self._anim.stop()
            self._anim.setStartValue(self._hover)
            self._anim.setEndValue(1.0)
            self._anim.start()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802
        if self._theme.reduced_motion:
            self._set_hover(0.0)
        else:
            self._anim.stop()
            self._anim.setStartValue(self._hover)
            self._anim.setEndValue(0.0)
            self._anim.start()
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        path = chamfer_path(rect, self._chamfer)

        # A quiet panel is held apart by space, not by chrome. Drawing the fill
        # and outline would rebuild the grid of identical boxes that makes the
        # dashboard read as one repeated template. Its edge appears only when it
        # carries information: an alert, or the active surface.
        if self._tier == "quiet" and not (self._active or self._severity):
            painter.end()
            return

        painter.fillPath(path, QColor(p.panel))
        if self._tier == "quiet":
            border = QColor(p.amber if self._severity == "warn"
                            else p.danger if self._severity == "danger"
                            else p.border)
        else:
            border = QColor(p.border)
            if self._severity == "danger":
                border = QColor(p.danger)
            elif self._severity == "warn":
                border = QColor(p.amber)
            elif self._active:
                border = QColor(p.border_active)
            elif self._hover > 0:
                border = QColor(
                    int(border.red() + (QColor(p.border_active).red() - border.red()) * self._hover),
                    int(border.green() + (QColor(p.border_active).green() - border.green()) * self._hover),
                    int(border.blue() + (QColor(p.border_active).blue() - border.blue()) * self._hover))
        painter.setPen(QPen(border, 1))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(path)

        if self._brackets:
            painter.setPen(QPen(QColor(p.primary if (self._active or self._hover > 0.4)
                                       else p.border), 1.4))
            length = 9.0
            inset = 1.0
            corners = [
                (rect.left() + inset, rect.top() + inset, 1, 1),
                (rect.right() - inset, rect.top() + inset, -1, 1),
                (rect.left() + inset, rect.bottom() - inset, 1, -1),
                (rect.right() - inset, rect.bottom() - inset, -1, -1),
            ]
            for x, y, dx, dy in corners:
                painter.drawLine(QPointF(x, y), QPointF(x + dx * length, y))
                painter.drawLine(QPointF(x, y), QPointF(x, y + dy * length))
        painter.end()


class Stage(QWidget):
    """Root backdrop: black field, faint grid, vignette and edge ticks."""

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("RootStage")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self._theme = theme
        self._grid_step = 48

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.fillRect(self.rect(), QColor(p.bg))
        grid = QColor(p.grid)
        grid.setAlpha(70)
        painter.setPen(QPen(grid, 1))
        step = self._grid_step
        for x in range(0, self.width(), step):
            painter.drawLine(x, 0, x, self.height())
        for y in range(0, self.height(), step):
            painter.drawLine(0, y, self.width(), y)

        # Corner ticks give the field a technical edge without decoration noise.
        painter.setPen(QPen(QColor(p.border), 1))
        tick = 14
        painter.drawLine(0, 0, tick, 0)
        painter.drawLine(0, 0, 0, tick)
        painter.drawLine(self.width() - 1, 0, self.width() - 1 - tick, 0)
        painter.drawLine(self.width() - 1, 0, self.width() - 1, tick)
        painter.drawLine(0, self.height() - 1, tick, self.height() - 1)
        painter.drawLine(0, self.height() - 1, 0, self.height() - 1 - tick)
        painter.end()


class Column(QWidget):
    """Vertical stack with consistent gutters."""

    def __init__(self, parent: QWidget | None = None, spacing: int = SPACE["sm"]):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(spacing)
        self._layout = layout

    def add(self, widget: QWidget, stretch: int = 0) -> None:
        self._layout.addWidget(widget, stretch)

    def add_layout(self, layout, stretch: int = 0) -> None:
        self._layout.addLayout(layout, stretch)


class Row(QWidget):
    def __init__(self, parent: QWidget | None = None, spacing: int = SPACE["sm"]):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(spacing)
        self._layout = layout

    def add(self, widget: QWidget, stretch: int = 0) -> None:
        self._layout.addWidget(widget, stretch)

    def add_layout(self, layout, stretch: int = 0) -> None:
        self._layout.addLayout(layout, stretch)

    def stretch(self, amount: int = 1) -> None:
        self._layout.addStretch(amount)


def tiles_row(*tiles: QWidget, spacing: int = GUTTER) -> QWidget:
    row = Row(spacing=spacing)
    for tile in tiles:
        row.add(tile, 1)
    return row


__all__ = ["Panel", "Stage", "Column", "Row", "chamfer_path", "MicroLabel",
           "tiles_row", "GUTTER"]
