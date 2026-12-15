"""Transient notifications anchored to the workspace corner."""
from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve, QPropertyAnimation, QRectF, Qt, QTimer,
)
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QGraphicsOpacityEffect, QWidget

from ..theme import Theme
from .panel import chamfer_path

ICONS = {"info": "•", "ok": "✓", "warn": "!", "danger": "✕", "error": "✕"}


class Toast(QWidget):
    def __init__(self, message: str, tone: str, theme: Theme, host: "ToastHost"):
        super().__init__(host)
        self._message = message
        self._tone = tone
        self._theme = theme
        self._host = host
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setFixedWidth(min(380, max(220, host.width() - 40)))
        self.setFixedHeight(46)
        self._effect = QGraphicsOpacityEffect(self)
        self._effect.setOpacity(0.0)
        self.setGraphicsEffect(self._effect)
        self._anim = QPropertyAnimation(self._effect, b"opacity", self)
        self._anim.setDuration(160)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        tone = self._tone
        accent = {"danger": p.danger, "error": p.danger, "warn": p.amber,
                  "ok": p.primary}.get(tone, p.info)
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        path = chamfer_path(rect, 8, corners=("tl",))
        painter.fillPath(path, QColor(p.panel_alt))
        painter.setPen(QPen(QColor(accent), 1))
        painter.drawPath(path)
        painter.fillRect(QRectF(rect.left(), rect.top(), 3, rect.height()),
                         QColor(accent))
        painter.setFont(self._theme.typography.font("micro", bold=True))
        painter.setPen(QColor(accent))
        painter.drawText(QRectF(12, 0, 18, self.height()),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         ICONS.get(tone, "•"))
        painter.setFont(self._theme.typography.font("body"))
        painter.setPen(QColor(p.text))
        painter.drawText(QRectF(32, 0, self.width() - 44, self.height()),
                         int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
                             | Qt.TextFlag.TextWordWrap), self._message)
        painter.end()

    def fade_in(self) -> None:
        self._anim.stop()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()

    def fade_out(self, then=None) -> None:
        self._anim.stop()
        self._anim.setStartValue(self._effect.opacity())
        self._anim.setEndValue(0.0)
        self._anim.finished.connect(lambda: (self.deleteLater(),
                                             then() if then else None))
        self._anim.start()


class ToastHost(QWidget):
    """Overlay layer; ignores mouse input so the workspace stays usable."""

    MAX = 4
    LIFETIME_MS = 4200

    def __init__(self, theme: Theme, parent: QWidget):
        super().__init__(parent)
        self._theme = theme
        self._toasts: list[Toast] = []
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.hide()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        for toast in self._toasts:
            toast._theme = theme
            toast.update()

    def show_toast(self, message: str, tone: str = "info") -> None:
        if not message:
            return
        while len(self._toasts) >= self.MAX:
            self._toasts[0].fade_out()
            self._toasts.pop(0)
        toast = Toast(message, tone, self._theme, self)
        self._toasts.append(toast)
        self._reflow()
        toast.show()
        toast.fade_in()
        QTimer.singleShot(self.LIFETIME_MS, lambda: self._expire(toast))
        self.raise_()
        self.show()

    def _expire(self, toast: Toast) -> None:
        if toast in self._toasts:
            self._toasts.remove(toast)
            toast.fade_out()
            QTimer.singleShot(180, self._reflow)
            if not self._toasts:
                self.hide()

    def _reflow(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        self.setGeometry(parent.rect())
        bottom = self.height() - 14
        for toast in reversed(self._toasts):
            toast.setFixedWidth(min(380, max(220, self.width() - 40)))
            x = self.width() - toast.width() - 16
            bottom -= toast.height() + 8
            toast.move(x, max(8, bottom))
            toast.raise_()

    def resizeEvent(self, event) -> None:  # noqa: N802
        self._reflow()
        super().resizeEvent(event)
