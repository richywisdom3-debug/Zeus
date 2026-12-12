"""Modal dialogs: confirmations, single-field prompts and approval detail."""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit,
    QPushButton, QVBoxLayout, QWidget,
)

from ..theme import Theme
from .panel import chamfer_path


class _Framed(QDialog):
    def __init__(self, theme: Theme, title: str, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self.setWindowTitle(title)
        self.setModal(True)
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self._headline = title.upper()
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(18, 16, 18, 16)
        self.outer.setSpacing(10)

    def paintEvent(self, event) -> None:  # noqa: N802
        p = self._theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        path = chamfer_path(rect, 14)
        painter.fillPath(path, QColor(p.panel))
        painter.setPen(QPen(QColor(p.border_active), 1))
        painter.drawPath(path)
        painter.setFont(self._theme.typography.font("micro", bold=True, spacing=1.4))
        painter.setPen(QColor(p.primary))
        painter.drawText(rect.adjusted(18, 12, -18, 0),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop,
                         self._headline)
        painter.setPen(QPen(QColor(p.grid), 1))
        painter.drawLine(int(rect.left() + 18), int(rect.top() + 34),
                         int(rect.right() - 18), int(rect.top() + 34))
        painter.end()

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        if event.buttons() & Qt.MouseButton.LeftButton and hasattr(self, "_drag"):
            self.move(event.globalPosition().toPoint() - self._drag)
        super().mouseMoveEvent(event)


def _body_label(text: str, theme: Theme, tone: str = "text") -> QLabel:
    label = QLabel(text)
    label.setWordWrap(True)
    colour = {"danger": theme.palette.danger, "warn": theme.palette.amber,
              "muted": theme.palette.muted}.get(tone, theme.palette.text)
    label.setStyleSheet(
        f"color: {colour}; font-family: '{theme.typography.sans}';"
        f"font-size: {theme.typography.body_size}pt;")
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def ask(parent: QWidget, theme: Theme, title: str, message: str,
        confirm_label: str = "CONFIRM", cancel_label: str = "CANCEL",
        tone: str = "warn") -> bool:
    dialog = _Framed(theme, title, parent)
    dialog.outer.addSpacing(24)
    dialog.outer.addWidget(_body_label(message, theme))
    row = QHBoxLayout()
    row.addStretch(1)
    cancel = QPushButton(cancel_label, dialog)
    cancel.setProperty("role", "ghost")
    confirm = QPushButton(confirm_label, dialog)
    confirm.setProperty("role", "danger" if tone == "danger" else "primary")
    row.addWidget(cancel)
    row.addWidget(confirm)
    dialog.outer.addSpacing(6)
    dialog.outer.addLayout(row)
    cancel.clicked.connect(dialog.reject)
    confirm.clicked.connect(dialog.accept)
    dialog.setMinimumWidth(460)
    return dialog.exec() == QDialog.DialogCode.Accepted


def prompt(parent: QWidget, theme: Theme, title: str, label: str,
           initial: str = "", placeholder: str = "") -> str | None:
    dialog = _Framed(theme, title, parent)
    dialog.outer.addSpacing(24)
    dialog.outer.addWidget(_body_label(label, theme, "muted"))
    editor = QLineEdit(initial, dialog)
    editor.setPlaceholderText(placeholder)
    dialog.outer.addWidget(editor)
    row = QHBoxLayout()
    row.addStretch(1)
    cancel = QPushButton("CANCEL", dialog)
    cancel.setProperty("role", "ghost")
    confirm = QPushButton("OK", dialog)
    confirm.setProperty("role", "primary")
    row.addWidget(cancel)
    row.addWidget(confirm)
    dialog.outer.addLayout(row)
    cancel.clicked.connect(dialog.reject)
    confirm.clicked.connect(dialog.accept)
    editor.returnPressed.connect(dialog.accept)
    dialog.setMinimumWidth(440)
    editor.setFocus()
    if dialog.exec() == QDialog.DialogCode.Accepted:
        return editor.text().strip()
    return None


def show_details(parent: QWidget, theme: Theme, title: str, body: str,
                 width: int = 720, height: int = 560) -> None:
    dialog = _Framed(theme, title, parent)
    dialog.outer.addSpacing(24)
    view = QPlainTextEdit(dialog)
    view.setReadOnly(True)
    view.setPlainText(body)
    view.setStyleSheet(
        f"QPlainTextEdit {{ background: {theme.palette.terminal_bg};"
        f" color: {theme.palette.text}; border: 1px solid {theme.palette.border};"
        f" font-family: '{theme.typography.mono}';"
        f" font-size: {theme.typography.body_size - 1}pt; padding: 8px; }}")
    dialog.outer.addWidget(view, 1)
    box = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, parent=dialog)
    box.rejected.connect(dialog.reject)
    box.accepted.connect(dialog.reject)
    dialog.outer.addWidget(box)
    dialog.resize(width, height)
    dialog.exec()


def text_input(parent: QWidget, theme: Theme, title: str, label: str,
               initial: str = "", rows: int = 8) -> str | None:
    dialog = _Framed(theme, title, parent)
    dialog.outer.addSpacing(24)
    dialog.outer.addWidget(_body_label(label, theme, "muted"))
    editor = QPlainTextEdit(initial, dialog)
    editor.setStyleSheet(
        f"QPlainTextEdit {{ background: {theme.palette.terminal_bg};"
        f" color: {theme.palette.text}; border: 1px solid {theme.palette.border};"
        f" font-family: '{theme.typography.mono}'; padding: 6px; }}")
    dialog.outer.addWidget(editor, 1)
    row = QHBoxLayout()
    row.addStretch(1)
    cancel = QPushButton("CANCEL", dialog)
    cancel.setProperty("role", "ghost")
    confirm = QPushButton("SAVE", dialog)
    confirm.setProperty("role", "primary")
    row.addWidget(cancel)
    row.addWidget(confirm)
    dialog.outer.addLayout(row)
    cancel.clicked.connect(dialog.reject)
    confirm.clicked.connect(dialog.accept)
    dialog.resize(560, 120 + rows * 18)
    if dialog.exec() == QDialog.DialogCode.Accepted:
        return editor.toPlainText()
    return None
