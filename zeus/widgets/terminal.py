"""Monospaced output views with real scrollback behaviour."""
from __future__ import annotations

import html
import re
import time

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QTextCursor, QTextOption
from PySide6.QtWidgets import QPlainTextEdit, QSizePolicy, QWidget

from ..theme import Theme

LEVELS = {
    "info": "text",
    "dim": "muted",
    "ok": "primary",
    "accent": "primary_bright",
    "warn": "amber",
    "danger": "danger",
    "info_alt": "info",
}

TAG_RE = re.compile(r"^(\[[^\]]{1,24}\])")
BOLD_RE = re.compile(r"\*\*([^*]+?)\*\*")


def _rich(text: str) -> str:
    """Escape text for appendHtml while keeping line breaks and **bold**."""
    safe = html.escape(str(text or ""))
    safe = safe.replace("\r\n", "\n").replace("\r", "\n")
    safe = safe.replace("\n", "<br>")
    safe = BOLD_RE.sub(r"<b>\1</b>", safe)
    return safe.replace("  ", "&nbsp;&nbsp;")


class LogView(QPlainTextEdit):
    """Append-only terminal surface.

    Auto-scroll only while the operator is at the bottom; a counter reports how
    many lines were missed so the view never silently hides output.
    """

    overflow = Signal(int)

    def __init__(self, theme: Theme, parent: QWidget | None = None,
                 max_blocks: int = 5000, wrap: bool = True,
                 read_only: bool = True, timestamp: bool = True):
        super().__init__(parent)
        self._theme = theme
        self._max = max_blocks
        self._timestamp = bool(timestamp)
        self._missed = 0
        self.setReadOnly(read_only)
        self.setUndoRedoEnabled(False)
        self.setMaximumBlockCount(max_blocks)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth if wrap
                             else QPlainTextEdit.LineWrapMode.NoWrap)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere
                             if wrap else QTextOption.WrapMode.NoWrap)
        self.setFrameShape(QPlainTextEdit.Shape.NoFrame)
        self.setTabStopDistance(
            self.fontMetrics().horizontalAdvance(" ") * 4)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setStyleSheet("QPlainTextEdit { border: none; padding: 0px; }")
        self.set_theme(theme)

    # ---- appearance ----
    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.setStyleSheet(
            f"QPlainTextEdit {{ background-color: {theme.palette.terminal_bg};"
            f" color: {theme.palette.text}; border: none; padding: 0px;"
            f" selection-background-color: {theme.palette.selection}; }}")
        font = QFont(theme.typography.mono, max(8, theme.typography.body_size - 1))
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)
        self.setTabStopDistance(self.fontMetrics().horizontalAdvance(" ") * 4)

    # ---- output ----
    def _at_bottom(self) -> bool:
        bar = self.verticalScrollBar()
        return bar.value() >= bar.maximum() - 4

    def append_line(self, text: str, level: str = "info",
                    timestamp: bool | None = None) -> None:
        if not text:
            return
        if timestamp is None:
            timestamp = self._timestamp
        stay = self._at_bottom()
        colour = getattr(self._theme.palette, LEVELS.get(level, "text"))
        safe = _rich(text)
        prefix = ""
        if timestamp:
            stamp = time.strftime("%H:%M:%S")
            prefix = (f'<span style="color:{self._theme.palette.muted};">'
                      f"{stamp}&nbsp;&nbsp;</span>")
        tag = TAG_RE.match(text)
        if tag and level == "info":
            rest = _rich(text[tag.end():])
            safe = (f'<span style="color:{self._theme.palette.primary};">'
                    f"{html.escape(tag.group(1))}</span>{rest}")
        self.appendHtml(f'<span style="color:{colour};">{prefix}{safe}</span>')
        if stay:
            bar = self.verticalScrollBar()
            bar.setValue(bar.maximum())
        else:
            self._missed += 1
            self.overflow.emit(self._missed)

    # ---- streamed replies ----
    def begin_stream(self) -> None:
        """Open a new reply line that stream_chunk() fills in place."""
        self._stream_stay = self._at_bottom()
        self._stream_active = True
        self.appendPlainText("")
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self._stream_pos = cursor.position()

    def stream_chunk(self, piece: str) -> None:
        if not getattr(self, "_stream_active", False) or not piece:
            return
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(piece)
        if getattr(self, "_stream_stay", True):
            bar = self.verticalScrollBar()
            bar.setValue(bar.maximum())

    def finish_stream(self, text: str, level: str = "text") -> None:
        """Rewrite the streamed line with the final, formatted answer."""
        if not getattr(self, "_stream_active", False):
            self.append_line(text, level)
            return
        self._stream_active = False
        colour = getattr(self._theme.palette, LEVELS.get(level, "text"))
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.setPosition(getattr(self, "_stream_pos", 0),
                           QTextCursor.MoveMode.KeepAnchor)
        cursor.removeSelectedText()
        cursor.insertHtml(f'<span style="color:{colour};">{_rich(text)}</span>')
        if getattr(self, "_stream_stay", True):
            bar = self.verticalScrollBar()
            bar.setValue(bar.maximum())
        else:
            self._missed += 1
            self.overflow.emit(self._missed)

    def append_plain(self, text: str) -> None:
        self.appendPlainText(text)

    def set_text(self, text: str) -> None:
        self.setPlainText(text)
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())
        self._missed = 0

    def clear_log(self) -> None:
        self.clear()
        self._missed = 0
        self.overflow.emit(0)

    def jump_to_end(self) -> None:
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())
        self._missed = 0
        self.overflow.emit(0)

    def select_all_copy(self) -> None:
        self.selectAll()
        self.copy()
        cursor = self.textCursor()
        cursor.clearSelection()
        self.setTextCursor(cursor)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.matches(Qt.Key.Key_Copy) or (
                event.modifiers() & Qt.KeyboardModifier.ControlModifier
                and event.key() == Qt.Key.Key_C):
            self.copy()
            return
        super().keyPressEvent(event)


class EditorView(QPlainTextEdit):
    """Editable monospaced surface (AI input, report builder, vault editor)."""

    submitted = Signal()

    def __init__(self, theme: Theme, parent: QWidget | None = None,
                 placeholder: str = ""):
        super().__init__(parent)
        self._theme = theme
        self.setPlaceholderText(placeholder)
        self.setFrameShape(QPlainTextEdit.Shape.NoFrame)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.set_theme(theme)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.setStyleSheet(
            f"QPlainTextEdit {{ background-color: {theme.palette.terminal_bg};"
            f" color: {theme.palette.text}; border: 1px solid {theme.palette.border};"
            f" padding: 6px 8px; selection-background-color: {theme.palette.selection}; }}"
            f"QPlainTextEdit:focus {{ border-color: {theme.palette.border_active}; }}")
        font = QFont(theme.typography.mono, max(8, theme.typography.body_size - 1))
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if (event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                and event.modifiers() & Qt.KeyboardModifier.ControlModifier):
            self.submitted.emit()
            return
        super().keyPressEvent(event)


class LineNumberedView(LogView):
    """Read-only source view with a painted line-number gutter."""

    def __init__(self, theme: Theme, parent: QWidget | None = None,
                 max_blocks: int = 20000):
        super().__init__(theme, parent, max_blocks=max_blocks, wrap=False)
        self._gutter = 52
        self.setViewportMargins(self._gutter, 0, 0, 0)
        self._source_lines: list[str] = []

    def set_source(self, text: str, highlight: tuple[int, int] | None = None) -> None:
        self._source_lines = text.splitlines()
        n = len(self._source_lines)
        self._gutter = max(38, self.fontMetrics().horizontalAdvance(str(max(1, n))) + 20)
        self.setViewportMargins(self._gutter, 0, 0, 0)
        self.setPlainText(text)
        self._missed = 0
        if highlight:
            start, end = highlight
            cursor = self.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            for _ in range(max(0, start - 1)):
                cursor.movePosition(QTextCursor.MoveOperation.Down)
            for _ in range(max(1, end - start + 1)):
                cursor.movePosition(QTextCursor.MoveOperation.Down,
                                    QTextCursor.MoveMode.KeepAnchor)
            self.setTextCursor(cursor)
            self.centerCursor()
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        painter = QPainter(self)
        if not painter.isActive():
            return
        p = self._theme.palette
        painter.fillRect(0, 0, self._gutter, self.height(), QColor(p.terminal_bg))
        painter.setPen(QColor(p.grid))
        painter.drawLine(self._gutter - 1, 0, self._gutter - 1, self.height())
        painter.setFont(self.font())
        painter.setPen(QColor(p.muted))
        block = self.firstVisibleBlock()
        top = self.blockBoundingGeometry(block).translated(self.contentOffset()).top()
        number = block.blockNumber()
        while block.isValid() and top < self.height():
            height = self.blockBoundingRect(block).height()
            painter.drawText(
                QRectF(0, top, self._gutter - 8, height),
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                str(number + 1))
            block = block.next()
            top += height
            number += 1
        painter.end()
