"""Matrix-inspired startup sequence, drawn with QPainter.

Original artwork only: no footage, no soundtrack, no copied glyph atlas. The
overlay never blocks initialisation - the application is already constructed
when it appears, and every phase is skippable.
"""
from __future__ import annotations

import random
import time

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QCheckBox, QPushButton, QWidget

from .theme import Theme
from .widgets.header import draw_emblem
from .widgets.panel import chamfer_path

ALPHABET = ("01ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝ"
            "01<>/\\[]{}=+*#$%&@Z E U S")

PHRASE = "WAKE UP, NEO..."
FRAME_MS = 33
INTRO_SECONDS = 4.2
REDUCED_SECONDS = 1.4


class _Column:
    __slots__ = ("x", "y", "speed", "length", "chars", "glow")

    def __init__(self, x: float, y: float, speed: float, length: int, glow: float):
        self.x = x
        self.y = y
        self.speed = speed
        self.length = length
        self.glow = glow
        self.chars = [random.choice(ALPHABET) for _ in range(length)]

    def step(self, rows: int) -> None:
        self.y += self.speed
        if self.chars and random.random() < 0.25:
            self.chars[random.randrange(len(self.chars))] = random.choice(ALPHABET)
        if self.y - self.length > rows:
            self.y = random.uniform(-rows * 0.4, 0)
            self.speed = random.uniform(0.35, 1.9)
            # The glyph buffer is rebuilt with the new length: keeping a longer
            # or shorter tail made every later write raise IndexError.
            self.length = random.randint(6, 26)
            self.chars = [random.choice(ALPHABET) for _ in range(self.length)]


class StartupOverlay(QWidget):
    finished = Signal()
    skipped = Signal()

    def __init__(self, theme: Theme, ctx=None, parent: QWidget | None = None,
                 reduced_motion: bool = False, armed: str = ""):
        super().__init__(parent)
        self.theme = theme
        self.ctx = ctx
        self._reduced = reduced_motion
        self._armed = armed
        self._started = time.monotonic()
        self._columns: list[_Column] = []
        self._frame = 0
        self._done = False
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        self.skip_button = QPushButton("SKIP  ›", self)
        self.skip_button.setProperty("role", "ghost")
        self.skip_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.skip_button.clicked.connect(self.skip)
        self.sound_button = QPushButton(self._sound_label(), self)
        self.sound_button.setProperty("role", "ghost")
        self.sound_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sound_button.clicked.connect(self._toggle_sound)
        self.remember = QCheckBox("Don't show again", self)
        self.remember.setChecked(False)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        duration = REDUCED_SECONDS if self._reduced else INTRO_SECONDS
        self._duration = duration
        self._timer.start(FRAME_MS)
        if self._reduced:
            self._seed_static()

    # ---- lifecycle ----
    def start(self) -> None:
        self.raise_()
        self.show()
        self.setFocus()

    def _seed_static(self) -> None:
        rows = max(12, self.height() // 16)
        for _ in range(26):
            self._columns.append(_Column(
                x=random.random(), y=random.uniform(0, rows),
                speed=0.0, length=random.randint(6, 18),
                glow=random.uniform(0.25, 0.8)))

    def _tick(self) -> None:
        self._frame += 1
        rows = max(12, self.height() // 16)
        if not self._reduced:
            if not self._columns:
                self._build_columns()
            for column in self._columns:
                column.step(rows)
        self.update()
        if (time.monotonic() - self._started) >= self._duration:
            self._complete()

    def _build_columns(self) -> None:
        count = max(28, self.width() // 22)
        rows = max(12, self.height() // 16)
        for index in range(count):
            self._columns.append(_Column(
                x=(index + random.uniform(-0.3, 0.3)) / count,
                y=random.uniform(-rows, rows),
                speed=random.uniform(0.35, 1.9),
                length=random.randint(6, 26),
                glow=random.uniform(0.2, 1.0)))

    def _complete(self) -> None:
        if self._done:
            return
        self._done = True
        self._timer.stop()
        if self.remember.isChecked() and self.ctx is not None:
            try:
                self.ctx.config.set("app.startup_intro", False)
            except Exception:
                pass
        self.finished.emit()
        self.hide()
        self.deleteLater()

    def skip(self) -> None:
        if self._done:
            return
        self.skipped.emit()
        self._complete()

    # ---- sound ----
    def _sound_label(self) -> str:
        muted = False
        if self.ctx is not None:
            try:
                muted = bool(self.ctx.config.get("audio.muted", False))
            except Exception:
                muted = False
        return "SOUND OFF" if muted else "SOUND ON"

    def _toggle_sound(self) -> None:
        if self.ctx is None:
            return
        muted = not bool(self.ctx.config.get("audio.muted", False))
        self.ctx.config.set("audio.muted", muted)
        self.sound_button.setText("SOUND OFF" if muted else "SOUND ON")
        if muted:
            try:
                self.ctx.audio.stop_all()
            except Exception:
                pass

    # ---- input ----
    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key.Key_Escape, Qt.Key.Key_Space,
                           Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.skip()
            return
        super().keyPressEvent(event)

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.skip()
        super().mousePressEvent(event)

    # ---- painting ----
    def paintEvent(self, event) -> None:  # noqa: N802
        p = self.theme.palette
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), QColor("#000000"))

        self._paint_rain(painter)
        self._paint_vignette(painter)
        self._paint_identity(painter, p)
        self._paint_scanlines(painter, p)
        painter.end()

    def _paint_rain(self, painter: QPainter) -> None:
        p = self.theme.palette
        line_height = 16
        font = QFont(self.theme.typography.mono, max(9, self.theme.typography.body_size))
        font.setStyleHint(QFont.StyleHint.Monospace)
        painter.setFont(font)
        rows = max(12, self.height() // line_height)

        for column in self._columns:
            x = column.x * self.width()
            for index in range(column.length):
                y = column.y - index
                if y < 0 or y > rows:
                    continue
                fraction = 1.0 - (index / max(1, column.length))
                alpha = int(255 * fraction * column.glow * (0.55 if self._reduced else 1.0))
                if index == 0:
                    colour = QColor(p.primary_bright)
                    colour.setAlpha(min(255, alpha + 60))
                else:
                    colour = QColor(p.primary)
                    colour.setAlpha(max(12, int(alpha * 0.8)))
                painter.setPen(colour)
                char = column.chars[index % len(column.chars)]
                painter.drawText(QPointF(x, y * line_height), char)

    def _paint_vignette(self, painter: QPainter) -> None:
        centre = QRectF(self.rect())
        for step in range(8):
            alpha = 16 + step * 6
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(0, 0, 0, alpha))
            inset = step * 14
            painter.drawRoundedRect(centre.adjusted(-inset, -inset, inset, inset), 40, 40)

    def _paint_identity(self, painter: QPainter, p) -> None:
        elapsed = time.monotonic() - self._started
        width, height = self.width(), self.height()
        centre_y = height * 0.40
        reveal = min(1.0, max(0.0, (elapsed - 0.5) / 1.4))
        shown = PHRASE[: int(len(PHRASE) * reveal)]

        font = QFont(self.theme.typography.mono, 20)
        font.setStyleHint(QFont.StyleHint.Monospace)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 4)
        painter.setFont(font)
        painter.setPen(QColor(p.primary_bright))
        painter.drawText(QRectF(0, centre_y - 92, width, 40),
                         Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter,
                         shown)

        if reveal >= 1.0:
            self._paint_emblem(painter, p, centre_y)

    def _paint_emblem(self, painter: QPainter, p, centre_y: float) -> None:
        width = self.width()
        emblem = QRectF(width / 2 - 34, centre_y - 34, 68, 68)
        draw_emblem(painter, emblem, QColor(p.primary), QColor(p.primary_bright))

        painter.setFont(self.theme.typography.font("display", bold=True, spacing=8))
        painter.setPen(QColor(p.primary_bright))
        painter.drawText(QRectF(0, emblem.bottom() + 18, width, 38),
                         Qt.AlignmentFlag.AlignHCenter, "ZEUS  v9.3")

        painter.setFont(self.theme.typography.font("micro", bold=True, spacing=3.0))
        painter.setPen(QColor(p.text_dim))
        painter.drawText(QRectF(0, emblem.bottom() + 56, width, 22),
                         Qt.AlignmentFlag.AlignHCenter,
                         "AUTONOMOUS OFFENSIVE ORCHESTRATOR")

        posture = self._armed or "POSTURE: MANUAL APPROVAL"
        tone = QColor(p.danger if self._armed else p.muted)
        painter.setPen(tone)
        painter.setFont(self.theme.typography.font("mono", spacing=1.2))
        painter.drawText(QRectF(0, emblem.bottom() + 84, width, 20),
                         Qt.AlignmentFlag.AlignHCenter, posture)

        # progress hairline
        fraction = min(1.0, (time.monotonic() - self._started) / self._duration)
        track = QRectF(width * 0.34, self.height() - 46, width * 0.32, 2)
        painter.fillRect(track, QColor(p.grid))
        painter.fillRect(QRectF(track.left(), track.top(), track.width() * fraction, 2),
                         QColor(p.primary))

    def _paint_scanlines(self, painter: QPainter, p) -> None:
        if self._reduced:
            return
        painter.setPen(QPen(QColor(0, 0, 0, 26), 1))
        for y in range(0, self.height(), 3):
            painter.drawLine(0, y, self.width(), y)
        frame = QRectF(self.rect()).adjusted(16, 16, -16, -16)
        painter.setPen(QPen(QColor(p.primary), 1))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(chamfer_path(frame, 18, corners=("tl", "br")))

    def resizeEvent(self, event) -> None:  # noqa: N802
        self.skip_button.adjustSize()
        self.sound_button.adjustSize()
        footer_height = 44
        self.skip_button.move(self.width() - self.skip_button.width() - 24,
                              self.height() - footer_height + 6)
        self.sound_button.move(self.skip_button.x() - self.sound_button.width() - 10,
                               self.skip_button.y())
        self.remember.move(24, self.skip_button.y() + 2)
        super().resizeEvent(event)
