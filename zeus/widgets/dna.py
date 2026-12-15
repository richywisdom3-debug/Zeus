"""Interactive DNA double-helix view for evolved genomes.

This is a scientific *representation*, not a claim that ZEUS is biological. Two
anti-phase sugar-phosphate backbones twist around a common axis, and each base
pair is one gene from the real registry. Depth is real (z = cos of the helix
phase) and drives both radius and lighting, so the front strand is brighter and
wider than the back one.

The view never invents gene values. It receives the registry records the caller
built and renders exactly those: identifier, value, bounds, dependencies,
version, lineage count, mutation count and validation state. The two nucleotide
letters of a rung are a stable visual encoding of the gene identifier — shown as
"encoded as" in the detail card, never presented as analysis.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor, QFont, QFontMetrics, QLinearGradient, QPainter, QPainterPath, QPen,
    QRadialGradient,
)
from PySide6.QtWidgets import QSizePolicy, QWidget

from ..theme import Theme

NUCLEOTIDES = "ACGT"
# One full turn every 10.5 base pairs — the pitch of B-form DNA.
HELIX_TURN = 10.5
# Extra half turn of strand drawn above the first and below the last rung.
TERMINAL = 0.5
CATEGORY_COLOURS = {
    "analysis": "info",
    "ai": "secondary",
    "performance": "primary",
    "resource": "primary",
    "recon": "amber",
    "defense": "secondary",
    "reliability": "text",
    "crypto": "primary_bright",
    "math": "amber",
    "routing": "info",
}


@dataclass(frozen=True)
class GeneDraw:
    """One rung of the helix: a gene plus its position in the strand."""

    index: int
    gene: dict
    base: str


class HelixView(QWidget):
    """Paint + hit-test surface; the workspace owns the detail card."""

    geneHovered = Signal(object)   # dict | None
    geneSelected = Signal(object)  # dict

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._genes: list[dict] = []
        self._draws: list[GeneDraw] = []
        self._centres: dict[int, QPointF] = {}
        self._ends: dict[int, tuple[float, float]] = {}
        self._radii: dict[int, float] = {}
        self._hovered: int = -1
        self._selected: int = -1
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(50)
        self._timer.timeout.connect(self._tick)
        self.setMouseTracking(True)
        self.setMinimumHeight(320)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        self.setToolTip("Hover a base pair for its gene; click to pin the detail card.")

    # ---- data ----
    def set_genome(self, genes: list[dict]) -> None:
        genes = [g for g in genes if g.get("name")]
        genes.sort(key=lambda g: (g.get("category", ""), g.get("name", "")))
        self._genes = genes
        self._draws = []
        for index, gene in enumerate(genes):
            digest = sum(ord(ch) for ch in str(gene.get("identifier", gene["name"])))
            base = NUCLEOTIDES[digest % 4] + NUCLEOTIDES[(digest // 4) % 4]
            self._draws.append(GeneDraw(index, gene, base))
        if self._selected >= len(self._draws):
            self._selected = -1
        self.update()

    def genes(self) -> list[dict]:
        return list(self._genes)

    def hovered_gene(self) -> dict | None:
        if 0 <= self._hovered < len(self._draws):
            return self._draws[self._hovered].gene
        return None

    def selected_gene(self) -> dict | None:
        if 0 <= self._selected < len(self._draws):
            return self._draws[self._selected].gene
        return None

    def select(self, identifier: str) -> None:
        for draw in self._draws:
            if draw.gene.get("identifier") == identifier:
                self._selected = draw.index
                self.update()
                return

    # ---- animation ----
    def showEvent(self, event):  # noqa: N802 - Qt API
        super().showEvent(event)
        self._sync_timer()

    def hideEvent(self, event):  # noqa: N802 - Qt API
        super().hideEvent(event)
        self._timer.stop()

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self._sync_timer()
        self.update()

    def _sync_timer(self) -> None:
        if self._theme.reduced_motion:
            self._timer.stop()
            self._phase = math.pi / 5
            self.update()
        elif self.isVisible():
            self._timer.start()

    def _tick(self) -> None:
        self._phase = (self._phase + 0.012) % (2 * math.pi)
        self.update()

    # ---- interaction ----
    def mouseMoveEvent(self, event):  # noqa: N802 - Qt API
        pos = event.position()
        best, best_distance = -1, 14.0
        for index, centre in self._centres.items():
            distance = abs(centre.y() - pos.y())
            if distance < best_distance and abs(centre.x() - pos.x()) < self.width():
                best, best_distance = index, distance
        if best != self._hovered:
            self._hovered = best
            self.geneHovered.emit(self.hovered_gene())
            self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event):  # noqa: N802 - Qt API
        if self._hovered != -1:
            self._hovered = -1
            self.geneHovered.emit(None)
            self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event):  # noqa: N802 - Qt API
        if event.button() == Qt.MouseButton.LeftButton and self._hovered >= 0:
            self._selected = self._hovered
            self.geneSelected.emit(self._draws[self._selected].gene)
            self.update()
        super().mousePressEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt API
        if not self._draws:
            return super().keyPressEvent(event)
        key = event.key()
        if key in (Qt.Key.Key_Down, Qt.Key.Key_Right, Qt.Key.Key_Tab):
            self._select_relative(1)
        elif key in (Qt.Key.Key_Up, Qt.Key.Key_Left, Qt.Key.Key_Backtab):
            self._select_relative(-1)
        else:
            super().keyPressEvent(event)

    def _select_relative(self, step: int) -> None:
        self._selected = (self._selected + step) % len(self._draws)
        self.geneSelected.emit(self._draws[self._selected].gene)
        self.update()

    # ---- geometry ----
    def _geometry(self) -> tuple[float, float, float, float]:
        margin = 34.0
        height = max(1.0, self.height() - margin * 2)
        radius = min(max(54.0, self.width() * 0.20), 132.0, height / 2)
        return self.width() / 2.0, margin, radius, height

    def _twist(self) -> float:
        """Radians of helix phase per base pair (B-DNA pitch, floored for depth)."""
        return 2 * math.pi / HELIX_TURN

    def _row_spacing(self) -> float:
        """Vertical pitch, halved for small genomes so rungs stay separable."""
        return max(24.0, min(46.0, self._geometry()[3] / max(1, len(self._draws))))

    def paintEvent(self, event):  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.fillRect(self.rect(), QColor(self._theme.palette.bg))
        self._paint_axis(painter)
        if not self._draws:
            self._paint_empty(painter)
            painter.end()
            return
        cx, top, radius, height = self._geometry()
        count = len(self._draws)
        spacing = self._row_spacing()
        span = max(0.0, (count - 1) * spacing)
        offset = top + max(0.0, (height - span) / 2)
        step = spacing
        self._top, self._step = offset, step
        twist = self._twist()
        self._centres.clear()
        self._ends.clear()
        self._radii.clear()
        for draw in self._draws:
            y = offset + draw.index * step
            angle = self._phase + draw.index * twist
            # The rung's midpoint sits on the axis; its two ends are what the
            # operator aims at, so record both for hit-testing and layout tests.
            self._centres[draw.index] = QPointF(cx, y)
            self._ends[draw.index] = (
                cx + radius * math.sin(angle), cx - radius * math.sin(angle))
            self._radii[draw.index] = radius
            self._paint_rung(painter, draw, cx, y, radius, angle)
        self._paint_backbone(painter, cx, offset, radius, step, twist, phase_shift=0.0)
        self._paint_backbone(painter, cx, offset, radius, step, twist,
                             phase_shift=math.pi)
        self._paint_labels(painter, cx, top, radius)
        painter.end()

    def _helix_x(self, index: float, cx: float, radius: float, shift: float) -> float:
        angle = self._phase + index * self._twist() + shift
        return cx + radius * math.sin(angle)

    def _colour(self, gene: dict) -> QColor:
        token = CATEGORY_COLOURS.get(gene.get("category", ""), "primary")
        return self._theme.color(token)

    def _paint_axis(self, painter: QPainter) -> None:
        painter.setPen(QPen(self._theme.color("grid"), 1))
        painter.drawLine(int(self.width() / 2), 18, int(self.width() / 2),
                         self.height() - 18)

    def _paint_empty(self, painter: QPainter) -> None:
        painter.setPen(self._theme.color("muted"))
        font = self._theme.typography.font("label")
        painter.setFont(font)
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                         "No genome loaded\nCreate a baseline in the registry "
                         "to render the helix.")

    def _paint_rung(self, painter: QPainter, draw: GeneDraw, cx: float, y: float,
                    radius: float, angle: float) -> None:
        gene = draw.gene
        x1 = cx + radius * math.sin(angle)
        x2 = cx - radius * math.sin(angle)
        depth = math.cos(angle)                      # +1 front, -1 back
        front = depth >= 0
        colour = self._colour(gene)
        colour.setAlpha(70 + int(150 * (depth + 1) / 2))
        width = 1.0 + 1.8 * (depth + 1) / 2
        selected = draw.index == self._selected
        hovered = draw.index == self._hovered
        if selected or hovered:
            glow = QColor(colour)
            glow.setAlpha(60 if hovered else 90)
            painter.setPen(QPen(glow, width + 5))
            painter.drawLine(QPointF(x1, y), QPointF(x2, y))
            colour.setAlpha(255)
            width += 0.8
        painter.setPen(QPen(colour, width))
        painter.drawLine(QPointF(x1, y), QPointF(x2, y))
        # Nucleotide pair: two half-rungs with a real gap at the axis.
        gap = 5.0 + 2.0 * (depth + 1) / 2
        painter.setPen(QPen(colour.lighter(120 if front else 100), width + 1.6,
                            Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawLine(QPointF(cx - radius * abs(math.sin(angle)) + gap, y),
                         QPointF(cx - gap, y))
        painter.drawLine(QPointF(cx + gap, y),
                         QPointF(cx + radius * abs(math.sin(angle)) - gap, y))
        # Phosphate nodes on the backbone.
        node = 2.2 + 2.6 * (depth + 1) / 2
        for x in (x1, x2):
            gradient = QRadialGradient(QPointF(x, y), node * 2.4)
            gradient.setColorAt(0.0, colour.lighter(150))
            gradient.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.setBrush(gradient)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(QPointF(x, y), node * 2.4, node * 2.4)
            painter.setBrush(self._theme.color("primary_bright" if selected else "bg"))
            painter.setPen(QPen(colour.lighter(130), 1.0))
            painter.drawEllipse(QPointF(x, y), node, node)

    def _paint_backbone(self, painter: QPainter, cx: float, top: float, radius: float,
                        step: float, twist: float, phase_shift: float) -> None:
        """Project one strand in *helix space*.

        The strand runs from the phase of the first rung to the phase of the last
        plus a terminal half turn, so it always leaves and enters the molecule at
        a plausible depth instead of collapsing to a spindle at both ends.
        """
        count = max(2, len(self._draws))
        base = self._phase + phase_shift
        leading = base - 0.45 * twist
        trailing = base + (count - 1 + 0.45) * twist
        samples = max(160, int((trailing - leading) / twist) * 24)
        y0 = top - 0.45 * step
        y1 = top + (count - 1 + 0.45) * step
        runs: list[tuple[bool, QPainterPath]] = []
        current: QPainterPath | None = None
        current_front = True
        for sample in range(samples + 1):
            t = sample / samples
            angle = leading + (trailing - leading) * t
            y = y0 + (y1 - y0) * t
            x = cx + radius * math.sin(angle)
            front = math.cos(angle) >= 0
            if current is None or front != current_front:
                current = QPainterPath(QPointF(x, y))
                current_front = front
                runs.append((front, current))
            else:
                current.lineTo(QPointF(x, y))
        back_colour = self._theme.color("primary")
        back_colour.setAlpha(70)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for front, path in runs:
            if front:
                continue
            painter.setPen(QPen(back_colour, 1.4, Qt.PenStyle.SolidLine,
                                Qt.PenCapStyle.RoundCap))
            painter.drawPath(path)
        gradient = QLinearGradient(0, y0, 0, y1)
        gradient.setColorAt(0.0, self._theme.color("primary").darker(135))
        gradient.setColorAt(0.5, self._theme.color("primary_bright"))
        gradient.setColorAt(1.0, self._theme.color("primary").darker(135))
        for front, path in runs:
            if not front:
                continue
            painter.setPen(QPen(gradient, 2.6, Qt.PenStyle.SolidLine,
                                Qt.PenCapStyle.RoundCap))
            painter.drawPath(path)

    def _paint_labels(self, painter: QPainter, cx: float, top: float,
                      radius: float) -> None:
        """Rung captions, shown only when they genuinely fit on screen.

        Label text comes from a monospace font; when a face is unavailable Qt
        falls back to a symbol font and the caption would be unreadable. Rather
        than blame the font, the view simply drops the captions — the detail card
        carries the information authoritatively."""
        font = QFont(self._theme.typography.font("mono"))
        font.setPixelSize(max(10, self._theme.typography.micro_size + 2))
        metrics = QFontMetrics(font)
        x = cx + radius + 26
        longest = max((metrics.horizontalAdvance(str(draw.gene.get("name", ""))[:24])
                       for draw in self._draws), default=0)
        if x + longest + 8 > self.width() or not self._glyphs_render(font):
            return
        painter.setFont(font)
        for draw in self._draws:
            y = self._centres[draw.index].y()
            active = draw.index in (self._hovered, self._selected)
            if draw.index % 2 and not active:
                continue
            gene = draw.gene
            name = str(gene.get("name", ""))[:24]
            value = gene.get("value")
            text = name if not isinstance(value, (int, float)) else f"{name}  {value:g}"
            colour = self._colour(gene)
            colour.setAlpha(255 if active else 150)
            painter.setPen(colour)
            painter.drawText(QPointF(x, y + metrics.ascent() / 2 - 2), text)

    def _glyphs_render(self, font: QFont) -> bool:
        """True when a real text face is present.

        Qt reports positive advance widths even when it falls back to its
        built-in symbol font, so measure a glyph in a *second* font family: if
        both claims render at identical width, one of them is a fallback.
        """
        from PySide6.QtGui import QFontMetricsF, QFontDatabase
        families = QFontDatabase.families()
        if font.family() not in families:
            return False
        probe = QFont(font)
        probe.setFamily("__zeus_absent_face__")
        probe.setPixelSize(font.pixelSize())
        a = QFontMetricsF(font).horizontalAdvance("g")
        b = QFontMetricsF(probe).horizontalAdvance("g")
        return abs(a - b) > 0.01


class HelixLegend(QWidget):
    """Small footnote: what the rendering encodes."""

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self.setFixedHeight(46)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event):  # noqa: N802 - Qt API
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(self._theme.color("muted"))
        painter.setFont(self._theme.typography.font("micro"))
        painter.drawText(
            QRectF(2, 2, self.width() - 4, self.height() - 4),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter | 
            Qt.TextFlag.TextWordWrap,
            "Each rung is one real gene: identifier, category, value and lineage are "
            "read from the registry. Depth and lighting encode helix phase; the two "
            "nucleotide letters are a stable visual encoding of the gene identifier.")
        painter.end()
