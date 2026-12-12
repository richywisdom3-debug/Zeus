"""Schematic world view.

The base map is original geometry rendered from coarse continent outlines. It is
a situational index, not a geographic authority: markers appear only for assets
that carry operator-supplied coordinates, and the surface says so.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QSizePolicy, QWidget

from ..theme import Theme

CONTINENTS: list[tuple[list[tuple[float, float]], str]] = [
    ([(-168, 66), (-160, 71), (-140, 70), (-120, 72), (-95, 72), (-85, 70), (-75, 60),
      (-60, 50), (-55, 45), (-70, 42), (-76, 35), (-81, 25), (-90, 29), (-97, 26),
      (-105, 20), (-115, 30), (-124, 40), (-124, 48), (-135, 58), (-150, 60)], "na"),
    ([(-45, 83), (-25, 80), (-20, 70), (-42, 60), (-55, 65), (-58, 75)], "gl"),
    ([(-105, 20), (-92, 15), (-83, 9), (-77, 8), (-83, 14), (-95, 17)], "ca"),
    ([(-77, 8), (-70, 11), (-60, 10), (-52, 4), (-35, -6), (-35, -22), (-48, -25),
      (-58, -35), (-62, -42), (-70, -52), (-75, -50), (-72, -40), (-71, -30),
      (-70, -18), (-78, -5), (-80, 2)], "sa"),
    ([(-17, 15), (-10, 28), (0, 36), (10, 37), (20, 33), (32, 31), (35, 22), (43, 12),
      (51, 12), (48, -2), (40, -12), (35, -22), (32, -30), (25, -34), (18, -34),
      (14, -25), (9, -2), (3, 5), (-8, 5), (-14, 12)], "af"),
    ([(-10, 36), (0, 44), (3, 52), (8, 58), (12, 66), (25, 70), (40, 68), (55, 70),
      (60, 60), (50, 50), (40, 45), (30, 45), (28, 41), (20, 40), (15, 38), (12, 44),
      (3, 42)], "eu"),
    ([(30, 45), (45, 48), (60, 50), (70, 55), (80, 60), (95, 65), (110, 70), (130, 72),
      (160, 70), (170, 66), (160, 60), (145, 55), (140, 45), (130, 40), (122, 32),
      (120, 24), (108, 18), (100, 10), (104, 2), (95, 8), (90, 22), (80, 30), (70, 25),
      (60, 25), (55, 15), (45, 12), (40, 30), (30, 35)], "as"),
    ([(114, -22), (113, -26), (115, -35), (130, -32), (138, -35), (147, -38), (153, -28),
      (145, -15), (135, -12), (125, -14), (115, -20)], "au"),
    ([(130, 33), (140, 36), (142, 43), (140, 45), (133, 36)], "jp"),
    ([(-6, 50), (-5, 58), (0, 58), (1, 52), (-4, 50)], "uk"),
    ([(43, -12), (50, -15), (47, -25), (43, -20)], "mg"),
    ([(166, -46), (172, -43), (178, -38), (174, -35), (170, -40)], "nz"),
    ([(-180, -78), (180, -78), (180, -86), (-180, -86)], "an"),
]


def _inside(lon: float, lat: float, polygon: list[tuple[float, float]]) -> bool:
    inside = False
    count = len(polygon)
    for index in range(count):
        x1, y1 = polygon[index]
        x2, y2 = polygon[(index + 1) % count]
        if (y1 > lat) != (y2 > lat):
            x_cross = (x2 - x1) * (lat - y1) / ((y2 - y1) or 1e-9) + x1
            if lon < x_cross:
                inside = not inside
    return inside


class WorldView(QWidget):
    """Dot-matrix world with asset markers and idle sweep."""

    def __init__(self, theme: Theme, parent: QWidget | None = None):
        super().__init__(parent)
        self._theme = theme
        self._assets: list[dict] = []
        self._cache: QPixmap | None = None
        self._cache_key: tuple[int, int, str] = (0, 0, "")
        self._sweep = 0.0
        self._hover_index = -1
        self.setMouseTracking(True)
        self.setMinimumHeight(120)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._advance)
        self._timer.start(60)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self._cache = None
        self.update()

    def set_assets(self, assets: list[dict]) -> None:
        self._assets = [a for a in assets if a.get("lat") is not None
                        and a.get("lon") is not None]
        self.update()

    def _advance(self) -> None:
        if self._theme.reduced_motion:
            return
        self._sweep = (self._sweep + 0.004) % 1.0
        if self._assets:
            self.update()

    # ---- projection ----
    def _plot_rect(self) -> QRectF:
        return QRectF(self.rect()).adjusted(4, 4, -4, -4)

    def _project(self, lon: float, lat: float) -> QPointF:
        rect = self._plot_rect()
        x = rect.left() + ((lon + 180.0) / 360.0) * rect.width()
        y = rect.top() + ((90.0 - lat) / 180.0) * rect.height()
        return QPointF(x, y)

    def _build_cache(self) -> QPixmap:
        rect = self._plot_rect()
        width = max(1, int(rect.width()))
        height = max(1, int(rect.height()))
        pixmap = QPixmap(width, height)
        pixmap.setDevicePixelRatio(1.0)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        if not painter.isActive():
            return
        p = self._theme.palette
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        painter.setPen(QPen(QColor(p.grid), 1))
        for lon in range(-150, 180, 30):
            x = ((lon + 180.0) / 360.0) * width
            painter.drawLine(int(x), 0, int(x), height)
        for lat in range(-60, 90, 30):
            y = ((90.0 - lat) / 180.0) * height
            painter.drawLine(0, int(y), width, int(y))
        painter.setPen(QPen(QColor(p.grid), 1, Qt.PenStyle.DotLine))
        painter.drawLine(0, int(height / 2), width, int(height / 2))

        step = 5 if width < 420 else 6
        land = QColor(p.muted)
        land.setAlpha(120)
        dot = QColor(p.primary)
        dot.setAlpha(46)
        for px in range(0, width, step):
            lon = (px / max(1, width)) * 360.0 - 180.0
            for py in range(0, height, step):
                lat = 90.0 - (py / max(1, height)) * 180.0
                if any(_inside(lon, lat, poly) for poly, _ in CONTINENTS):
                    painter.fillRect(QRectF(px, py, 1.6, 1.6), dot)
        painter.setPen(QPen(land, 1))
        painter.end()
        self._cache_key = (width, height, self._theme.palette.name)
        return pixmap

    # ---- interaction ----
    def _hit(self, pos: QPointF) -> int:
        for index, asset in enumerate(self._assets):
            point = self._project(float(asset["lon"]), float(asset["lat"]))
            if (point - pos).manhattanLength() < 18:
                return index
        return -1

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        index = self._hit(event.position())
        if index != self._hover_index:
            self._hover_index = index
            if index >= 0:
                asset = self._assets[index]
                self.setToolTip(
                    f"{asset.get('label') or asset.get('value', 'asset')}\n"
                    f"{float(asset['lat']):.3f}, {float(asset['lon']):.3f}\n"
                    f"{asset.get('status', 'registered')}")
            else:
                self.setToolTip("")
            self.update()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event) -> None:  # noqa: N802
        self._hover_index = -1
        self.update()
        super().leaveEvent(event)

    # ---- paint ----
    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        if not painter.isActive():
            return
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p = self._theme.palette
        rect = self._plot_rect()

        if (self._cache is None
                or self._cache_key[:2] != (int(rect.width()), int(rect.height()))
                or self._cache_key[2] != p.name):
            self._cache = self._build_cache()
        painter.drawPixmap(rect.topLeft(), self._cache)

        for index, asset in enumerate(self._assets):
            point = self._project(float(asset["lon"]), float(asset["lat"]))
            severe = asset.get("status") in ("critical", "offline")
            colour = QColor(p.danger if severe else p.primary_bright)
            painter.setPen(QPen(colour, 1))
            size = 3.0 if index != self._hover_index else 4.0
            painter.drawLine(QPointF(point.x() - 5, point.y()),
                             QPointF(point.x() + 5, point.y()))
            painter.drawLine(QPointF(point.x(), point.y() - 5),
                             QPointF(point.x(), point.y() + 5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(point, size + 2, size + 2)
            if not self._theme.reduced_motion:
                phase = (self._sweep * 6 + index * 0.37) % 1.0
                halo = QColor(colour)
                halo.setAlpha(int(120 * (1.0 - phase)))
                painter.setPen(QPen(halo, 1))
                painter.drawEllipse(point, 4 + phase * 12, 4 + phase * 12)
            if index == self._hover_index:
                label = asset.get("label") or asset.get("value", "")
                painter.setFont(self._theme.typography.font("micro"))
                painter.setPen(colour)
                painter.drawText(QRectF(point.x() + 10, point.y() - 8, 160, 14),
                                 Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                                 str(label)[:28])

        if not self._assets:
            painter.setFont(self._theme.typography.font("micro", spacing=1.0))
            painter.setPen(QColor(p.muted))
            painter.drawText(rect.adjusted(0, rect.height() * 0.42, 0, 0),
                             Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
                             "NO ASSET COORDINATES CONFIGURED")
        painter.end()
