"""Original geometric icon set drawn with QPainter.

No third-party icon assets are bundled or copied. Each glyph is a handful of
strokes built from the design system's own geometry.
"""
from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

GLYPHS = (
    "target", "radar", "terminal", "payload", "evolution", "shield", "system",
    "assess", "defense", "report", "tasks", "intel", "graph", "book", "code",
    "approvals", "play", "stop", "settings", "search", "chevron", "dot",
    "alert", "check", "close", "plus", "trash", "link", "folder", "file",
    "wave", "cpu", "globe", "lock", "bolt", "helix",
)


def _path(name: str) -> QPainterPath:
    p = QPainterPath()
    if name == "target":
        p.addEllipse(QRectF(5, 5, 14, 14))
        p.addEllipse(QRectF(8.5, 8.5, 7, 7))
        p.moveTo(12, 1.5); p.lineTo(12, 5)
        p.moveTo(12, 19); p.lineTo(12, 22.5)
        p.moveTo(1.5, 12); p.lineTo(5, 12)
        p.moveTo(19, 12); p.lineTo(22.5, 12)
    elif name == "radar":
        p.arcMoveTo(QRectF(3, 3, 18, 18), 40)
        p.arcTo(QRectF(3, 3, 18, 18), 40, 280)
        p.moveTo(12, 12); p.lineTo(18.2, 7.4)
        p.addEllipse(QRectF(8.5, 8.5, 7, 7))
    elif name == "terminal":
        p.moveTo(2.5, 4.5); p.lineTo(21.5, 4.5); p.lineTo(21.5, 19.5); p.lineTo(2.5, 19.5)
        p.closeSubpath()
        p.moveTo(6, 9.5); p.lineTo(9.5, 12.5); p.lineTo(6, 15.5)
        p.moveTo(12, 15.5); p.lineTo(17.5, 15.5)
    elif name == "payload":
        p.moveTo(12, 2.5); p.lineTo(19, 9.5); p.lineTo(12, 21.5); p.lineTo(5, 9.5)
        p.closeSubpath()
        p.moveTo(5, 9.5); p.lineTo(19, 9.5)
        p.moveTo(9.2, 9.5); p.lineTo(12, 2.5); p.lineTo(14.8, 9.5)
    elif name == "evolution":
        p.addEllipse(QRectF(3, 12, 7, 7))
        p.addEllipse(QRectF(14, 5, 7, 7))
        p.moveTo(6.5, 12); p.cubicTo(6.5, 7.5, 10, 8.5, 14, 8.5)
    elif name == "shield":
        p.moveTo(12, 2.5); p.lineTo(20, 5.5); p.lineTo(20, 12)
        p.cubicTo(20, 17, 16.4, 20, 12, 21.5)
        p.cubicTo(7.6, 20, 4, 17, 4, 12)
        p.lineTo(4, 5.5); p.closeSubpath()
        p.moveTo(8.6, 11.6); p.lineTo(11.2, 14.2); p.lineTo(15.6, 9.4)
    elif name == "system":
        p.moveTo(4, 6); p.lineTo(20, 6); p.lineTo(20, 16); p.lineTo(4, 16); p.closeSubpath()
        p.moveTo(8, 19.5); p.lineTo(16, 19.5)
        p.moveTo(12, 16); p.lineTo(12, 19.5)
        p.moveTo(7, 9); p.lineTo(11, 9)
        p.moveTo(7, 12); p.lineTo(14, 12)
    elif name == "assess":
        p.moveTo(4, 20); p.lineTo(4, 5); p.lineTo(12, 5); p.lineTo(12, 20)
        p.moveTo(12, 20); p.lineTo(12, 9); p.lineTo(20, 9); p.lineTo(20, 20)
        p.moveTo(6.4, 12); p.lineTo(9.6, 12)
        p.moveTo(6.4, 15.6); p.lineTo(9.6, 15.6)
        p.moveTo(14.4, 13); p.lineTo(17.6, 13)
    elif name == "defense":
        p.moveTo(12, 2.5); p.lineTo(19.5, 6); p.lineTo(19.5, 12.5)
        p.cubicTo(19.5, 17, 16, 20, 12, 21.5)
        p.cubicTo(8, 20, 4.5, 17, 4.5, 12.5)
        p.lineTo(4.5, 6); p.closeSubpath()
        p.moveTo(12, 8); p.lineTo(12, 13)
        p.moveTo(12, 16); p.lineTo(12, 16.4)
    elif name == "report":
        p.moveTo(5.5, 2.5); p.lineTo(14, 2.5); p.lineTo(18.5, 7); p.lineTo(18.5, 21.5)
        p.lineTo(5.5, 21.5); p.closeSubpath()
        p.moveTo(14, 2.5); p.lineTo(14, 7); p.lineTo(18.5, 7)
        p.moveTo(8.2, 11.5); p.lineTo(15.6, 11.5)
        p.moveTo(8.2, 15); p.lineTo(15.6, 15)
        p.moveTo(8.2, 18.5); p.lineTo(12.6, 18.5)
    elif name == "tasks":
        p.moveTo(3.5, 6); p.lineTo(6, 8.5); p.lineTo(9.5, 4)
        p.moveTo(12, 6.4); p.lineTo(20.5, 6.4)
        p.moveTo(3.5, 12); p.lineTo(6, 14.5); p.lineTo(9.5, 10)
        p.moveTo(12, 12.4); p.lineTo(20.5, 12.4)
        p.moveTo(3.5, 18); p.lineTo(6, 20.5); p.lineTo(9.5, 16)
        p.moveTo(12, 18.4); p.lineTo(20.5, 18.4)
    elif name == "intel":
        p.addEllipse(QRectF(3, 3, 12, 12))
        p.addEllipse(QRectF(9, 9, 12, 12))
        p.moveTo(9.5, 9.5); p.lineTo(14.5, 14.5)
    elif name == "graph":
        p.addEllipse(QRectF(9, 2.5, 6, 6))
        p.addEllipse(QRectF(2.5, 14, 6, 6))
        p.addEllipse(QRectF(15.5, 14, 6, 6))
        p.moveTo(10.6, 8.3); p.lineTo(6.6, 14.4)
        p.moveTo(13.4, 8.3); p.lineTo(17.4, 14.4)
        p.moveTo(8.5, 17); p.lineTo(15.5, 17)
    elif name == "book":
        p.moveTo(3, 4.5); p.lineTo(11, 6); p.lineTo(11, 20); p.lineTo(3, 18.5); p.closeSubpath()
        p.moveTo(13, 6); p.lineTo(21, 4.5); p.lineTo(21, 18.5); p.lineTo(13, 20); p.closeSubpath()
        p.moveTo(6.2, 9); p.lineTo(8.6, 9.4)
        p.moveTo(6.2, 12.4); p.lineTo(8.6, 12.8)
        p.moveTo(15.4, 9.4); p.lineTo(17.8, 9)
    elif name == "code":
        p.moveTo(8.5, 6.5); p.lineTo(2.5, 12); p.lineTo(8.5, 17.5)
        p.moveTo(15.5, 6.5); p.lineTo(21.5, 12); p.lineTo(15.5, 17.5)
        p.moveTo(13.4, 4); p.lineTo(10.6, 20)
    elif name == "approvals":
        p.moveTo(12, 2.5); p.lineTo(20, 5.5); p.lineTo(20, 12)
        p.cubicTo(20, 17, 16.4, 20, 12, 21.5)
        p.cubicTo(7.6, 20, 4, 17, 4, 12)
        p.lineTo(4, 5.5); p.closeSubpath()
        p.moveTo(12, 8); p.lineTo(12, 13)
        p.moveTo(12, 16.4); p.lineTo(12, 16.8)
    elif name == "play":
        p.moveTo(7, 4); p.lineTo(19, 12); p.lineTo(7, 20); p.closeSubpath()
    elif name == "stop":
        p.addRect(QRectF(6.5, 6.5, 11, 11))
    elif name == "settings":
        p.addEllipse(QRectF(4.5, 4.5, 15, 15))
        p.addEllipse(QRectF(9, 9, 6, 6))
        for angle in range(0, 360, 45):
            import math
            r = math.radians(angle)
            p.moveTo(12 + 7.5 * math.cos(r), 12 + 7.5 * math.sin(r))
            p.lineTo(12 + 9.8 * math.cos(r), 12 + 9.8 * math.sin(r))
    elif name == "search":
        p.addEllipse(QRectF(3.5, 3.5, 13, 13))
        p.moveTo(15.5, 15.5); p.lineTo(21, 21)
    elif name == "chevron":
        p.moveTo(9, 5); p.lineTo(16, 12); p.lineTo(9, 19)
    elif name == "alert":
        p.moveTo(12, 3); p.lineTo(22, 20.5); p.lineTo(2, 20.5); p.closeSubpath()
        p.moveTo(12, 9); p.lineTo(12, 14.5)
        p.moveTo(12, 17.4); p.lineTo(12, 17.8)
    elif name == "check":
        p.moveTo(4, 12.5); p.lineTo(9.5, 18); p.lineTo(20, 6)
    elif name == "close":
        p.moveTo(6, 6); p.lineTo(18, 18)
        p.moveTo(18, 6); p.lineTo(6, 18)
    elif name == "plus":
        p.moveTo(12, 4); p.lineTo(12, 20)
        p.moveTo(4, 12); p.lineTo(20, 12)
    elif name == "trash":
        p.moveTo(4, 6.5); p.lineTo(20, 6.5)
        p.moveTo(9, 6.5); p.lineTo(9, 3.5); p.lineTo(15, 3.5); p.lineTo(15, 6.5)
        p.moveTo(6, 6.5); p.lineTo(7, 21); p.lineTo(17, 21); p.lineTo(18, 6.5)
        p.moveTo(10, 10); p.lineTo(10.4, 17.5)
        p.moveTo(14, 10); p.lineTo(13.6, 17.5)
    elif name == "link":
        p.addEllipse(QRectF(2.5, 8.5, 7, 7))
        p.addEllipse(QRectF(14.5, 8.5, 7, 7))
        p.moveTo(9.5, 12); p.lineTo(14.5, 12)
    elif name == "folder":
        p.moveTo(3, 6); p.lineTo(9.5, 6); p.lineTo(11.5, 8.5); p.lineTo(21, 8.5)
        p.lineTo(21, 19); p.lineTo(3, 19); p.closeSubpath()
    elif name == "file":
        p.moveTo(6, 2.5); p.lineTo(14, 2.5); p.lineTo(18.5, 7); p.lineTo(18.5, 21.5)
        p.lineTo(6, 21.5); p.closeSubpath()
        p.moveTo(14, 2.5); p.lineTo(14, 7); p.lineTo(18.5, 7)
    elif name == "wave":
        p.moveTo(2, 12)
        for x, y in ((5, 8), (8, 15), (11, 6), (14, 17), (17, 10), (20, 13), (22, 12)):
            p.lineTo(x, y)
    elif name == "cpu":
        p.addRect(QRectF(6.5, 6.5, 11, 11))
        p.addRect(QRectF(9.5, 9.5, 5, 5))
        for offset in (9, 12, 15):
            p.moveTo(offset, 2.5); p.lineTo(offset, 6.5)
            p.moveTo(offset, 17.5); p.lineTo(offset, 21.5)
            p.moveTo(2.5, offset); p.lineTo(6.5, offset)
            p.moveTo(17.5, offset); p.lineTo(21.5, offset)
    elif name == "globe":
        p.addEllipse(QRectF(3, 3, 18, 18))
        p.moveTo(3, 12); p.lineTo(21, 12)
        p.arcMoveTo(QRectF(7.5, 3, 9, 18), 90)
        p.arcTo(QRectF(7.5, 3, 9, 18), 90, 180)
        p.arcMoveTo(QRectF(7.5, 3, 9, 18), 270)
        p.arcTo(QRectF(7.5, 3, 9, 18), 270, 180)
    elif name == "lock":
        p.addRect(QRectF(5, 10.5, 14, 10.5))
        p.moveTo(8, 10.5); p.lineTo(8, 7.5)
        p.arcMoveTo(QRectF(8, 2.5, 8, 8), 90)
        p.arcTo(QRectF(8, 2.5, 8, 8), 90, 180)
        p.lineTo(16, 10.5)
        p.moveTo(12, 14.5); p.lineTo(12, 17)
    elif name == "bolt":
        p.moveTo(13.5, 2.5); p.lineTo(5.5, 13.5); p.lineTo(11, 13.5)
        p.lineTo(9.5, 21.5); p.lineTo(18.5, 10); p.lineTo(12.5, 10); p.closeSubpath()
    elif name == "helix":
        # Two anti-phase backbones crossing an axis, with four base rungs.
        import math as _m
        for shift in (0.0, _m.pi):
            for sample in range(25):
                y = 3 + sample * 0.75
                angle = sample / 24 * 4 * _m.pi + shift
                x = 12 + 6.5 * _m.sin(angle)
                if sample == 0:
                    p.moveTo(x, y)
                else:
                    p.lineTo(x, y)
        for row in (3, 9, 15, 21):
            p.moveTo(4, row); p.lineTo(20, row)
    elif name == "dot":
        p.addEllipse(QRectF(9, 9, 6, 6))
    return p


def paint_glyph(painter: QPainter, name: str, rect: QRectF, colour: QColor,
                width: float = 1.4) -> None:
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    scale_x = rect.width() / 24.0
    scale_y = rect.height() / 24.0
    painter.translate(rect.topLeft())
    painter.scale(scale_x, scale_y)
    pen = QPen(colour, max(1.2, width / max(scale_x, 0.2)))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(_path(name))
    painter.restore()


def icon(name: str, colour: str = "#41CD91", size: int = 18) -> QIcon:
    pixmap = QPixmap(QSize(size, size) * 2)
    pixmap.setDevicePixelRatio(2.0)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    paint_glyph(painter, name, QRectF(1, 1, size - 2, size - 2), QColor(colour))
    painter.end()
    return QIcon(pixmap)


def pixmap(name: str, colour: str, size: int = 18) -> QPixmap:
    return icon(name, colour, size).pixmap(size, size)
