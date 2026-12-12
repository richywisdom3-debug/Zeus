"""Generate the ZEUS application icon (original asset, no external art).

Usage:  py tools/make_icon.py [output.png]
Requires an offscreen Qt platform when no display is present.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QPointF, QRectF, Qt  # noqa: E402
from PySide6.QtGui import (QColor, QImage, QLinearGradient, QPainter,  # noqa: E402
                           QPainterPath, QPen)
from PySide6.QtWidgets import QApplication  # noqa: E402

from zeus.icons import paint_glyph  # noqa: E402


def render(size: int = 512) -> QImage:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    inset = size * 0.035
    body = QPainterPath()
    chamfer = size * 0.16
    body.moveTo(inset + chamfer, inset)
    body.lineTo(size - inset, inset)
    body.lineTo(size - inset, size - inset - chamfer)
    body.lineTo(size - inset - chamfer, size - inset)
    body.lineTo(inset, size - inset)
    body.lineTo(inset, inset + chamfer)
    body.closeSubpath()

    gradient = QLinearGradient(QPointF(0, 0), QPointF(size, size))
    gradient.setColorAt(0.0, QColor("#06120C"))
    gradient.setColorAt(1.0, QColor("#000000"))
    painter.fillPath(body, gradient)
    painter.setPen(QPen(QColor("#0B5C3A"), max(2.0, size * 0.012)))
    painter.drawPath(body)

    inner = body.boundingRect().adjusted(size * 0.10, size * 0.10,
                                         -size * 0.10, -size * 0.10)
    paint_glyph(painter, "bolt", QRectF(inner), QColor("#41CD91"), size * 0.0075)

    glow = QRectF(size * 0.30, size * 0.30, size * 0.40, size * 0.40)
    painter.setPen(QPen(QColor(0, 255, 136, 70), 1.5))
    painter.drawEllipse(glow)
    painter.end()
    return image


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        Path(__file__).resolve().parents[1] / "assets" / "zeus.png")
    _app = QApplication.instance() or QApplication([])
    target.parent.mkdir(parents=True, exist_ok=True)
    image = render(512)
    if not image.save(str(target), "PNG"):
        print(f"failed to write {target}", file=sys.stderr)
        return 1
    print(f"wrote {target} ({target.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
