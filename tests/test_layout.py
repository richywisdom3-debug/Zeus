"""Layout, theming and widget rendering checks (offscreen)."""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPixmap

from zeus.icons import GLYPHS, paint_glyph
from zeus.theme import PALETTES, SPACE, Theme
from zeus.widgets.charts import Meter, RadialGauge, Sparkline
from zeus.widgets.common import Chip, Dot, StatTile
from zeus.widgets.nav import PRIMARY, SECONDARY, NavRail
from zeus.widgets.panel import Panel, chamfer_path
from zeus.widgets.statusbar import StatusBar
from zeus.widgets.terminal import LogView
from zeus.widgets.worldmap import WorldView


def test_palettes_define_the_required_identity():
    matrix = PALETTES["matrix"]
    assert matrix.bg.lower() == "#000000"
    assert matrix.primary.lower() == "#41cd91"
    assert matrix.primary_bright.lower() == "#00ff88"
    for palette in PALETTES.values():
        assert palette.text.startswith("#")
        assert palette.danger.startswith("#")


def test_typography_roles_are_ordered(theme):
    typography = theme.typography
    assert typography.micro_size < typography.body_size < typography.display_size
    font = typography.font("mono", bold=True, spacing=1.2)
    assert font.bold()
    assert typography.mono


def test_chamfer_path_stays_inside_the_rect(theme):
    path = chamfer_path(QRectF(0, 0, 200, 100), 12, corners=("tl", "br"))
    bounds = path.boundingRect()
    assert bounds.width() <= 200 and bounds.height() <= 100
    assert bounds.left() >= 0 and bounds.top() >= 0


def test_navigation_tables_cover_every_workspace():
    keys = [entry[0] for entry in PRIMARY + SECONDARY]
    assert keys[0] == "ops"
    assert "ops" in keys
    assert len(set(keys)) == len(keys)
    assert {"system", "opsec", "approvals", "knowledge", "terminal"} <= set(keys)


def test_panel_and_stat_widgets_render(qapp, theme):
    panel = Panel("Test Panel", theme, caption="unit")
    panel.resize(420, 240)
    tile = StatTile("CPU", theme, "%")
    tile.set_value("12.5", 0.125, unit="%")
    panel.add(tile)
    chip = Chip("OK", theme, "ok")
    chip.set_text("WARN", "warn")
    panel.add(chip)
    panel.show()
    pixmap = QPixmap(panel.size())
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    panel.render(pixmap)
    painter.end()
    assert not pixmap.isNull()


def test_terminal_views_render_and_trim(qapp, theme):
    view = LogView(theme, max_blocks=5, timestamp=False)
    for index in range(20):
        view.append_line(f"line {index}", "info")
    assert view.blockCount() <= 5
    view.clear_log()
    assert view.toPlainText() == ""


def test_charts_handle_missing_data(qapp, theme):
    meter = Meter(theme)
    meter.set_value(None)
    gauge = RadialGauge(theme, "CPU")
    gauge.set_value(0.5, "50%")
    spark = Sparkline(theme, capacity=10)
    spark.push(None)
    spark.push(50.0)
    for widget in (meter, gauge, spark):
        widget.resize(180, 90)
        pixmap = QPixmap(widget.size())
        painter = QPainter(pixmap)
        widget.render(pixmap)
        painter.end()
        assert not pixmap.isNull()


def test_nav_rail_emits_and_tracks_selection(qapp, theme):
    rail = NavRail(theme)
    seen: list[str] = []
    rail.navigate.connect(seen.append)
    rail.select("analyst")
    assert seen == ["analyst"]
    assert rail.current() == "analyst"
    rail.set_badge("approvals", 2)


def test_status_bar_formats_measured_sample(qapp, theme):
    from zeus.telemetry import SystemSample

    bar = StatusBar(theme)
    sample = SystemSample(hostname="host", user="user", platform="linux",
                          uptime=10.0, cpu_percent=12.5, cpu_per_core=[],
                          cpu_count=4, mem_used=1024, mem_total=2048,
                          swap_used=0, swap_total=0, disk_used=50,
                          disk_total=100, net_sent=1024, net_recv=2048,
                          load=[0.1], processes=42, source="psutil")
    bar.update_sample(sample)
    bar.set_status("READY", "ok")
    bar.set_pending(2)
    bar.set_auto("SESSION", ["T1"])
    bar.set_operations(1, 3)
    assert "SESSION" in bar.auto_chip._text


def test_world_map_places_only_coordinate_markers(qapp, theme):
    view = WorldView(theme)
    view.set_assets([
        {"label": "positioned", "lat": 51.5, "lon": -0.1, "status": "ok"},
        {"label": "no coords", "lat": None, "lon": None},
    ])
    assert len(view._assets) == 1


def test_every_glyph_paints(qapp):
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    for index, name in enumerate(GLYPHS):
        paint_glyph(painter, name, QRectF(4, 4, 56, 56), QColor("#41CD91"), 1.4)
    painter.end()
    assert GLYPHS
