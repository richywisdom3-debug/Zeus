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
    assert keys[0] == "chat"
    assert "ops" in keys
    assert len(set(keys)) == len(keys)
    assert {"chat", "system", "opsec", "approvals", "knowledge",
            "terminal"} <= set(keys)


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


def test_panels_differ_by_tier(qapp, theme):
    """Every panel used to be the same box; hierarchy must be expressible.

    A quiet panel is deliberately not a box: it is held apart by space so the
    dashboard does not read as one repeated template. The stylesheet names the
    two tiers differently, which is what actually stops the fill being painted
    behind the widget.
    """
    primary = Panel("A", theme, tier="primary")
    standard = Panel("B", theme)
    quiet = Panel("C", theme, tier="quiet")
    assert primary.objectName() != quiet.objectName()
    assert primary.objectName() == standard.objectName()
    # Only the working surface earns corner brackets.
    assert primary._brackets is True
    assert standard._brackets is False
    assert quiet._brackets is False
    # Accent is a hierarchy signal: a quiet title is not emerald.
    assert theme.palette.primary in primary.title_label.styleSheet()
    assert theme.palette.primary not in quiet.title_label.styleSheet()
    # The accent rule would rebuild the frame a quiet panel drops.
    assert primary.rule.isVisibleTo(primary) or primary.rule.isHidden() is False
    assert quiet.rule.isHidden()
    # An unknown tier must not silently produce third behaviour.
    assert Panel("D", theme, tier="nonsense")._tier == "standard"


def test_a_quiet_panel_paints_nothing(qapp, theme):
    """The stylesheet must not fill a quiet panel behind the widget.

    Rendering the widget alone proves nothing: the box came from the
    application stylesheet (``QFrame#Panel``), not from paintEvent, so the test
    has to install that stylesheet and check the background actually resolves
    to none.
    """
    sheet = theme.stylesheet() if hasattr(theme, "stylesheet") else ""
    assert "PanelQuiet" in sheet, "the quiet tier needs its own stylesheet rule"
    assert "#PanelQuiet" in sheet
    # The rule must not hand out a solid fill.
    quiet_block = sheet.split("#PanelQuiet", 1)[1].split("}", 1)[0]
    assert "transparent" in quiet_block, quiet_block

    panel = Panel("Quiet", theme, tier="quiet")
    panel.resize(200, 100)
    panel.setStyleSheet(sheet)
    panel.style().unpolish(panel)
    panel.style().polish(panel)
    pixmap = QPixmap(panel.size())
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    panel.render(pixmap)
    painter.end()
    image = pixmap.toImage()
    opaque = sum(1 for y in range(0, image.height(), 4)
                 for x in range(0, image.width(), 4)
                 if image.pixelColor(x, y).alpha() > 8)
    assert opaque == 0, f"{opaque} opaque samples: a quiet panel drew a surface"


def test_empty_state_says_what_the_panel_will_hold(qapp, theme):
    from zeus.widgets.common import EmptyState
    state = EmptyState("plan", "No plan yet", "Press PLAN to generate one.",
                        theme)
    assert state._title.text() == "No plan yet"
    assert "PLAN" in state._detail.text()
    # Long detail text must wrap inside the panel rather than be clipped.
    assert state._detail.wordWrap() is True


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
