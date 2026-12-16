"""Design system: palettes, typography, spacing, motion and Qt stylesheets.

All visual identity lives here so every workspace stays consistent. Nothing in
this module invents data; it only describes appearance.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

SPACE = {"xxs": 2, "xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24, "xxl": 32}
RADIUS = 0
GUTTER = 10
HEADER_HEIGHT = 56
STATUSBAR_HEIGHT = 42
NAV_HEIGHT = 58


@dataclass(frozen=True)
class Palette:
    name: str
    label: str
    bg: str
    bg_raised: str
    panel: str
    panel_alt: str
    border: str
    border_active: str
    primary: str
    primary_bright: str
    secondary: str
    text: str
    text_dim: str
    muted: str
    amber: str
    danger: str
    info: str
    grid: str
    glow: str
    terminal_bg: str
    selection: str


PALETTES: dict[str, Palette] = {
    "matrix": Palette(
        name="matrix", label="Matrix",
        bg="#000000", bg_raised="#040907", panel="#050B08", panel_alt="#071009",
        border="#0B5C3A", border_active="#16A05F", primary="#41CD91",
        primary_bright="#00FF88", secondary="#00D9B0", text="#D6F2E4",
        text_dim="#8FBBA5", muted="#4F8F70", amber="#FFC857", danger="#FF4D4D",
        info="#5EC8FF", grid="#0C2A1E", glow="#3CFF9E", terminal_bg="#000000",
        selection="#0E3A28"),
    "tron": Palette(
        name="tron", label="Tron: Legacy",
        bg="#000205", bg_raised="#040A12", panel="#050C16", panel_alt="#071220",
        border="#0E4A6E", border_active="#1E8FD0", primary="#4FD8FF",
        primary_bright="#8CEEFF", secondary="#37A8D8", text="#DCF4FF",
        text_dim="#8FB6CC", muted="#4E7E96", amber="#FFC857", danger="#FF5C7A",
        info="#7CE3FF", grid="#0A2233", glow="#69E6FF", terminal_bg="#000205",
        selection="#0C2E45"),
    "blade": Palette(
        name="blade", label="Blade Runner 2049",
        bg="#080604", bg_raised="#100C08", panel="#120D09", panel_alt="#171009",
        border="#5A3A18", border_active="#B3731F", primary="#F0A84B",
        primary_bright="#FFC46B", secondary="#C98A3C", text="#F4E6D2",
        text_dim="#C0A98B", muted="#8A7154", amber="#FFC857", danger="#E85C3B",
        info="#9FC2D8", grid="#2A1C0E", glow="#FFB866", terminal_bg="#080604",
        selection="#2A1A0C"),
    "jarvis": Palette(
        name="jarvis", label="JARVIS",
        bg="#000407", bg_raised="#04101A", panel="#05131F", panel_alt="#071A29",
        border="#12486B", border_active="#2C8FC7", primary="#5FC8FF",
        primary_bright="#B6EBFF", secondary="#3D9FD6", text="#E4F6FF",
        text_dim="#9BC2D8", muted="#5A8CA6", amber="#FFCF6B", danger="#FF6B6B",
        info="#8FE0FF", grid="#0B2437", glow="#7DD8FF", terminal_bg="#000407",
        selection="#0D3149"),
    "knight": Palette(
        name="knight", label="Dark Knight",
        bg="#050607", bg_raised="#0B0D0F", panel="#0C0F11", panel_alt="#111518",
        border="#2E3A3F", border_active="#5B737C", primary="#9FB4BD",
        primary_bright="#D6E8EF", secondary="#74898F", text="#DDE6EA",
        text_dim="#9AA9AF", muted="#66757B", amber="#D8A345", danger="#D4574B",
        info="#7FA8BD", grid="#182024", glow="#BFD4DC", terminal_bg="#050607",
        selection="#1B2427"),
    "dune": Palette(
        name="dune", label="Dune",
        bg="#0A0705", bg_raised="#14100A", panel="#161009", panel_alt="#1C1509",
        border="#5C4423", border_active="#A87C3D", primary="#D8B26A",
        primary_bright="#F0D49A", secondary="#B08F52", text="#F2E7D2",
        text_dim="#C4B08B", muted="#8B7752", amber="#E8B65C", danger="#C9633C",
        info="#A9BFA8", grid="#2B2113", glow="#E6C687", terminal_bg="#0A0705",
        selection="#2D2211"),
    "ghost": Palette(
        name="ghost", label="Ghost in the Shell",
        bg="#030507", bg_raised="#071016", panel="#08121A", panel_alt="#0B1926",
        border="#1B4F62", border_active="#2E8FA6", primary="#4FD4C6",
        primary_bright="#92F2E6", secondary="#8A6CD8", text="#DFF4F4",
        text_dim="#94BBC0", muted="#577F88", amber="#FFC061", danger="#FF5D73",
        info="#7FB8E8", grid="#0E2833", glow="#6FE8DA", terminal_bg="#030507",
        selection="#0E2E39"),
    "minority": Palette(
        name="minority", label="Minority Report",
        bg="#F2F4F5", bg_raised="#FFFFFF", panel="#FFFFFF", panel_alt="#F7F9FA",
        border="#C3CDD3", border_active="#5C7F94", primary="#0F6E8C",
        primary_bright="#0A4F66", secondary="#3C7C94", text="#12232B",
        text_dim="#3E565F", muted="#6B8189", amber="#B8741A", danger="#B3352B",
        info="#1C6E9C", grid="#DCE4E8", glow="#7FB6C9", terminal_bg="#0B1519",
        selection="#D3E6EE"),
}


def _first_available(candidates: list[str], fallback: str = "") -> str:
    available = {f.lower() for f in QFontDatabase.families()} if QApplication.instance() else set()
    for candidate in candidates:
        if candidate.lower() in available:
            return candidate
    if available:
        return candidates[-1]
    # No enumerable font database (offscreen/headless or a minimal Linux image):
    # a generic alias like "sans-serif" renders as empty boxes there, so fall
    # back to an explicit platform default family instead.
    if fallback:
        return fallback
    app = QApplication.instance()
    family = app.font().family() if app is not None else ""
    if family and family.lower() not in ("", "sans serif", "sans-serif"):
        return family
    return "Consolas" if sys.platform == "win32" else candidates[0]


@dataclass
class Typography:
    mono: str = "Consolas"
    sans: str = "Segoe UI"
    display: str = "Segoe UI"
    base_size: int = 10
    micro_size: int = 8
    label_size: int = 9
    title_size: int = 11
    body_size: int = 10
    value_size: int = 11
    display_size: int = 15

    @classmethod
    def discover(cls, preferred_mono: str = "", preferred_sans: str = "",
                 base_size: int = 10) -> "Typography":
        platform_mono = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"
        platform_sans = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
        mono = preferred_mono or _first_available([
            "JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Fira Code",
            "IBM Plex Mono", "DejaVu Sans Mono", "Consolas", "Menlo",
            "Liberation Mono", "Courier New", "monospace",
        ], fallback=platform_mono)
        sans = preferred_sans or _first_available([
            "Inter", "Segoe UI Variable Text", "Segoe UI", "SF Pro Text",
            "Ubuntu", "Cantarell", "Noto Sans", "DejaVu Sans", "sans-serif",
        ], fallback=platform_sans)
        size = max(8, min(18, int(base_size)))
        return cls(mono=mono, sans=sans, display=sans, base_size=size,
                   micro_size=max(7, size - 2), label_size=max(7, size - 1),
                   title_size=size + 1, body_size=size, value_size=size + 1,
                   display_size=size + 5)

    def font(self, role: str = "body", bold: bool = False,
             spacing: float = 0.0) -> QFont:
        roles = {
            "mono": (self.mono, self.body_size),
            "micro": (self.sans, self.micro_size),
            "label": (self.sans, self.label_size),
            "title": (self.sans, self.title_size),
            "body": (self.sans, self.body_size),
            "value": (self.mono, self.value_size),
            "display": (self.display, self.display_size),
            "terminal": (self.mono, self.body_size),
        }
        family, size = roles.get(role, roles["body"])
        font = QFont(family, size)
        font.setBold(bold)
        if spacing:
            font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
        return font


@dataclass
class Theme:
    palette: Palette
    typography: Typography
    reduced_motion: bool = False
    accent_override: str = ""

    @property
    def accent(self) -> str:
        return self.accent_override or self.palette.primary

    def color(self, token: str, alpha: int | None = None) -> QColor:
        value = getattr(self.palette, token, self.palette.primary)
        colour = QColor(value)
        if alpha is not None:
            colour.setAlpha(alpha)
        return colour

    # ---------- stylesheet ----------
    def stylesheet(self) -> str:
        p = self.palette
        t = self.typography
        accent = self.accent
        return f"""
        QWidget {{
            background: transparent;
            color: {p.text};
            font-family: "{t.sans}";
            font-size: {t.body_size}pt;
        }}
        QMainWindow, #RootStage {{ background-color: {p.bg}; }}
        QToolTip {{
            background-color: {p.panel_alt};
            color: {p.text};
            border: 1px solid {p.border};
            padding: 6px 8px;
            font-family: "{t.mono}";
            font-size: {t.micro_size}pt;
        }}
        QFrame#Panel {{
            background-color: {p.panel};
            border: none;
        }}
        QFrame#PanelQuiet {{
            background: transparent;
            border: none;
        }}
        QLabel {{ background: transparent; }}
        QLabel#PanelTitle {{
            color: {p.primary};
            font-family: "{t.sans}";
            font-size: {t.title_size}pt;
            font-weight: 700;
            letter-spacing: 1px;
        }}
        QLabel#PanelCaption {{
            color: {p.muted};
            font-family: "{t.mono}";
            font-size: {t.micro_size}pt;
            letter-spacing: 0.5px;
        }}
        QLabel#MicroLabel {{
            color: {p.muted};
            font-family: "{t.sans}";
            font-size: {t.micro_size - 1 if t.micro_size > 8 else 8}pt;
            letter-spacing: 1px;
            font-weight: 600;
        }}
        QLabel#FieldLabel {{
            color: {p.text_dim};
            font-family: "{t.sans}";
            font-size: {t.label_size}pt;
        }}
        QLabel#Value {{
            color: {p.text};
            font-family: "{t.mono}";
            font-size: {t.value_size}pt;
        }}
        QLabel#MetricValue {{
            color: {p.primary_bright};
            font-family: "{t.mono}";
            font-size: {t.value_size + 2}pt;
            font-weight: 600;
        }}
        QLabel#Muted {{ color: {p.muted}; }}
        QLabel#Danger {{ color: {p.danger}; }}
        QLabel#Amber {{ color: {p.amber}; }}

        QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
            background-color: {p.terminal_bg};
            color: {p.text};
            border: 1px solid {p.border};
            border-radius: 0px;
            padding: 5px 8px;
            selection-background-color: {p.selection};
            selection-color: {p.primary_bright};
            font-family: "{t.mono}";
            font-size: {t.body_size}pt;
        }}
        QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus,
        QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus {{
            border: 1px solid {p.border_active};
        }}
        QLineEdit:disabled, QComboBox:disabled, QPlainTextEdit:disabled {{
            color: {p.muted};
            background-color: {p.panel};
        }}
        QComboBox::drop-down {{
            border: none;
            width: 18px;
        }}
        QComboBox QAbstractItemView {{
            background-color: {p.panel_alt};
            color: {p.text};
            border: 1px solid {p.border_active};
            selection-background-color: {p.selection};
            selection-color: {p.primary_bright};
            outline: none;
            padding: 2px;
        }}
        QSpinBox::up-button, QSpinBox::down-button,
        QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {{
            background: {p.panel_alt};
            border: none;
            width: 14px;
        }}

        QPushButton {{
            background-color: transparent;
            color: {p.text};
            border: 1px solid {p.border};
            border-radius: 0px;
            padding: 6px 14px;
            font-family: "{t.sans}";
            font-size: {t.label_size}pt;
            font-weight: 600;
            letter-spacing: 0.6px;
        }}
        QPushButton:hover {{
            border-color: {p.border_active};
            color: {p.primary_bright};
            background-color: {p.panel_alt};
        }}
        QPushButton:pressed {{ background-color: {p.selection}; }}
        QPushButton:disabled {{ color: {p.muted}; border-color: {p.grid}; }}
        QPushButton[role="primary"] {{
            background-color: {accent};
            color: #04140C;
            border: 1px solid {p.primary_bright};
            font-weight: 700;
        }}
        QPushButton[role="primary"]:hover {{ background-color: {p.primary_bright}; }}
        QPushButton[role="primary"]:disabled {{
            background-color: {p.grid}; color: {p.muted}; border-color: {p.grid};
        }}
        QPushButton[role="danger"] {{ color: {p.danger}; border-color: {p.danger}; }}
        QPushButton[role="danger"]:hover {{
            background-color: rgba(255,77,77,0.14); color: #FFD9D9;
        }}
        QPushButton[role="ghost"] {{ border-color: transparent; color: {p.text_dim}; }}
        QPushButton[role="ghost"]:hover {{ border-color: {p.border}; color: {p.primary}; }}

        QCheckBox, QRadioButton {{
            color: {p.text_dim};
            font-family: "{t.sans}";
            font-size: {t.label_size}pt;
            spacing: 8px;
        }}
        QCheckBox::indicator {{
            width: 12px; height: 12px;
            border: 1px solid {p.border};
            background: {p.terminal_bg};
        }}
        QCheckBox::indicator:checked {{
            background: {accent};
            border: 1px solid {p.primary_bright};
        }}
        QCheckBox::indicator:hover {{ border-color: {p.border_active}; }}

        QScrollArea {{ border: none; background: transparent; }}
        QScrollBar:vertical {{
            background: transparent; width: 8px; margin: 0px;
        }}
        QScrollBar::handle:vertical {{
            background: {p.border}; min-height: 24px;
        }}
        QScrollBar::handle:vertical:hover {{ background: {p.border_active}; }}
        QScrollBar:horizontal {{ background: transparent; height: 8px; }}
        QScrollBar::handle:horizontal {{ background: {p.border}; min-width: 24px; }}
        QScrollBar::handle:horizontal:hover {{ background: {p.border_active}; }}
        QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
        QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

        QTabWidget::pane {{ border: none; }}
        QTabBar::tab {{
            background: transparent;
            color: {p.muted};
            border: none;
            border-bottom: 1px solid transparent;
            padding: 8px 16px;
            font-family: "{t.sans}";
            font-size: {t.label_size}pt;
            font-weight: 600;
            letter-spacing: 1px;
        }}
        QTabBar::tab:selected {{
            color: {p.primary_bright};
            border-bottom: 1px solid {accent};
        }}
        QTabBar::tab:hover {{ color: {p.primary}; }}

        QTreeWidget, QTreeView, QListWidget, QListWidgetItem, QTableWidget {{
            background-color: {p.terminal_bg};
            alternate-background-color: {p.panel_alt};
            color: {p.text};
            border: 1px solid {p.border};
            outline: none;
            font-family: "{t.mono}";
            font-size: {t.body_size - 1}pt;
        }}
        QTreeWidget::item, QListWidget::item {{ padding: 4px 6px; border: none; }}
        QTreeWidget::item:selected, QListWidget::item:selected {{
            background-color: {p.selection};
            color: {p.primary_bright};
        }}
        QTreeWidget::item:hover, QListWidget::item:hover {{
            background-color: {p.panel_alt};
        }}
        QHeaderView::section {{
            background-color: {p.panel_alt};
            color: {p.muted};
            border: none;
            border-bottom: 1px solid {p.border};
            padding: 5px 6px;
            font-family: "{t.sans}";
            font-size: {t.micro_size}pt;
            font-weight: 700;
            letter-spacing: 1px;
        }}
        QTableWidget {{ gridline-color: {p.grid}; }}
        QTableWidget::item {{ padding: 4px 6px; }}
        QTableWidget::item:selected {{
            background-color: {p.selection}; color: {p.primary_bright};
        }}

        QSplitter::handle {{ background-color: transparent; }}
        QSplitter::handle:hover {{ background-color: {p.border}; }}

        QMenu {{
            background-color: {p.panel_alt};
            border: 1px solid {p.border_active};
            padding: 4px;
            font-family: "{t.sans}";
            font-size: {t.label_size}pt;
        }}
        QMenu::item {{ padding: 6px 22px 6px 14px; }}
        QMenu::item:selected {{ background-color: {p.selection}; color: {p.primary_bright}; }}
        QMenu::separator {{ height: 1px; background: {p.grid}; margin: 4px 6px; }}

        QProgressBar {{
            background-color: {p.grid};
            border: none;
            height: 4px;
            text-align: center;
            color: transparent;
        }}
        QProgressBar::chunk {{ background-color: {accent}; }}

        QToolBar {{ background: transparent; border: none; spacing: 4px; }}
        QStatusBar {{ background: transparent; }}

        QDialog {{ background-color: {p.bg}; }}
        QSlider::groove:horizontal {{
            height: 2px; background: {p.grid}; border: none;
        }}
        QSlider::handle:horizontal {{
            background: {accent}; width: 10px; height: 10px; margin: -5px 0; border: none;
        }}
        QSlider::sub-page:horizontal {{ background: {p.border}; }}
        """

    def apply_palette(self, app: QApplication) -> None:
        p = self.palette
        pal = QPalette()
        pal.setColor(QPalette.ColorRole.Window, QColor(p.bg))
        pal.setColor(QPalette.ColorRole.WindowText, QColor(p.text))
        pal.setColor(QPalette.ColorRole.Base, QColor(p.terminal_bg))
        pal.setColor(QPalette.ColorRole.AlternateBase, QColor(p.panel_alt))
        pal.setColor(QPalette.ColorRole.Text, QColor(p.text))
        pal.setColor(QPalette.ColorRole.Button, QColor(p.panel))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor(p.text))
        pal.setColor(QPalette.ColorRole.Highlight, QColor(p.selection))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor(p.primary_bright))
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(p.panel_alt))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor(p.text))
        pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(p.muted))
        app.setPalette(pal)


class ThemeManager:
    """Holds the active theme and notifies subscribers on change."""

    def __init__(self, app: QApplication, config):
        self.app = app
        self.config = config
        self._subscribers: list[Any] = []
        self.theme = self._build()

    def _build(self) -> Theme:
        name = self.config.get("ui.theme", "matrix")
        palette = PALETTES.get(name, PALETTES["matrix"])
        typography = Typography.discover(
            preferred_mono=self.config.get("ui.font_family", "") or "",
            base_size=self.config.get("ui.font_size", 10))
        reduced = bool(self.config.get("app.reduced_motion", False)
                       or not self.config.get("ui.animations", True))
        return Theme(palette=palette, typography=typography,
                     reduced_motion=reduced,
                     accent_override=self.config.get("ui.accent", "") or "")

    def apply(self) -> Theme:
        self.theme = self._build()
        self.theme.apply_palette(self.app)
        self.app.setStyleSheet(self.theme.stylesheet())
        for callback in list(self._subscribers):
            try:
                callback(self.theme)
            except Exception:
                pass
        return self.theme

    def subscribe(self, callback) -> None:
        self._subscribers.append(callback)

    def set_theme(self, name: str) -> Theme:
        if name not in PALETTES:
            raise ValueError(f"unknown theme {name!r}")
        self.config.set("ui.theme", name)
        return self.apply()

    def available(self) -> list[tuple[str, str]]:
        return [(p.name, p.label) for p in PALETTES.values()]

    @property
    def palettes(self) -> dict[str, Palette]:
        return PALETTES
