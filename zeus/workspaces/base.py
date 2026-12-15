"""Workspace base class and shared page scaffolding."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QScrollArea, QVBoxLayout, QWidget

from ..theme import SPACE, Theme
from ..widgets.panel import Column


class Workspace(QWidget):
    key = ""
    label = ""

    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.theme: Theme = ctx.theme
        self.build()

    # ---- lifecycle ----
    def build(self) -> None:  # pragma: no cover - implemented by subclasses
        raise NotImplementedError

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        pass

    def set_theme(self, theme: Theme) -> None:
        self.theme = theme
        self.update()

    # ---- helpers ----
    def notify(self, message: str, tone: str = "info") -> None:
        self.ctx.notify(message, tone)

    def confirm(self, title: str, message: str, confirm_label: str = "CONFIRM",
                tone: str = "warn") -> bool:
        from ..widgets.dialogs import ask
        return ask(self, self.theme, title, message, confirm_label, tone=tone)


class Page(Workspace):
    """Scrollable page: a single column of panels."""

    def __init__(self, ctx, parent: QWidget | None = None):
        super().__init__(ctx, parent)

    def build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea(self)
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")
        outer.addWidget(self.scroll)
        self.host = QWidget()
        self.host.setStyleSheet("background: transparent;")
        self.scroll.setWidget(self.host)
        self.column = Column(self.host, spacing=SPACE["sm"])
        layout = QVBoxLayout(self.host)
        layout.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        layout.setSpacing(0)
        layout.addWidget(self.column)
        layout.addStretch(1)
        self.build_page()

    def build_page(self) -> None:  # pragma: no cover - subclasses
        raise NotImplementedError
