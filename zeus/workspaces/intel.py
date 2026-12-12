"""INTEL workspace: assets with coordinates and recorded indicators."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDoubleSpinBox, QGridLayout, QHBoxLayout,
    QLineEdit, QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout,
    QWidget,
)

from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LogView
from ..widgets.worldmap import WorldView
from .base import Workspace

INDICATOR_TYPES = ("ip", "domain", "url", "sha256", "md5", "email", "ja3", "other")


class IntelWorkspace(Workspace):
    key = "intel"
    label = "INTEL"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)

        map_panel = Panel("Positions", self.theme, caption="schematic · coordinate markers")
        self.world = WorldView(self.theme, map_panel.body)
        map_panel.add(self.world, 1)
        self.map_note = LogView(self.theme, max_blocks=200, wrap=True, timestamp=False,
                                read_only=True)
        self.map_note.setFixedHeight(78)
        map_panel.add(self.map_note)
        splitter.addWidget(map_panel)

        assets_panel = Panel("Assets", self.theme, caption="project scope objects")
        self.assets = QTableWidget(0, 4, assets_panel.body)
        self.assets.setHorizontalHeaderLabels(["ASSET", "KIND", "LABEL", "POSITION"])
        self.assets.verticalHeader().setVisible(False)
        self.assets.setShowGrid(False)
        self.assets.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assets.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.assets.verticalHeader().setDefaultSectionSize(21)
        self.assets.setColumnWidth(0, 190)
        self.assets.setColumnWidth(1, 80)
        self.assets.setColumnWidth(2, 160)
        self.assets.horizontalHeader().setStretchLastSection(True)
        assets_panel.add(self.assets, 1)

        form = QGridLayout()
        form.setHorizontalSpacing(SPACE["sm"])
        form.setVerticalSpacing(2)
        self.asset_value = QLineEdit()
        self.asset_value.setPlaceholderText("host, IP or name")
        self.asset_kind = QComboBox()
        self.asset_kind.addItems(["host", "ip", "domain", "service", "person", "other"])
        self.asset_label = QLineEdit()
        self.asset_label.setPlaceholderText("label")
        self.lat = QDoubleSpinBox()
        self.lat.setRange(-90.0, 90.0)
        self.lat.setDecimals(4)
        self.lat.setSuffix(" lat")
        self.lon = QDoubleSpinBox()
        self.lon.setRange(-180.0, 180.0)
        self.lon.setDecimals(4)
        self.lon.setSuffix(" lon")
        self.add_asset = QPushButton("ADD ASSET")
        self.add_asset.setProperty("role", "primary")
        self.resolve = QPushButton("RESOLVE DNS")
        self.resolve.setProperty("role", "ghost")
        form.addWidget(MicroLabel("VALUE"), 0, 0)
        form.addWidget(self.asset_value, 0, 1)
        form.addWidget(MicroLabel("KIND"), 0, 2)
        form.addWidget(self.asset_kind, 0, 3)
        form.addWidget(MicroLabel("LABEL"), 1, 0)
        form.addWidget(self.asset_label, 1, 1)
        form.addWidget(MicroLabel("COORDS"), 1, 2)
        coords = QHBoxLayout()
        coords.setSpacing(SPACE["xs"])
        coords.addWidget(self.lat)
        coords.addWidget(self.lon)
        form.addLayout(coords, 1, 3)
        form.addWidget(self.resolve, 2, 2)
        form.addWidget(self.add_asset, 2, 3)
        assets_panel.add_layout(form)
        splitter.addWidget(assets_panel)
        splitter.setSizes([520, 700])
        root.addWidget(splitter, 1)

        indicators_panel = Panel("Indicators", self.theme, caption="recorded observations")
        self.indicators = QTableWidget(0, 5, indicators_panel.body)
        self.indicators.setHorizontalHeaderLabels(["TYPE", "VALUE", "SOURCE", "CONF",
                                                   "FIRST SEEN"])
        self.indicators.verticalHeader().setVisible(False)
        self.indicators.setShowGrid(False)
        self.indicators.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.indicators.verticalHeader().setDefaultSectionSize(21)
        self.indicators.setColumnWidth(0, 90)
        self.indicators.setColumnWidth(1, 300)
        self.indicators.setColumnWidth(2, 180)
        self.indicators.setColumnWidth(3, 60)
        self.indicators.horizontalHeader().setStretchLastSection(True)
        indicators_panel.add(self.indicators, 1)
        indicator_form = QHBoxLayout()
        indicator_form.setSpacing(SPACE["xs"])
        self.ioc_type = QComboBox()
        self.ioc_type.addItems(list(INDICATOR_TYPES))
        self.ioc_value = QLineEdit()
        self.ioc_value.setPlaceholderText("value")
        self.ioc_source = QLineEdit()
        self.ioc_source.setPlaceholderText("source")
        self.ioc_conf = QDoubleSpinBox()
        self.ioc_conf.setRange(0.0, 1.0)
        self.ioc_conf.setSingleStep(0.05)
        self.ioc_conf.setValue(0.5)
        self.add_ioc = QPushButton("RECORD")
        self.add_ioc.setProperty("role", "primary")
        indicator_form.addWidget(self.ioc_type)
        indicator_form.addWidget(self.ioc_value, 1)
        indicator_form.addWidget(self.ioc_source, 1)
        indicator_form.addWidget(self.ioc_conf)
        indicator_form.addWidget(self.add_ioc)
        indicators_panel.add_layout(indicator_form)
        root.addWidget(indicators_panel, 1)

        self.add_asset.clicked.connect(self._add_asset)
        self.resolve.clicked.connect(self._resolve)
        self.add_ioc.clicked.connect(self._add_indicator)
        self.ctx.project_changed.connect(lambda _p: self.refresh())

    def refresh(self) -> None:
        try:
            assets = self.ctx.db.assets(self.ctx.project_id)
        except Exception:
            assets = []
        palette = self.theme.palette
        self.assets.setRowCount(len(assets))
        for row, asset in enumerate(assets):
            position = ""
            if asset.get("lat") is not None and asset.get("lon") is not None:
                position = f"{float(asset['lat']):.3f}, {float(asset['lon']):.3f}"
            cells = [(asset.get("value", ""), palette.text),
                     (asset.get("kind", ""), palette.text_dim),
                     (asset.get("label", ""), palette.text_dim),
                     (position, palette.muted)]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(str(text))
                item.setForeground(QColor(colour))
                self.assets.setItem(row, column, item)
        self.world.set_assets([{
            "label": asset.get("label") or asset.get("value"),
            "value": asset.get("value"),
            "lat": asset.get("lat"), "lon": asset.get("lon"),
            "status": asset.get("status", "registered"),
        } for asset in assets])
        self.map_note.clear_log()
        positioned = sum(1 for a in assets if a.get("lat") is not None)
        self.map_note.append_line(
            f"{len(assets)} assets · {positioned} with coordinates", "dim",
            timestamp=False)
        self.map_note.append_line(
            "The base map is a schematic index. Markers are placed from the exact "
            "coordinates recorded above; no geolocation is inferred.",
            "dim", timestamp=False)

        try:
            indicators = self.ctx.db.indicators(limit=300)
        except Exception:
            indicators = []
        self.indicators.setRowCount(len(indicators))
        for row, indicator in enumerate(indicators):
            cells = [(indicator.get("type", ""), palette.info),
                     (indicator.get("value", ""), palette.text),
                     (indicator.get("source", ""), palette.text_dim),
                     (f"{float(indicator.get('confidence') or 0):.2f}", palette.text_dim),
                     (str(indicator.get("first_seen", ""))[:19].replace("T", " "),
                      palette.muted)]
            for column, (text, colour) in enumerate(cells):
                item = QTableWidgetItem(str(text))
                item.setForeground(QColor(colour))
                self.indicators.setItem(row, column, item)

    def _add_asset(self) -> None:
        value = self.asset_value.text().strip()
        if not value:
            self.notify("Asset value is required", "warn")
            return
        has_position = self.lat.value() != 0.0 or self.lon.value() != 0.0
        try:
            self.ctx.db.add_asset(
                self.ctx.project_id, value, self.asset_kind.currentText(),
                self.asset_label.text().strip(),
                float(self.lat.value()) if has_position else None,
                float(self.lon.value()) if has_position else None)
        except Exception as exc:
            self.notify(f"Could not add asset: {exc}", "danger")
            return
        self.asset_value.clear()
        self.asset_label.clear()
        self.ctx.db.audit("operator", "asset.added", {"value": value})
        self.notify(f"Asset recorded: {value}", "ok")
        self.refresh()

    def _resolve(self) -> None:
        raw = self.asset_value.text().strip()
        if not raw:
            self.notify("Enter a host to resolve", "warn")
            return
        self.resolve.setEnabled(False)

        def done(target) -> None:
            self.resolve.setEnabled(True)
            ips = ", ".join(target.ips) if target.ips else "unresolved"
            self.notify(f"{target.host} → {ips}", "ok" if target.ips else "warn")
            self.asset_label.setText(ips[:60])

        def failed(message: str) -> None:
            self.resolve.setEnabled(True)
            self.notify(message, "danger")

        run_async(self, lambda: self.ctx.engine.normalize(raw), done, failed,
                  name="zeus-intel-resolve")

    def _add_indicator(self) -> None:
        value = self.ioc_value.text().strip()
        if not value:
            self.notify("Indicator value is required", "warn")
            return
        self.ctx.db.add_indicator(self.ioc_type.currentText(), value,
                                  self.ioc_source.text().strip() or "operator",
                                  float(self.ioc_conf.value()))
        self.ioc_value.clear()
        self.ioc_source.clear()
        self.notify(f"Indicator recorded: {value}", "ok")
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.world.set_theme(theme)
        self.map_note.set_theme(theme)
