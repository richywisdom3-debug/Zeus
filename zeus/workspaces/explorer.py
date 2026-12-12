"""EXPLORER workspace: read-only structural analysis of source files."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QDir, QModelIndex, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileSystemModel, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QSplitter, QTableWidget, QTableWidgetItem, QTreeView,
    QVBoxLayout,
)

from ..constants import app_root
from ..function_explorer import Analysis, analyse, call_edges, export, find_references
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.tasks import run_async
from ..widgets.terminal import LineNumberedView
from .base import Workspace


class ExplorerWorkspace(Workspace):
    key = "explorer"
    label = "EXPLORER"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        toolbar = QHBoxLayout()
        toolbar.setSpacing(SPACE["sm"])
        self.path_label = QLabel(str(app_root()))
        self.path_label.setStyleSheet(
            f"color: {self.theme.palette.text_dim}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Find references to a symbol in this file")
        self.format = QComboBox()
        self.format.addItems(["json", "md", "csv"])
        self.export_button = QPushButton("EXPORT")
        self.export_button.setProperty("role", "ghost")
        toolbar.addWidget(self.path_label, 1)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.format)
        toolbar.addWidget(self.export_button)
        root.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        tree_panel = Panel("Sources", self.theme, caption="python only")
        self.model = QFileSystemModel(self)
        self.model.setFilter(QDir.Filter.Files | QDir.Filter.NoDotAndDotDot
                             | QDir.Filter.AllDirs)
        self.model.setNameFilters(["*.py"])
        self.model.setNameFilterDisables(False)
        self.model.setRootPath(str(app_root()))
        self.tree = QTreeView(tree_panel.body)
        self.tree.setModel(self.model)
        self.tree.setRootIndex(self.model.index(str(app_root())))
        for column in range(1, 4):
            self.tree.hideColumn(column)
        self.tree.setHeaderHidden(True)
        self.tree.setIndentation(12)
        self.tree.doubleClicked.connect(self._open_index)
        tree_panel.add(self.tree, 1)
        splitter.addWidget(tree_panel)

        body = QSplitter(Qt.Orientation.Vertical, self)
        body.setHandleWidth(6)
        body.setChildrenCollapsible(False)

        symbols_panel = Panel("Symbols", self.theme, caption="parsed")
        self.summary = QLabel("Select a file to analyse.")
        self.summary.setStyleSheet(
            f"color: {self.theme.palette.muted}; font-family:"
            f" '{self.theme.typography.mono}'; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        symbols_panel.add(self.summary)
        self.table = QTableWidget(0, 5, symbols_panel.body)
        self.table.setHorizontalHeaderLabels(["LINE", "KIND", "SYMBOL", "COMPLEXITY",
                                              "SIGNATURE"])
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setDefaultSectionSize(21)
        self.table.setColumnWidth(0, 52)
        self.table.setColumnWidth(1, 78)
        self.table.setColumnWidth(2, 220)
        self.table.setColumnWidth(3, 82)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(self._symbol_selected)
        symbols_panel.add(self.table, 1)
        body.addWidget(symbols_panel)

        source_panel = Panel("Source", self.theme, caption="read-only")
        self.source = LineNumberedView(self.theme, source_panel.body)
        source_panel.add(self.source, 1)
        body.addWidget(source_panel)
        body.setSizes([280, 380])
        splitter.addWidget(body)

        refs_panel = Panel("References", self.theme, caption="symbol usage")
        self.refs = QTableWidget(0, 3, refs_panel.body)
        self.refs.setHorizontalHeaderLabels(["FILE", "LINE", "TEXT"])
        self.refs.verticalHeader().setVisible(False)
        self.refs.setShowGrid(False)
        self.refs.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.refs.verticalHeader().setDefaultSectionSize(21)
        self.refs.setColumnWidth(0, 160)
        self.refs.setColumnWidth(1, 52)
        self.refs.horizontalHeader().setStretchLastSection(True)
        refs_panel.add(self.refs, 1)
        self.ref_count = MicroLabel("0 references")
        refs_panel.add(self.ref_count)
        splitter.addWidget(refs_panel)
        splitter.setSizes([260, 700, 300])
        root.addWidget(splitter, 1)

        self._analysis: Analysis | None = None
        self.export_button.clicked.connect(self._export)
        self.search.returnPressed.connect(self._find_references)
        self.tree.clicked.connect(self._open_index)

    # ---- analysis ----
    def _open_index(self, index: QModelIndex) -> None:
        path = self.model.filePath(index)
        if not path or Path(path).is_dir():
            return
        self.path_label.setText(path)
        self.summary.setText("Analysing…")
        run_async(self, lambda: analyse(path), self._analysed,
                  lambda message: self.summary.setText(f"Analysis failed: {message}"),
                  name="zeus-analyse")

    def _analysed(self, analysis: Analysis) -> None:
        self._analysis = analysis
        if not analysis.ok:
            self.summary.setText(f"Parse error: {analysis.error}")
            self.source.set_source(analysis.source)
            self.table.setRowCount(0)
            return
        self.summary.setText(
            f"{Path(analysis.path).name} · {analysis.lines} lines · "
            f"{analysis.classes} classes · {analysis.functions} functions · "
            f"peak complexity {analysis.max_complexity} · {analysis.elapsed_ms:.0f} ms")
        self.table.setRowCount(len(analysis.symbols))
        for row, symbol in enumerate(analysis.symbols):
            label = f"{symbol.parent}.{symbol.name}" if symbol.parent else symbol.name
            cells = [
                str(symbol.line), symbol.kind, label, str(symbol.complexity),
                symbol.signature or symbol.name,
            ]
            for column, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if column == 3:
                    complexity = symbol.complexity
                    colour = (self.theme.palette.danger if complexity >= 18
                              else self.theme.palette.amber if complexity >= 10
                              else self.theme.palette.text_dim)
                    item.setForeground(QColor(colour))
                self.table.setItem(row, column, item)
        self.source.set_source(analysis.source)
        self._edges = call_edges(analysis)
        self.refs.setRowCount(0)
        self.ref_count.setText(f"{len(self._edges)} internal call edges")

    def _symbol_selected(self) -> None:
        if not self._analysis:
            return
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return
        symbol = self._analysis.symbols[rows[0].row()]
        self.source.set_source(self._analysis.source,
                               (symbol.line, symbol.end_line))
        self.refs.setRowCount(0)
        self.ref_count.setText(f"searching references to {symbol.name}…")

        def done(hits) -> None:
            self.refs.setRowCount(len(hits))
            for row, hit in enumerate(hits[:200]):
                self.refs.setItem(row, 0, QTableWidgetItem(Path(hit["file"]).name))
                self.refs.setItem(row, 1, QTableWidgetItem(str(hit["line"])))
                self.refs.setItem(row, 2, QTableWidgetItem(hit["text"][:120]))
            self.ref_count.setText(f"{len(hits)} references to {symbol.name}")

        run_async(self, lambda: find_references(app_root(), symbol.name), done,
                  lambda message: self.ref_count.setText(f"reference scan failed: {message}"),
                  name="zeus-refs")

    def _find_references(self) -> None:
        symbol = self.search.text().strip()
        if not symbol:
            return
        self.ref_count.setText(f"searching {symbol}…")

        def done(hits) -> None:
            self.refs.setRowCount(len(hits))
            for row, hit in enumerate(hits[:200]):
                self.refs.setItem(row, 0, QTableWidgetItem(Path(hit["file"]).name))
                self.refs.setItem(row, 1, QTableWidgetItem(str(hit["line"])))
                self.refs.setItem(row, 2, QTableWidgetItem(hit["text"][:120]))
            self.ref_count.setText(f"{len(hits)} references to {symbol}")

        run_async(self, lambda: find_references(app_root(), symbol), done,
                  lambda message: self.ref_count.setText(f"search failed: {message}"),
                  name="zeus-refs")

    def _export(self) -> None:
        if not self._analysis:
            self.notify("Analyse a file first", "warn")
            return
        fmt = self.format.currentText()
        try:
            body = export(self._analysis, fmt)
        except Exception as exc:
            self.notify(f"Export failed: {exc}", "danger")
            return
        from ..constants import data_dir
        target = Path(data_dir()) / "exports"
        target.mkdir(parents=True, exist_ok=True)
        path = target / f"{Path(self._analysis.path).stem}-analysis.{fmt}"
        path.write_text(body, encoding="utf-8")
        self.notify(f"Exported to {path}", "ok")

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.source.set_theme(theme)
