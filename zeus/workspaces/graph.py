"""GRAPH workspace: interactive attack-path graph backed by SQLite."""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QGraphicsItem,
    QGraphicsScene, QGraphicsView, QHBoxLayout, QLineEdit, QPlainTextEdit,
    QPushButton, QSplitter, QVBoxLayout,
)

from ..constants import EDGE_TYPES, NODE_TYPES
from ..graph_model import CONFIDENCE, GraphError, GraphModel
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.panel import Panel
from ..widgets.terminal import LogView
from .base import Workspace

NODE_COLOURS = {
    "START": "primary", "GOAL": "primary_bright", "INTENT": "info",
    "FACT": "text_dim", "VULNERABILITY": "danger", "HINT": "amber",
    "DIGEST": "secondary",
}


class NodeItem(QGraphicsItem):
    WIDTH = 158
    HEIGHT = 54

    def __init__(self, node: dict, theme: Theme, workspace: "GraphWorkspace"):
        super().__init__()
        self.node = node
        self._theme = theme
        self._workspace = workspace
        self._selected = False
        self.setFlags(QGraphicsItem.GraphicsItemFlag.ItemIsMovable
                      | QGraphicsItem.GraphicsItemFlag.ItemIsSelectable
                      | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges)
        self.setPos(float(node.get("x") or 0), float(node.get("y") or 0))
        self.setZValue(2)

    def boundingRect(self) -> QRectF:  # noqa: N802
        return QRectF(-4, -4, self.WIDTH + 8, self.HEIGHT + 8)

    def set_theme(self, theme: Theme) -> None:
        self._theme = theme
        self.update()

    def paint(self, painter: QPainter, option, widget=None) -> None:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p = self._theme.palette
        rect = QRectF(0, 0, self.WIDTH, self.HEIGHT)
        accent = getattr(p, NODE_COLOURS.get(self.node.get("type", "FACT"), "primary"))
        path = QPainterPath()
        chamfer = 8
        path.moveTo(rect.left(), rect.top())
        path.lineTo(rect.right() - chamfer, rect.top())
        path.lineTo(rect.right(), rect.top() + chamfer)
        path.lineTo(rect.right(), rect.bottom() - chamfer)
        path.lineTo(rect.right() - chamfer, rect.bottom())
        path.lineTo(rect.left(), rect.bottom())
        path.closeSubpath()
        painter.fillPath(path, QColor(p.panel_alt))
        selected = self.isSelected() or self._selected
        painter.setPen(QPen(QColor(accent if selected else p.border), 1.4 if selected else 1))
        painter.drawPath(path)
        painter.fillRect(QRectF(rect.left(), rect.top(), 3, rect.height()), QColor(accent))

        painter.setFont(self._theme.typography.font("micro", bold=True, spacing=0.8))
        painter.setPen(QColor(accent))
        painter.drawText(QRectF(10, 6, self.WIDTH - 16, 12),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self.node.get("type", ""))
        painter.setFont(self._theme.typography.font("body", bold=True))
        painter.setPen(QColor(p.text))
        title = str(self.node.get("title", ""))
        if len(title) > 24:
            title = title[:23] + "…"
        painter.drawText(QRectF(10, 19, self.WIDTH - 18, 18),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, title)
        painter.setFont(self._theme.typography.font("mono"))
        painter.setPen(QColor(p.muted))
        painter.drawText(QRectF(10, 36, self.WIDTH - 18, 12),
                         Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                         self.node.get("confidence", ""))

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            self._workspace.node_moved(self)
        return super().itemChange(change, value)


class GraphScene(QGraphicsScene):
    def __init__(self, theme: Theme, parent=None):
        super().__init__(parent)
        self._theme = theme
        self.setBackgroundBrush(QColor(theme.palette.terminal_bg))

    def drawBackground(self, painter: QPainter, rect: QRectF) -> None:
        painter.fillRect(rect, QColor(self._theme.palette.terminal_bg))
        grid = QColor(self._theme.palette.grid)
        grid.setAlpha(90)
        painter.setPen(QPen(grid, 1))
        step = 28
        left = int(rect.left()) - (int(rect.left()) % step)
        top = int(rect.top()) - (int(rect.top()) % step)
        x = left
        while x < rect.right():
            painter.drawLine(QPointF(x, rect.top()), QPointF(x, rect.bottom()))
            x += step
        y = top
        while y < rect.bottom():
            painter.drawLine(QPointF(rect.left(), y), QPointF(rect.right(), y))
            y += step


class NodeDialog(QDialog):
    def __init__(self, theme: Theme, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add node")
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.type = QComboBox()
        self.type.addItems(list(NODE_TYPES))
        self.type.setCurrentText("FACT")
        self.title = QLineEdit()
        self.confidence = QComboBox()
        self.confidence.addItems(list(CONFIDENCE))
        self.description = QPlainTextEdit()
        self.description.setFixedHeight(90)
        self.source = QLineEdit()
        form.addRow(MicroLabel("Type"), self.type)
        form.addRow(MicroLabel("Title"), self.title)
        form.addRow(MicroLabel("Confidence"), self.confidence)
        form.addRow(MicroLabel("Description"), self.description)
        form.addRow(MicroLabel("Source"), self.source)
        layout.addLayout(form)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                               | QDialogButtonBox.StandardButton.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        layout.addWidget(box)


class GraphWorkspace(Workspace):
    key = "graph"
    label = "GRAPH"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])
        self.model = GraphModel(self.ctx.db, self.ctx.project_id)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(SPACE["sm"])
        self.add_node_button = QPushButton("ADD NODE")
        self.add_node_button.setProperty("role", "primary")
        self.add_edge_button = QPushButton("ADD EDGE")
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["LAYERED LAYOUT", "SPRING LAYOUT"])
        self.apply_layout = QPushButton("APPLY")
        self.apply_layout.setProperty("role", "ghost")
        self.validate_button = QPushButton("VALIDATE")
        self.validate_button.setProperty("role", "ghost")
        self.export_combo = QComboBox()
        self.export_combo.addItems(["DOT", "MERMAID", "JSON"])
        self.export_button = QPushButton("EXPORT")
        self.export_button.setProperty("role", "ghost")
        self.delete_button = QPushButton("DELETE SELECTED")
        self.delete_button.setProperty("role", "danger")
        for widget in (self.add_node_button, self.add_edge_button, self.layout_combo,
                       self.apply_layout, self.validate_button, self.export_combo,
                       self.export_button):
            toolbar.addWidget(widget)
        toolbar.addStretch(1)
        toolbar.addWidget(self.delete_button)
        root.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)

        view_panel = Panel("Attack path", self.theme, caption="drag to arrange")
        self.scene = GraphScene(self.theme, view_panel.body)
        self.scene.selectionChanged.connect(self._selection_changed)
        self.view = QGraphicsView(self.scene, view_panel.body)
        self.view.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.view.setDragMode(QGraphicsView.DragMode.RubberBandDrag)
        self.view.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        view_panel.add(self.view, 1)
        splitter.addWidget(view_panel)

        side = Panel("Inspector", self.theme, caption="integrity")
        self.inspector = LogView(self.theme, max_blocks=500, wrap=True,
                                 timestamp=False, read_only=True)
        side.add(self.inspector, 1)
        self.paths_label = MicroLabel("0 paths to goal")
        side.add(self.paths_label)
        splitter.addWidget(side)
        splitter.setSizes([820, 320])
        root.addWidget(splitter, 1)

        self._items: dict[str, NodeItem] = {}
        self.add_node_button.clicked.connect(self._add_node)
        self.add_edge_button.clicked.connect(self._add_edge)
        self.apply_layout.clicked.connect(self._apply_layout)
        self.validate_button.clicked.connect(self._validate)
        self.export_button.clicked.connect(self._export)
        self.delete_button.clicked.connect(self._delete_selected)
        self.ctx.project_changed.connect(self._project_changed)

    # ---- rendering ----
    def refresh(self) -> None:
        self.scene.clear()
        self._items.clear()
        nodes = self.model.nodes()
        edges = self.model.edges()
        palette = self.theme.palette
        for edge in edges:
            source = next((n for n in nodes if n["id"] == edge["source"]), None)
            target = next((n for n in nodes if n["id"] == edge["target"]), None)
            if not source or not target:
                continue
            start = QPointF(float(source.get("x") or 0) + NodeItem.WIDTH / 2,
                            float(source.get("y") or 0) + NodeItem.HEIGHT / 2)
            end = QPointF(float(target.get("x") or 0) + NodeItem.WIDTH / 2,
                          float(target.get("y") or 0) + NodeItem.HEIGHT / 2)
            path = QPainterPath(start)
            path.lineTo(end)
            item = self.scene.addPath(path, QPen(QColor(palette.border), 1.2))
            item.setZValue(1)
            arrow = QPolygonF([QPointF(0, 0), QPointF(-9, 3.5), QPointF(-9, -3.5)])
            arrow_item = self.scene.addPolygon(arrow, QPen(QColor(palette.border), 1))
            angle = path.angleAtPercent(0.99) if path.length() else 0
            arrow_item.setPos(end)
            arrow_item.setRotation(-path.angleAtPercent(0.995))
            arrow_item.setZValue(1)
        for node in nodes:
            item = NodeItem(node, self.theme, self)
            self.scene.addItem(item)
            self._items[node["id"]] = item
        if nodes:
            rect = self.scene.itemsBoundingRect()
            self.scene.setSceneRect(rect.adjusted(-60, -60, 60, 60))
        self._report()

    def node_moved(self, item: NodeItem) -> None:
        position = item.pos()
        if not getattr(item, "_persisting", False):
            item._persisting = True
            try:
                self.model.update_node(item.node["id"], x=round(position.x(), 1),
                                       y=round(position.y(), 1))
            except Exception:
                pass
            item._persisting = False

    # ---- inspector ----
    def _report(self) -> None:
        stats = {
            "nodes": len(self.model.nodes()),
            "edges": len(self.model.edges()),
        }
        self.inspector.clear_log()
        self.inspector.append_line(f"NODES {stats['nodes']}   EDGES {stats['edges']}",
                                   "dim", timestamp=False)
        problems = self.model.validate()
        cycles = self.model.cycles()
        paths = self.model.paths_to_goal()
        self.paths_label.setText(f"{len(paths)} PATHS TO GOAL · {len(cycles)} CYCLES")
        if problems:
            self.inspector.append_line("", "dim", timestamp=False)
            for problem in problems:
                self.inspector.append_line(f"! {problem}", "warn", timestamp=False)
        else:
            self.inspector.append_line("integrity: no problems detected", "ok",
                                       timestamp=False)

    def _selection_changed(self) -> None:
        selected = [item for item in self.scene.selectedItems()
                    if isinstance(item, NodeItem)]
        if not selected:
            return
        node = selected[0].node
        self.inspector.clear_log()
        for key in ("type", "title", "confidence", "status", "approval_state"):
            self.inspector.append_line(f"{key.upper():<14}{node.get(key, '')}", "dim",
                                       timestamp=False)
        if node.get("description"):
            self.inspector.append_line("", "dim", timestamp=False)
            self.inspector.append_line(str(node["description"]), "text", timestamp=False)

    # ---- edits ----
    def _add_node(self) -> None:
        dialog = NodeDialog(self.theme, self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.model.add_node(dialog.type.currentText(), dialog.title.text(),
                                dialog.description.toPlainText(),
                                confidence=dialog.confidence.currentText(),
                                source=dialog.source.text())
        except GraphError as exc:
            self.notify(str(exc), "danger")
            return
        self.refresh()
        self.notify("Node added", "ok")

    def _add_edge(self) -> None:
        nodes = self.model.nodes()
        if len(nodes) < 2:
            self.notify("At least two nodes are required", "warn")
            return
        labels = {f"{node['title'][:38]} · {node['type']}": node["id"] for node in nodes}
        dialog = QDialog(self)
        dialog.setWindowTitle("Add edge")
        form = QFormLayout(dialog)
        source = QComboBox()
        target = QComboBox()
        kind = QComboBox()
        for label in labels:
            source.addItem(label)
            target.addItem(label)
        if target.count() > 1:
            target.setCurrentIndex(1)
        kind.addItems(list(EDGE_TYPES))
        form.addRow(MicroLabel("Source"), source)
        form.addRow(MicroLabel("Target"), target)
        form.addRow(MicroLabel("Relation"), kind)
        box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                               | QDialogButtonBox.StandardButton.Cancel)
        box.accepted.connect(dialog.accept)
        box.rejected.connect(dialog.reject)
        form.addRow(box)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            self.model.add_edge(labels[source.currentText()],
                                labels[target.currentText()], kind.currentText())
        except GraphError as exc:
            self.notify(str(exc), "danger")
            return
        self.refresh()

    def _delete_selected(self) -> None:
        selected = [item for item in self.scene.selectedItems()
                    if isinstance(item, NodeItem)]
        if not selected:
            self.notify("Select a node to delete", "warn")
            return
        if not self.confirm("Delete node",
                            f"Delete {len(selected)} node(s) and all connected edges?",
                            "DELETE", tone="danger"):
            return
        for item in selected:
            self.model.delete_node(item.node["id"])
        self.refresh()

    def _apply_layout(self) -> None:
        if self.layout_combo.currentText().startswith("LAYERED"):
            self.model.auto_layout()
        else:
            self.model.spring_layout()
        self.refresh()
        self.notify("Layout applied and stored", "ok")

    def _validate(self) -> None:
        problems = self.model.validate()
        if problems:
            self.notify(f"{len(problems)} integrity problems", "warn")
        else:
            self.notify("Graph integrity verified", "ok")
        self._report()

    def _export(self) -> None:
        from ..constants import data_dir
        target = Path(data_dir()) / "exports"
        target.mkdir(parents=True, exist_ok=True)
        kind = self.export_combo.currentText()
        if kind == "DOT":
            path = target / "attack-graph.dot"
            path.write_text(self.model.export_dot(), encoding="utf-8")
        elif kind == "MERMAID":
            path = target / "attack-graph.mmd"
            path.write_text(self.model.export_mermaid(), encoding="utf-8")
        else:
            path = target / "attack-graph.json"
            self.model.export_json(str(path))
        self.notify(f"Exported {path}", "ok")

    def _project_changed(self, _project: dict) -> None:
        self.model = GraphModel(self.ctx.db, self.ctx.project_id)
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.inspector.set_theme(theme)
        self.scene._theme = theme
        for item in self._items.values():
            item.set_theme(theme)
        self.scene.update()
