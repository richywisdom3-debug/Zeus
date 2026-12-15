"""Engagement switcher: select, create or rename a project."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPushButton,
    QWidget,
)

from ..theme import Theme
from .dialogs import _Framed, ask


class ProjectDialog(_Framed):
    def __init__(self, ctx, theme: Theme, parent: QWidget | None = None):
        super().__init__(theme, "Engagements", parent)
        self.ctx = ctx
        self.chosen: str | None = None
        self.setMinimumSize(520, 460)

        self.list = QListWidget(self)
        self.list.itemDoubleClicked.connect(lambda _i: self._open())
        self.outer.addWidget(self.list, 1)

        self.name = QLineEdit(self)
        self.name.setPlaceholderText("New engagement name")
        create_row = QHBoxLayout()
        create_row.setSpacing(8)
        create_row.addWidget(self.name, 1)
        create = QPushButton("CREATE")
        create.setProperty("role", "primary")
        create_row.addWidget(create)
        self.outer.addLayout(create_row)

        footer = QHBoxLayout()
        footer.addStretch(1)
        rename = QPushButton("RENAME")
        rename.setProperty("role", "ghost")
        cancel = QPushButton("CANCEL")
        cancel.setProperty("role", "ghost")
        open_button = QPushButton("OPEN")
        open_button.setProperty("role", "primary")
        footer.addWidget(rename)
        footer.addWidget(cancel)
        footer.addWidget(open_button)
        self.outer.addLayout(footer)

        self.note = QLabel("")
        self.note.setWordWrap(True)
        self.note.setStyleSheet(
            f"color: {theme.palette.muted}; font-size:"
            f" {theme.typography.micro_size}pt;")
        self.outer.addWidget(self.note)

        create.clicked.connect(self._create)
        rename.clicked.connect(self._rename)
        open_button.clicked.connect(self._open)
        cancel.clicked.connect(self.reject)
        self.name.returnPressed.connect(self._create)
        self._load()

    def _load(self) -> None:
        self.list.clear()
        for project in self.ctx.projects():
            scope = project.get("scope_mode", "allowlist")
            allow = len(project.get("allow", []))
            item = QListWidgetItem(
                f"{project.get('name', 'engagement')}   ·   {scope}   ·   "
                f"{allow} in scope")
            item.setData(Qt.ItemDataRole.UserRole, project["id"])
            self.list.addItem(item)
            if project["id"] == self.ctx.project_id:
                self.list.setCurrentItem(item)
        self.note.setText(
            "Each engagement keeps its own scope, findings, operations and reports. "
            "The audit log is global and append-only.")

    def _create(self) -> None:
        name = self.name.text().strip()
        if not name:
            self.note.setText("A name is required.")
            return
        project = self.ctx.db.create_project(name)
        self.name.clear()
        self.ctx.db.audit("operator", "project.created", {"id": project["id"],
                                                         "name": name})
        self._load()
        self.note.setText(f"Created {name}.")
        self.chosen = project["id"]

    def _rename(self) -> None:
        item = self.list.currentItem()
        if item is None:
            return
        project_id = item.data(Qt.ItemDataRole.UserRole)
        if project_id != self.ctx.project_id:
            self.note.setText("Switch to the engagement before renaming it.")
            return
        new_name = self.name.text().strip()
        if not new_name:
            self.note.setText("Type the new name in the field, then press RENAME.")
            return
        if not ask(self, self._theme, "Rename engagement",
                   f"Rename this engagement to “{new_name}”?", "RENAME", tone="warn"):
            return
        self.ctx.rename_project(new_name)
        self.name.clear()
        self._load()
        self.note.setText("Renamed.")

    def _open(self) -> None:
        item = self.list.currentItem()
        if item is None:
            return
        self.chosen = item.data(Qt.ItemDataRole.UserRole)
        self.accept()
