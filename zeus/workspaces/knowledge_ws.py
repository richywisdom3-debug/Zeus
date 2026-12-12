"""VAULT workspace: markdown knowledge base with links, tags and search."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPushButton,
    QSplitter, QVBoxLayout, QWidget,
)

from ..knowledge import Note, VaultError
from ..theme import SPACE, Theme
from ..widgets.common import MicroLabel
from ..widgets.dialogs import prompt
from ..widgets.panel import Panel
from ..widgets.terminal import EditorView, LogView
from .base import Workspace


class KnowledgeWorkspace(Workspace):
    key = "knowledge"
    label = "VAULT"

    def build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SPACE["sm"], SPACE["sm"], SPACE["sm"], SPACE["sm"])
        root.setSpacing(SPACE["sm"])

        toolbar = QHBoxLayout()
        toolbar.setSpacing(SPACE["sm"])
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search notes (title, body, tags)")
        self.search.setClearButtonEnabled(True)
        self.new_button = QPushButton("NEW NOTE")
        self.new_button.setProperty("role", "primary")
        self.rename_button = QPushButton("RENAME")
        self.rename_button.setProperty("role", "ghost")
        self.delete_button = QPushButton("DELETE")
        self.delete_button.setProperty("role", "danger")
        self.save_button = QPushButton("SAVE")
        self.save_button.setProperty("role", "primary")
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.rename_button)
        toolbar.addWidget(self.delete_button)
        toolbar.addWidget(self.new_button)
        toolbar.addWidget(self.save_button)
        root.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setHandleWidth(6)
        splitter.setChildrenCollapsible(False)

        notes_panel = Panel("Notes", self.theme, caption="vault")
        self.notes = QListWidget(notes_panel.body)
        self.notes.currentItemChanged.connect(self._note_changed)
        notes_panel.add(self.notes, 1)
        self.stats_label = MicroLabel("0 notes")
        notes_panel.add(self.stats_label)
        splitter.addWidget(notes_panel)

        editor_panel = Panel("Editor", self.theme, caption="markdown")
        self.title_label = QLabel("No note selected")
        self.title_label.setStyleSheet(
            f"color: {self.theme.palette.text}; font-family:"
            f" '{self.theme.typography.sans}'; font-size:"
            f" {self.theme.typography.title_size}pt; font-weight: 700;")
        editor_panel.add(self.title_label)
        self.editor = EditorView(self.theme, placeholder="Write in markdown. "
                                                        "Link with [[Note Title]].")
        editor_panel.add(self.editor, 1)
        self.dirty_label = QLabel("")
        self.dirty_label.setStyleSheet(
            f"color: {self.theme.palette.amber}; font-size:"
            f" {self.theme.typography.micro_size}pt;")
        editor_panel.add(self.dirty_label)
        splitter.addWidget(editor_panel)

        side_panel = Panel("Links", self.theme, caption="backlinks · tags")
        self.links = LogView(self.theme, max_blocks=400, wrap=True, timestamp=False,
                             read_only=True)
        side_panel.add(self.links, 1)
        splitter.addWidget(side_panel)
        splitter.setSizes([260, 640, 320])
        root.addWidget(splitter, 1)

        self._current: Note | None = None
        self._notes: list[Note] = []
        self.search.textChanged.connect(self.refresh)
        self.new_button.clicked.connect(self._new)
        self.rename_button.clicked.connect(self._rename)
        self.delete_button.clicked.connect(self._delete)
        self.save_button.clicked.connect(self._save)
        self.editor.textChanged.connect(
            lambda: self.dirty_label.setText("unsaved changes")
            if self._current else None)

    # ---- data ----
    def refresh(self) -> None:
        vault = self.ctx.vault
        query = self.search.text().strip()
        selected_path = self._current.path if self._current else ""
        self._notes = vault.list_notes()
        if query:
            hits = vault.search(query)
            allowed = {hit["path"] for hit in hits}
            self._notes = [note for note in self._notes if note.path in allowed]
        self.notes.blockSignals(True)
        self.notes.clear()
        restore_row = 0
        for row, note in enumerate(self._notes):
            item = QListWidgetItem(note.title)
            item.setToolTip(f"{note.path}\n{note.words} words · {len(note.links)} links")
            item.setData(Qt.ItemDataRole.UserRole, note.path)
            self.notes.addItem(item)
            if note.path == selected_path:
                restore_row = row
        self.notes.blockSignals(False)
        stats = vault.stats()
        self.stats_label.setText(
            f"{stats['notes']} NOTES · {stats['words']} WORDS · "
            f"{stats['links']} LINKS · {stats['unresolved']} UNRESOLVED")
        if self._notes:
            self.notes.setCurrentRow(min(restore_row, len(self._notes) - 1))
        else:
            self._current = None
            self.title_label.setText("Vault is empty")
            self.editor.setPlainText("")

    def _note_changed(self, current: QListWidgetItem | None, _previous=None) -> None:
        if current is None:
            return
        path = current.data(Qt.ItemDataRole.UserRole)
        try:
            note = self.ctx.vault.read(path)
        except VaultError as exc:
            self.notify(str(exc), "danger")
            return
        self._current = note
        self.title_label.setText(note.title)
        self.editor.blockSignals(True)
        self.editor.setPlainText(note.body)
        self.editor.blockSignals(False)
        self.dirty_label.setText(f"{note.words} words · modified {note.mtime:.0f}")
        self._load_links(note)

    def _load_links(self, note: Note) -> None:
        self.links.clear_log()
        self.links.append_line(f"PATH  {note.path}", "dim", timestamp=False)
        self.links.append_line(f"HASH  {note.digest[:16]}", "dim", timestamp=False)
        if note.links:
            self.links.append_line("", "dim", timestamp=False)
            self.links.append_line("LINKS", "accent", timestamp=False)
            for link in note.links:
                exists = any(n.title.lower() == link.lower()
                             for n in self.ctx.vault.list_notes())
                self.links.append_line(f"  → {link}{'' if exists else '  (missing)'}",
                                       "text" if exists else "warn", timestamp=False)
        backlinks = self.ctx.vault.backlinks(note.title)
        if backlinks:
            self.links.append_line("", "dim", timestamp=False)
            self.links.append_line("BACKLINKS", "accent", timestamp=False)
            for path in backlinks:
                self.links.append_line(f"  ← {path}", "text", timestamp=False)
        if note.tags:
            self.links.append_line("", "dim", timestamp=False)
            self.links.append_line("TAGS", "accent", timestamp=False)
            self.links.append_line("  " + "  ".join(f"#{tag}" for tag in note.tags),
                                   "primary", timestamp=False)

    # ---- actions ----
    def _new(self) -> None:
        title = prompt(self, self.theme, "New note", "Title",
                       placeholder="e.g. SMB enumeration playbook")
        if not title:
            return
        try:
            note = self.ctx.vault.create(title)
        except VaultError as exc:
            self.notify(str(exc), "danger")
            return
        self.notify(f"Created {note.title}", "ok")
        self.refresh()
        for row in range(self.notes.count()):
            if self.notes.item(row).data(Qt.ItemDataRole.UserRole) == note.path:
                self.notes.setCurrentRow(row)
                break

    def _save(self) -> None:
        if not self._current:
            self.notify("No note selected", "warn")
            return
        try:
            note = self.ctx.vault.write(self._current.path,
                                        self.editor.toPlainText(),
                                        expected_digest=self._current.digest)
        except VaultError as exc:
            self.notify(str(exc), "danger")
            return
        self._current = note
        self.dirty_label.setText("saved")
        self.notify(f"Saved {note.title}", "ok")
        self._load_links(note)
        self.refresh()

    def _rename(self) -> None:
        if not self._current:
            return
        title = prompt(self, self.theme, "Rename note", "New title",
                       initial=self._current.title)
        if not title or title == self._current.title:
            return
        try:
            note = self.ctx.vault.rename(self._current.path, title)
        except VaultError as exc:
            self.notify(str(exc), "danger")
            return
        self._current = note
        self.notify(f"Renamed to {note.title}", "ok")
        self.refresh()

    def _delete(self) -> None:
        if not self._current:
            return
        title = self._current.title
        if not self.confirm("Delete note",
                            f"Move “{title}” to the vault trash? Links to it will be "
                            "replaced with plain text.",
                            "DELETE", tone="danger"):
            return
        try:
            self.ctx.vault.delete(self._current.path)
        except VaultError as exc:
            self.notify(str(exc), "danger")
            return
        self._current = None
        self.notify(f"Deleted {title}", "warn")
        self.refresh()

    def set_theme(self, theme: Theme) -> None:
        super().set_theme(theme)
        for panel in self.findChildren(Panel):
            panel.set_theme(theme)
        self.editor.set_theme(theme)
        self.links.set_theme(theme)
