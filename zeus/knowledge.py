"""Markdown knowledge vault: notes, wikilinks, backlinks, tags, search.

All paths are resolved beneath the vault root; anything escaping it is refused.
Writes are atomic and carry a content hash so concurrent edits are detected
instead of silently overwritten.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

WIKILINK = re.compile(r"\[\[([^\]|#]{1,120})(?:\|([^\]]{1,120}))?\]\]")
TAG = re.compile(r"(?<![\w/])#([A-Za-z][\w/-]{1,40})")
FRONTMATTER = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)


class VaultError(RuntimeError):
    pass


@dataclass
class Note:
    path: str
    title: str
    body: str
    mtime: float
    digest: str
    tags: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    size: int = 0

    @property
    def words(self) -> int:
        return len(self.body.split())


def slugify(title: str) -> str:
    cleaned = re.sub(r"[^\w\s-]", "", title, flags=re.UNICODE).strip()
    cleaned = re.sub(r"[\s_]+", "-", cleaned)
    return cleaned.strip("-")[:80] or "untitled"


class KnowledgeVault:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._ensure_index()

    # ---- safety ----
    def _resolve(self, relative: str) -> Path:
        candidate = (self.root / relative).resolve()
        root = self.root.resolve()
        if candidate != root and root not in candidate.parents:
            raise VaultError(f"path escapes vault: {relative}")
        return candidate

    def _relative(self, path: Path) -> str:
        return path.resolve().relative_to(self.root.resolve()).as_posix()

    # ---- notes ----
    def _ensure_index(self) -> None:
        index = self.root / "index.md"
        if not index.exists():
            index.write_text(
                "# Index\n\nEntry point for this vault. Link notes with "
                "[[Note Title]].\n", encoding="utf-8")

    def list_notes(self) -> list[Note]:
        notes: list[Note] = []
        for path in sorted(self.root.rglob("*.md")):
            if any(part.startswith(".") for part in path.relative_to(self.root).parts):
                continue
            try:
                notes.append(self.read(self._relative(path)))
            except VaultError:
                continue
        notes.sort(key=lambda n: n.title.lower())
        return notes

    def read(self, relative: str) -> Note:
        path = self._resolve(relative)
        if not path.is_file():
            raise VaultError(f"note not found: {relative}")
        raw = path.read_text(encoding="utf-8", errors="replace")
        body = raw
        title = path.stem
        match = FRONTMATTER.match(raw)
        if match:
            for line in match.group(1).splitlines():
                if line.lower().startswith("title:"):
                    title = line.split(":", 1)[1].strip().strip('"') or title
            body = raw[match.end():]
        else:
            heading = re.search(r"^#\s+(.+)$", raw, re.MULTILINE)
            if heading:
                title = heading.group(1).strip()
        return Note(
            path=self._relative(path), title=title, body=body,
            mtime=path.stat().st_mtime,
            digest=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            tags=sorted(set(TAG.findall(body))),
            links=[match.group(1).strip() for match in WIKILINK.finditer(body)],
            size=len(raw.encode("utf-8")))

    def create(self, title: str, body: str = "", folder: str = "") -> Note:
        title = title.strip() or "Untitled"
        name = slugify(title) + ".md"
        target = self._resolve(f"{folder}/{name}" if folder else name)
        if target.exists():
            raise VaultError(f"note already exists: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        content = f"# {title}\n\n{body.strip()}\n"
        target.write_text(content, encoding="utf-8")
        return self.read(self._relative(target))

    def write(self, relative: str, body: str, expected_digest: str = "") -> Note:
        path = self._resolve(relative)
        if expected_digest and path.exists():
            current = hashlib.sha256(path.read_bytes()).hexdigest()
            if current != expected_digest:
                raise VaultError(
                    "note changed on disk since it was loaded; reload before saving")
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(body)
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
        return self.read(relative)

    def delete(self, relative: str, trash: bool = True) -> None:
        path = self._resolve(relative)
        if not path.exists():
            raise VaultError(f"note not found: {relative}")
        if trash:
            bin_dir = self.root / ".trash"
            bin_dir.mkdir(exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            shutil.move(str(path), str(bin_dir / f"{stamp}-{path.name}"))
        else:
            path.unlink()
        self._rewrite_links(relative, None)

    def rename(self, relative: str, new_title: str) -> Note:
        path = self._resolve(relative)
        if not path.exists():
            raise VaultError(f"note not found: {relative}")
        old_title = path.stem
        target = path.with_name(slugify(new_title) + ".md")
        if target.exists() and target != path:
            raise VaultError(f"target already exists: {target.name}")
        path.rename(target)
        self._rewrite_links(old_title, new_title)
        return self.read(self._relative(target))

    def _rewrite_links(self, old: str, new: str | None) -> None:
        pattern = re.compile(r"\[\[" + re.escape(old) + r"(\|[^\]]*)?\]\]")
        for note in self.list_notes():
            if not pattern.search(note.body):
                continue
            path = self._resolve(note.path)
            text = path.read_text(encoding="utf-8")
            if new is None:
                text = pattern.sub(lambda m: (m.group(1) or old).lstrip("|"), text)
            else:
                text = pattern.sub(
                    lambda m: f"[[{new}{m.group(1) or ''}]]", text)
            path.write_text(text, encoding="utf-8")

    # ---- graph of links ----
    def backlinks(self, title: str) -> list[str]:
        needle = title.strip().lower()
        result = []
        for note in self.list_notes():
            if any(link.lower() == needle for link in note.links) and \
                    note.title.lower() != needle:
                result.append(note.path)
        return sorted(result)

    def unresolved_links(self) -> dict[str, list[str]]:
        titles = {note.title.lower() for note in self.list_notes()}
        missing: dict[str, list[str]] = {}
        for note in self.list_notes():
            for link in note.links:
                if link.lower() not in titles:
                    missing.setdefault(link, []).append(note.path)
        return missing

    def tags(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for note in self.list_notes():
            for tag in note.tags:
                counts[tag] = counts.get(tag, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))

    # ---- search ----
    def search(self, query: str, limit: int = 200) -> list[dict]:
        query = query.strip()
        if not query:
            return []
        needle = query.lower()
        hits = []
        for note in self.list_notes():
            body = note.body
            lower = body.lower()
            count = lower.count(needle)
            if not count and needle not in note.title.lower():
                continue
            index = lower.find(needle)
            snippet = ""
            if index >= 0:
                start = max(0, index - 60)
                snippet = body[start:index + len(query) + 80].replace("\n", " ")
            hits.append({
                "path": note.path, "title": note.title, "count": count,
                "snippet": snippet.strip(), "tags": note.tags,
            })
        hits.sort(key=lambda h: (-h["count"], h["title"].lower()))
        return hits[:limit]

    def stats(self) -> dict:
        notes = self.list_notes()
        return {
            "notes": len(notes),
            "words": sum(n.words for n in notes),
            "links": sum(len(n.links) for n in notes),
            "tags": len(self.tags()),
            "unresolved": len(self.unresolved_links()),
            "root": str(self.root),
        }
