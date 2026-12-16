"""Allowlisted desktop application launcher.

Tier A of the execution model: a fixed table of app names mapped to known
binaries and argv. Nothing the operator types is ever interpreted as a command,
an argument or a path - an unknown name is refused, not guessed. Launching is
audited like any other action, and no host/scope/approval applies because
starting a local program reaches no network target.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Iterable


class LauncherError(RuntimeError):
    """The app is unknown, or not installed on this machine."""


def _win(*parts: str) -> str:
    root = os.environ.get("ProgramFiles", r"C:\Program Files")
    return os.path.join(root, *parts)


def _win86(*parts: str) -> str:
    root = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    return os.path.join(root, *parts)


# name -> ([[candidates]], argv tail). Candidates are tried in order; the first
# one that exists wins. No entry accepts extra user arguments.
APPS: dict[str, dict[str, Any]] = {
    "vlc": {
        "label": "VLC media player",
        "candidates": ["vlc", _win("VideoLAN", "VLC", "vlc.exe"),
                       _win86("VideoLAN", "VLC", "vlc.exe")],
        "args": [],
    },
    "browser": {
        "label": "Web browser",
        "candidates": ["firefox", "google-chrome", "chromium", "msedge",
                       _win("Google", "Chrome", "Application", "chrome.exe"),
                       _win("Mozilla Firefox", "firefox.exe"),
                       _win86("Microsoft", "Edge", "Application", "msedge.exe")],
        "args": [],
    },
    "terminal": {
        "label": "Terminal",
        "candidates": ["x-terminal-emulator", "gnome-terminal", "konsole", "xterm",
                       "wt", "cmd"],
        "args": [],
    },
    "files": {
        "label": "File manager",
        "candidates": ["thunar", "nautilus", "dolphin", "explorer"],
        "args": [],
    },
    "editor": {
        "label": "Text editor",
        "candidates": ["gedit", "kate", "mousepad", "notepad"],
        "args": [],
    },
    "calculator": {
        "label": "Calculator",
        "candidates": ["gnome-calculator", "kcalc", "calc"],
        "args": [],
    },
    "screenshot": {
        "label": "Screenshot tool",
        "candidates": ["flameshot", "gnome-screenshot", "spectacle",
                       "snippingtool"],
        "args": [],
    },
}


def resolve(name: str) -> str:
    """Absolute path of the first installed candidate, or ``""``."""
    entry = APPS.get(str(name or "").strip().lower())
    if entry is None:
        raise LauncherError(f"unknown application {name!r}; known: {', '.join(sorted(APPS))}")
    for candidate in entry["candidates"]:
        if os.path.isabs(candidate):
            if os.path.exists(candidate):
                return candidate
        else:
            found = shutil.which(candidate)
            if found:
                return found
    return ""


def catalogue() -> list[dict[str, Any]]:
    """Every allowlisted app and whether it is installed here."""
    items = []
    for name, entry in sorted(APPS.items()):
        try:
            path = resolve(name)
        except LauncherError:
            path = ""
        items.append({"app": name, "label": entry["label"],
                      "available": bool(path), "path": path})
    return items


def _spawn(argv: list[str]) -> int:
    """Start the process detached; separated so tests can assert the argv."""
    kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL,
                              "stdout": subprocess.DEVNULL,
                              "stderr": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(argv, **kwargs).pid


class Launcher:
    """Launch allowlisted apps, audited against the engagement database."""

    def __init__(self, db=None, project_id: str = ""):
        self.db = db
        self.project_id = project_id

    def _audit(self, action: str, detail: dict[str, Any]) -> None:
        if self.db is None:
            return
        try:
            self.db.audit("operator", action, {**detail, "project_id": self.project_id})
        except Exception:
            pass

    def list(self) -> list[dict[str, Any]]:
        return catalogue()

    def open(self, app: str) -> dict[str, Any]:
        name = str(app or "").strip().lower()
        path = resolve(name)          # raises for an unknown name
        if not path:
            raise LauncherError(f"{name} is not installed on this machine")
        argv: Iterable[str] = [path, *APPS[name]["args"]]
        try:
            pid = _spawn(list(argv))
        except OSError as exc:
            self._audit("desktop.launch", {"app": name, "ok": False, "error": str(exc)})
            raise LauncherError(f"could not start {name}: {exc}") from None
        self._audit("desktop.launch",
                    {"app": name, "argv": list(argv), "pid": pid, "ok": True,
                     "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        return {"app": name, "label": APPS[name]["label"], "argv": list(argv), "pid": pid}
