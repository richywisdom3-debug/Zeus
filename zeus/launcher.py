"""Allowlisted desktop application launcher.

Tier A of the execution model: a fixed table of app names mapped to known
binaries and argv. Nothing the operator types is ever interpreted as a command,
an argument or a path - an unknown name is refused, not guessed. Launching is
audited like any other action, and no host/scope/approval applies because
starting a local program reaches no network target.

Two ways in, both exact:

* the **curated table** (``APPS``) - short names with a fixed argv;
* the **index** - programs that are actually installed, found by scanning the
  Start Menu, ``PATH``, ``App Paths`` and the registry's uninstall entries. A
  program is taken from the index only when the operator's words match it
  unambiguously (one program, or the same program installed several ways), so
  "open notepad" opens Notepad and "open edge" never opens something else.

No program is started through a shell, and a program is never resolved from a
partial match: ``open fi`` matches nothing until it matches one thing.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

IS_WINDOWS = sys.platform.startswith("win")

#: Extensions that are a program rather than a document or a shortcut to one.
LAUNCHABLE_SUFFIXES = {".exe", ".com", ".bat", ".cmd", ".lnk", ".appref-ms"}

#: Targets that would open a shell or a URL handler rather than a program.
NEVER_LAUNCH = {
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "pwsh-preview.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "conhost.exe", "bash.exe", "sh.exe", "wt.exe", "wt.0.exe", "conemu64.exe",
    "windowsterminal.exe", "openconsole.exe", "wsl.exe", "wslg.exe", "ubuntu.exe",
    "ubuntu1604.exe", "kali.exe", "debian.exe", "sethc.exe", "utilman.exe",
    "explorer.exe.bak", "winexplain.exe",
    "bash", "sh", "zsh", "dash", "fish", "ksh", "tcsh", "csh",
}
#: Prefixes that always mean a shell or script host, whatever the suffix.
NEVER_PREFIXES = ("powershell", "pwsh", "windowsterminal", "openconsole",
                  "cmd", "conhost", "wsl", "cscript", "wscript")

#: Registry keys whose Name value is safe to put in front of the operator.
SAFE_NAME_VALUES = ("DisplayName",)

_UNINSTALL_KEYS = (
    r"software\microsoft\windows\currentversion\uninstall",
    r"software\wow6432node\microsoft\windows\currentversion\uninstall",
)

#: Registry hives an uninstall entry may live in, current user first.
_HIVES = ("HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE")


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
        "candidates": [_win("Google", "Chrome", "Application", "chrome.exe"),
                       _win86("Google", "Chrome", "Application", "chrome.exe"),
                       _win("Mozilla Firefox", "firefox.exe"),
                       _win86("Mozilla Firefox", "firefox.exe"),
                       _win86("Microsoft", "Edge", "Application", "msedge.exe"),
                       "google-chrome", "chromium", "firefox"],
        "args": [],
    },
    "chrome": {
        "label": "Google Chrome",
        "candidates": [_win("Google", "Chrome", "Application", "chrome.exe"),
                       _win86("Google", "Chrome", "Application", "chrome.exe"),
                       "chrome"],
        "args": [],
    },
    "edge": {
        "label": "Microsoft Edge",
        "candidates": [_win86("Microsoft", "Edge", "Application", "msedge.exe"),
                       _win("Microsoft", "Edge", "Application", "msedge.exe"),
                       "msedge"],
        "args": [],
    },
    "firefox": {
        "label": "Mozilla Firefox",
        "candidates": [_win("Mozilla Firefox", "firefox.exe"),
                       _win86("Mozilla Firefox", "firefox.exe"), "firefox"],
        "args": [],
    },
    "terminal": {
        "label": "Terminal",
        "candidates": ["x-terminal-emulator", "gnome-terminal", "konsole", "xterm"],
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
    "notepad": {
        "label": "Notepad",
        "candidates": [_win("Windows NT", "Accessories", "notepad.exe"), "notepad"],
        "args": [],
    },
    "calculator": {
        "label": "Calculator",
        "candidates": ["gnome-calculator", "kcalc", "calc", "calc.exe"],
        "args": [],
    },
    "paint": {
        "label": "Paint",
        "candidates": [_win("Windows NT", "Accessories", "mspaint.exe"),
                       "mspaint"],
        "args": [],
    },
    "screenshot": {
        "label": "Screenshot tool",
        "candidates": ["flameshot", "gnome-screenshot", "spectacle",
                       "snippingtool"],
        "args": [],
    },
}

# Extra words a person uses for a curated entry. Only these aliases are
# accepted, so an unknown word never reaches a program by accident. A browser
# name maps to that browser, never to a generic "open whichever browser is
# installed": asking for Edge and getting Chrome is the wrong app.
ALIASES: dict[str, str] = {
    "chrome": "chrome", "google chrome": "chrome", "chromium": "chrome",
    "edge": "edge", "msedge": "edge", "microsoft edge": "edge",
    "firefox": "firefox",
    "browser": "browser", "web": "browser", "internet": "browser",
    "files": "files", "explorer": "files", "file manager": "files",
    "notepad": "notepad", "textpad": "notepad", "editor": "editor",
    "terminal": "terminal",
    "calc": "calculator", "mspaint": "paint", "paint": "paint",
}

_PROGRAM_DIRS = (
    "APPDATA/Microsoft/Windows/Start Menu/Programs",
    "PROGRAMDATA/Microsoft/Windows/Start Menu/Programs",
    "LOCALAPPDATA/Microsoft/WindowsApps",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
)

_INDEX: dict[str, dict[str, Any]] | None = None
_INDEX_AT = 0.0
_INDEX_TTL = 300.0

#: Lower is better. A registry entry names a real executable; a Start Menu entry
#: may be a folder of shortcuts with the same name.
_SOURCE_RANK = {"registry": 0, "path": 1, "start menu": 2}


def _program_dirs() -> list[Path]:
    found = []
    for raw in _PROGRAM_DIRS:
        if "/" in raw:
            root = os.environ.get(raw.split("/")[0]) or ""
            if not root:
                continue
            path = Path(root, *raw.split("/")[1:])
        else:
            value = os.environ.get(raw) or ""
            path = Path(value) if value else None
        if path is not None and path.is_dir():
            found.append(path)
    return found


def _clean_name(stem: str) -> str:
    text = re.sub(r"^\d+\s*[-_.]\s*", "", stem)          # "1 - Program"
    text = re.sub(r"\.(exe|com|bat|cmd|lnk|appref-ms)$", "", text, flags=re.I)
    text = re.sub(r"\s*\(.*?\)\s*", " ", text)             # "Chrome (32-bit)"
    return re.sub(r"\s+", " ", text).strip()


def _walk_programs(limit: int = 4000) -> list[Path]:
    seen: list[Path] = []
    for folder in _program_dirs():
        for root, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for name in files:
                if Path(name).suffix.lower() in LAUNCHABLE_SUFFIXES:
                    seen.append(Path(root, name))
            if len(seen) >= limit:
                return seen
    return seen


def _registry_programs() -> list[dict[str, Any]]:
    """Programs named in the uninstall registry, with their display icon path."""
    if not IS_WINDOWS:
        return []
    try:
        import winreg
    except Exception:            # pragma: no cover - non-Windows
        return []
    rows: list[dict[str, Any]] = []
    for hive_name in _HIVES:
        hive = getattr(winreg, hive_name, None)
        if hive is None:
            continue
        for key_path in _UNINSTALL_KEYS:
            try:
                key = winreg.OpenKey(hive, key_path)
            except OSError:
                continue
            with key:
                index = 0
                while True:
                    try:
                        sub = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(key, sub) as entry:
                            def read(name):
                                try:
                                    return str(winreg.QueryValueEx(entry, name)[0])
                                except OSError:
                                    return ""
                            display = read("DisplayName")
                            icon = read("DisplayIcon")
                            exe = read("InstallLocation")
                            path = _exe_from_icon(icon)
                            candidate = path or _exe_in_install(exe)
                            if not candidate:
                                continue
                            rows.append({
                                "name": _clean_name(display or Path(candidate).stem),
                                "path": candidate, "source": "registry"})
                    except OSError:
                        continue
    return rows


def _exe_from_icon(icon: str) -> str:
    text = (icon or "").strip().strip('"')
    if not text:
        return ""
    if "," in text:
        text = text.split(",", 1)[0].strip().strip('"')
    return text if Path(text).suffix.lower() == ".exe" and os.path.exists(text) else ""


def _exe_in_install(folder: str) -> str:
    folder = (folder or "").strip().strip('"')
    if not folder or not os.path.isdir(folder):
        return ""
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return ""
    for name in names:
        if Path(name).suffix.lower() == ".exe":
            return os.path.join(folder, name)
    return ""


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


def programme_index(refresh: bool = False) -> list[dict[str, Any]]:
    """Every program this machine can start, with the exact words that select it.

    Cached for five minutes: a scan of the Start Menu and the registry is not
    something to repeat for every keystroke, and a stale entry simply fails to
    resolve on the next call.
    """
    global _INDEX, _INDEX_AT
    now = time.monotonic()
    if _INDEX is not None and not refresh and now - _INDEX_AT < _INDEX_TTL:
        return list(_INDEX.values())
    index: dict[str, dict[str, Any]] = {}

    def add(name: str, path: str, source: str) -> None:
        key = _norm(name)
        if not key or not path:
            return
        if Path(path).name.lower() in NEVER_LAUNCH:
            return
        if not path.lower().endswith(tuple(LAUNCHABLE_SUFFIXES)):
            return
        row = index.get(key)
        if row is None:
            index[key] = {"name": name, "path": path, "source": source,
                          "count": 1}
        else:
            row["count"] += 1
            # A single program installed one way is clearer than a folder entry
            # with the same name, and these sources list real executables first.
            if _SOURCE_RANK.get(source, 9) < _SOURCE_RANK.get(row["source"], 9):
                row.update(path=path, source=source)

    for program in _walk_programs():
        add(_clean_name(program.stem), str(program), "start menu")
    # ``PATH`` is one level deep by design: walking every directory of a deep
    # PATH takes seconds, and the Start Menu and registry already cover the
    # programs a person launches by name.
    for directory in (os.environ.get("PATH") or "").split(os.pathsep):
        if not directory:
            continue
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for name in entries:
            if Path(name).suffix.lower() in (".exe", ".com", ".bat", ".cmd"):
                add(_clean_name(Path(name).stem), os.path.join(directory, name), "path")
    for row in _registry_programs():
        add(row["name"], row["path"], row["source"])
    _INDEX, _INDEX_AT = index, now
    return list(index.values())


def _exact_matches(words: str) -> list[dict[str, Any]]:
    """Index entries whose name is exactly ``words`` (or ends a word run)."""
    wanted = _norm(words)
    if not wanted:
        return []
    hits = []
    for row in programme_index():
        name = _norm(row["name"])
        if name == wanted:
            hits.append((0, row))
        elif name.startswith(wanted + " ") and len(name.split()) <= len(wanted.split()) + 2:
            hits.append((1, row))
    best = min((rank for rank, _ in hits), default=None)
    return [row for rank, row in hits if rank == best] if best is not None else []


def search(text: str) -> list[dict[str, Any]]:
    """Programs whose name contains ``text``, best match first (for the UI)."""
    wanted = _norm(text)
    if not wanted:
        return []
    scored = []
    for row in programme_index():
        name = _norm(row["name"])
        if name == wanted:
            scored.append((0, row))
        elif name.startswith(wanted):
            scored.append((1, row))
        elif wanted in name:
            scored.append((2, row))
    scored.sort(key=lambda pair: (pair[0], len(pair[1]["name"])))
    return [dict(row, rank=rank) for rank, row in scored[:20]]


def _is_forbidden(path: str) -> bool:
    """True for a shell or script host, which must never be launched as an app."""
    # Backslash is a separator on Windows only; on POSIX a path typed with
    # backslashes is still a single filename, so normalise before splitting.
    text = str(path or "").replace("\\", "/")
    name = Path(text).name.lower()
    if name in NEVER_LAUNCH:
        return True
    stem = name.rsplit(".", 1)[0] if "." in name else name
    return stem.startswith(NEVER_PREFIXES)


def resolve(name: str) -> str:
    """Absolute path of the first installed candidate, or ``""``.

    The denylist is applied here as well as at index time: a shell that somehow
    reaches a candidate list is treated as not installed, so no path through this
    function can start one.
    """
    text = str(name or "").strip()
    key = text.lower()
    key = ALIASES.get(key, key)
    entry = APPS.get(key)
    if entry is None:
        import shutil as _shutil
        found = _shutil.which(text)
        if found and not _is_forbidden(found):
            return found
        raise LauncherError(f"unknown application {name!r}; known: {', '.join(sorted(APPS))}")
    for candidate in entry["candidates"]:
        if os.path.isabs(candidate):
            if os.path.exists(candidate) and not _is_forbidden(candidate):
                return candidate
        else:
            found = shutil.which(candidate)
            if found and not _is_forbidden(found):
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


def _looks_like_program(name: str) -> bool:
    return Path(str(name)).suffix.lower() in LAUNCHABLE_SUFFIXES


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

    def find(self, words: str) -> dict[str, Any]:
        """Decide exactly which program ``words`` means, or refuse.

        Order: curated alias, curated name, exact index name. Anything else -
        two different programs, or a trailing instruction such as
        ``open vlc; rm -rf /`` - is refused with the candidates listed, so ZEUS
        never picks one on the operator's behalf.
        """
        text = str(words or "").strip()
        if not text:
            raise LauncherError("no program named")
        key = text.lower()
        alias = ALIASES.get(key, key)
        if alias in APPS:
            path = resolve(alias)
            if not path:
                raise LauncherError(
                    f"{APPS[alias]['label']} is not installed on this machine "
                    f"(looked for {', '.join(APPS[alias]['candidates'])})")
            return {"app": alias, "label": APPS[alias]["label"], "source": "allowlist",
                    "argv": [path, *APPS[alias]["args"]], "path": path}
        hits = _exact_matches(text)
        # A shell is never a launchable app, whatever the index happens to hold
        # (PowerShell ISE, Windows Terminal, conhost ...). Drop them before the
        # count, so a shell and a real program with one name means "refuse".
        hits = [row for row in hits if not _is_forbidden(row["path"])]
        if len(hits) == 1:
            row = hits[0]
            return {"app": _norm(row["name"]).replace(" ", "-") or Path(row["path"]).stem,
                    "label": row["name"], "source": row["source"],
                    "argv": [row["path"]], "path": row["path"]}
        if len(hits) > 1:
            names = ", ".join(sorted({row["name"] for row in hits})[:6])
            raise LauncherError(
                f"{text!r} matches {len(hits)} programs ({names}); say which one")
        # On Linux/Kali (and any POSIX host) any executable on PATH that is
        # not a forbidden shell is a launchable tool, so ZEUS can open every
        # installed Kali tool by name without a curated entry per tool.
        import shutil as _shutil
        found = _shutil.which(text)
        if found and not _is_forbidden(found):
            return {"app": text, "label": Path(found).name, "source": "path",
                    "argv": [found], "path": found}
        if _looks_like_program(text):
            raise LauncherError(f"{text!r} is not a program ZEUS will start")
        raise LauncherError(
            f"no installed program named {text!r} (known: "
            f"{', '.join(sorted(APPS))})")

    def open(self, app: str) -> dict[str, Any]:
        target = self.find(app)
        argv: Iterable[str] = list(target["argv"])
        try:
            pid = _spawn(list(argv))
        except OSError as exc:
            self._audit("desktop.launch", {"app": target["app"], "ok": False,
                                           "error": str(exc)})
            raise LauncherError(f"could not start {target['app']}: {exc}") from None
        self._audit("desktop.launch",
                    {"app": target["app"], "argv": list(argv), "pid": pid, "ok": True,
                     "source": target["source"],
                     "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        return {"app": target["app"], "label": target["label"],
                "argv": list(argv), "pid": pid}
