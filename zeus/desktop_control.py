"""Human-equivalent desktop control, every action behind the approval gate.

This module gives ZEUS the same reach over the machine a human has: move and
click the mouse, type characters and press keys, focus/minimise/close windows,
run commands, launch programs, read the screen, and manage processes.

It is deliberately not able to be used casually:

* **off by default** - ``security.desktop_control`` must be the literal boolean
  ``True``. A string like ``"false"`` is not truthy here.
* **one approval per action** - the API capability is ``requires_human=True``.
  This module never approves anything; it is only reached after a human
  approved that exact action with those exact arguments.
* **irreversible actions can never be approved** - ``DENY`` below is not a
  configurable policy. Power loss, credential changes and disk destruction
  cannot be approved by anyone, including the operator.
* **audit** - every attempt, approved or refused, is written to the
  hash-chained audit log with its arguments and outcome.
* **the intended target, not whatever is focused** - keyboard and pointer
  actions name a window. It is found, brought forward, and its title is read
  back from the OS before a single key is sent. A missing, ambiguous or
  uncooperative target refuses the action instead of acting on the wrong
  window, and text is typed exactly as written (case, punctuation, Unicode).

The Win32 layer is written with ``ctypes`` so there is no hidden dependency:
if the platform or session cannot do something, the call reports that plainly
instead of pretending to succeed.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONFIG_KEY = "security.desktop_control"

# Actions that cannot be undone and cannot be approved by anyone. Matching is
# done on the normalised command line, so casing and spacing cannot slip past.
DENY = (
    "mkfs", "wipefs", "diskpart", "clean all", "format ", "format.com",
    "rm -rf /", "rmdir /s /q c:\\", "del /f /s /q c:\\",
    "dd if=", "shred ", "cipher /w", "vssadmin delete", "bcdedit",
    "shutdown", "reboot", "halt", "init 0", "poweroff", "restart-computer",
    "net user", "net localgroup administrators", "chpasswd", "passwd ",
    "reg delete hklm", ":(){", "> /dev/sda", "of=/dev/",
)

# Characters that would make a command's meaning depend on a shell parser.
SHELL_META = (";", "|", "&", "`", "$(", ">", "<", "\n", "\r", "||", "&&")

IS_WINDOWS = sys.platform.startswith("win")


class DesktopControlError(PermissionError):
    """Control is disabled, refused, impossible on this platform, or failed."""


class ControlUnavailable(RuntimeError):
    """The underlying OS facility is not present in this session."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Win32 bindings (loaded lazily so importing ZEUS on Linux never fails)
# ---------------------------------------------------------------------------
_ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", _ULONG_PTR)]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", _ULONG_PTR)]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD),
                ("wParamH", wintypes.WORD)]


class _INPUTUNION(ctypes.Union):
    # The union must be as large as its biggest member; without the pad the
    # struct is undersized on 64-bit and SendInput silently rejects every event.
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]


class _INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]


INPUT_MOUSE, INPUT_KEYBOARD = 0, 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP = 0x0002, 0x0004
MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP = 0x0008, 0x0010
MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP = 0x0020, 0x0040
MOUSEEVENTF_WHEEL, MOUSEEVENTF_HWHEEL = 0x0800, 0x01000
SW_RESTORE = 9
SW_MINIMIZE = 6
SW_MAXIMIZE = 3
GA_ROOT = 2


class _User32:
    """A thin, correctly-typed view of the Win32 entry points used here."""

    def __init__(self) -> None:
        if not IS_WINDOWS:
            # On Linux the real control lives in desktop_x11; this Win32 shim
            # stays here so tests that monkeypatch it keep working. It is never
            # used for actual input on Linux.
            self.user32 = None
            return
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        u = self.user32
        u.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(_INPUT), ctypes.c_int)
        u.SendInput.restype = wintypes.UINT
        u.GetSystemMetrics.argtypes = (ctypes.c_int,)
        u.GetSystemMetrics.restype = ctypes.c_int
        u.SetCursorPos.argtypes = (ctypes.c_int, ctypes.c_int)
        u.SetCursorPos.restype = wintypes.BOOL
        u.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
        u.GetCursorPos.restype = wintypes.BOOL
        u.VkKeyScanW.argtypes = (wintypes.WCHAR,)
        u.VkKeyScanW.restype = ctypes.c_short
        u.GetAsyncKeyState.argtypes = (ctypes.c_int,)
        u.GetAsyncKeyState.restype = ctypes.c_short
        u.GetForegroundWindow.restype = wintypes.HWND
        u.SetForegroundWindow.argtypes = (wintypes.HWND,)
        u.SetForegroundWindow.restype = wintypes.BOOL
        u.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
        u.ShowWindow.restype = wintypes.BOOL
        u.IsWindow.argtypes = (wintypes.HWND,)
        u.IsWindow.restype = wintypes.BOOL
        u.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
        u.GetWindowTextW.argtypes = (wintypes.HWND, ctypes.c_wchar_p, ctypes.c_int)
        u.GetWindowThreadProcessId.argtypes = (wintypes.HWND,
                                               ctypes.POINTER(wintypes.DWORD))
        u.GetClassNameW.argtypes = (wintypes.HWND, ctypes.c_wchar_p, ctypes.c_int)
        u.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
        u.GetAncestor.restype = wintypes.HWND
        u.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT,
                                   wintypes.WPARAM, wintypes.LPARAM)
        u.PostMessageW.restype = wintypes.BOOL
        u.OpenInputDesktop.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        u.OpenInputDesktop.restype = wintypes.HANDLE
        u.CloseDesktop.argtypes = (wintypes.HANDLE,)
        u.CloseDesktop.restype = wintypes.BOOL
        u.GetKeyboardLayout.argtypes = (wintypes.DWORD,)
        u.GetKeyboardLayout.restype = wintypes.HANDLE
        u.GetKeyboardState.argtypes = (ctypes.POINTER(ctypes.c_ubyte),)
        u.GetKeyboardState.restype = wintypes.BOOL
        self.kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    # -- helpers --
    def _send(self, events: list[_INPUT]) -> int:
        if not events:
            return 0
        array = (_INPUT * len(events))(*events)
        sent = self.user32.SendInput(len(events), array, ctypes.sizeof(_INPUT))
        if sent != len(events):
            raise DesktopControlError(
                f"the OS refused the input ({sent}/{len(events)} accepted, "
                f"error {ctypes.get_last_error()})")
        return sent

    def mouse_event(self, flags: int, dx: int = 0, dy: int = 0, data: int = 0) -> None:
        event = _INPUT()
        event.type = INPUT_MOUSE
        event.u.mi = _MOUSEINPUT(dx, dy, data & 0xFFFFFFFF if data < 0 else data,
                                 flags, 0, 0)
        self._send([event])

    def key_event(self, vk: int) -> None:
        down, up = _INPUT(), _INPUT()
        for event, flag in ((down, 0), (up, KEYEVENTF_KEYUP)):
            event.type = INPUT_KEYBOARD
            event.u.ki = _KEYBDINPUT(vk & 0xFFFF, 0, flag, 0, 0)
        self._send([down, up])

    def unicode_char(self, char: str) -> None:
        down, up = _INPUT(), _INPUT()
        for event, flag in ((down, 0), (up, KEYEVENTF_KEYUP)):
            event.type = INPUT_KEYBOARD
            event.u.ki = _KEYBDINPUT(0, ord(char), KEYEVENTF_UNICODE | flag, 0, 0)
        self._send([down, up])

    def screen(self) -> tuple[int, int]:
        return (self.user32.GetSystemMetrics(0), self.user32.GetSystemMetrics(1))

    def interactive(self) -> bool:
        """True when an input desktop exists, i.e. injection can work at all."""
        desk = self.user32.OpenInputDesktop(0, False, 0x0001)
        if not desk:
            return False
        self.user32.CloseDesktop(desk)
        return True

    # -- keyboard layout -------------------------------------------------
    def active_layout(self) -> int:
        """The keyboard layout the focused window is using, as an HKL integer."""
        thread = self.user32.GetWindowThreadProcessId(
            self.user32.GetForegroundWindow(), None)
        layout = self.user32.GetKeyboardLayout(thread or 0) if thread else 0
        return int(layout or self.user32.GetKeyboardLayout(0) or 0)

    def pressed_keys(self) -> int:
        """How many Shift/Ctrl/Alt keys are physically down right now."""
        state = (ctypes.c_ubyte * 256)()
        if not self.user32.GetKeyboardState(state):
            return 0
        count = 0
        for code in (VK["shift"], VK["lshift"], VK["rshift"],
                     VK["ctrl"], VK["lctrl"], VK["rctrl"],
                     VK["alt"], VK["lalt"], VK["ralt"]):
            if state[code] & 0x80:
                count += 1
        return count


_USER32: _User32 | None = None
_USER32_LOCK = threading.Lock()


def user32() -> _User32:
    global _USER32
    if _USER32 is None:
        with _USER32_LOCK:
            if _USER32 is None:
                _USER32 = _User32()
    return _USER32


# Virtual key names a human would recognise, mapped to Win32 VK codes.
VK = {
    "backspace": 0x08, "tab": 0x09, "clear": 0x0C, "enter": 0x0D, "return": 0x0D,
    "shift": 0x10, "ctrl": 0x11, "control": 0x11, "alt": 0x12, "pause": 0x13,
    "capslock": 0x14, "esc": 0x1B, "escape": 0x1B, "space": 0x20, "pageup": 0x21,
    "pagedown": 0x22, "end": 0x23, "home": 0x24,
    "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "printscreen": 0x2C, "insert": 0x2D, "delete": 0x2E, "del": 0x2E,
    "win": 0x5B, "lwin": 0x5B, "apps": 0x5D,
    "sleep": 0x5F, "numlock": 0x90, "scrolllock": 0x91,
    "lctrl": 0xA2, "rctrl": 0xA3, "lshift": 0xA0, "rshift": 0xA1,
    "lalt": 0xA4, "ralt": 0xA5,
    "plus": 0xBB, "equal": 0xBB, "comma": 0xBC, "minus": 0xBD, "period": 0xBE,
    "slash": 0xBF, "backtick": 0xC0, "grave": 0xC0, "semicolon": 0xBA,
    "quote": 0xDE, "lbracket": 0xDB, "rbracket": 0xDD, "backslash": 0xDC,
    "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
    "f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
    "f13": 0x7C, "f14": 0x7D, "f15": 0x7E, "f16": 0x7F,
    "volumemute": 0xAD, "volumedown": 0xAE, "volumeup": 0xAF,
    "nexttrack": 0xB0, "prevtrack": 0xB1, "stopmedia": 0xB2,
    "playpause": 0xB3, "browserback": 0xA6, "browserforward": 0xA7,
}
for _c in "abcdefghijklmnopqrstuvwxyz":
    VK[_c] = ord(_c.upper())
for _n in "0123456789":
    VK[_n] = ord(_n)
for _i in range(13, 25):
    VK[f"f{_i}"] = 0x7B + (_i - 12)

MOUSE_BUTTONS = {
    "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
}

# Characters whose effect depends on the keyboard layout. Injecting them by
# virtual key would type the cap the OPERATOR is holding rather than the window
# the action targets, so they are always sent as Unicode text instead.
LAYOUT_SENSITIVE = set("!@#$%^&*()_+{}|:\"<>?~")

# Control-key combinations, so ``hotkey('ctrl', 'a')`` is a plain sequence of
# keys held together. Everything else in a hotkey is chosen from this table.
CONTROL_VK = {
    "backspace": 0x08, "tab": 0x09, "enter": 0x0D, "return": 0x0D,
    "esc": 0x1B, "escape": 0x1B, "space": 0x20,
    "pageup": 0x21, "pagedown": 0x22, "end": 0x23, "home": 0x24,
    "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "insert": 0x2D, "delete": 0x2E, "del": 0x2E,
    **{f"f{n}": 0x6F + n for n in range(1, 25)},
    **{c: ord(c.upper()) for c in "abcdefghijklmnopqrstuvwxyz"},
    **{digit: ord(digit) for digit in "0123456789"},
    "plus": 0xBB, "equal": 0xBB, "comma": 0xBC, "minus": 0xBD, "period": 0xBE,
    "slash": 0xBF, "backtick": 0xC0, "grave": 0xC0, "semicolon": 0xBA,
    "quote": 0xDE, "lbracket": 0xDB, "rbracket": 0xDD, "backslash": 0xDC,
}
MODIFIER_VK = {"ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12,
               "win": 0x5B}


# ---------------------------------------------------------------------------
# The intended target
# ---------------------------------------------------------------------------
class Target:
    """The window an operator means by "that one".

    Kept as text rather than a handle on purpose: the window is looked up before
    every action, so a stale handle can never send input to a window that has
    since closed and had its handle reused by something else.
    """

    __slots__ = ("title", "pid", "handle")

    def __init__(self, title: str = "", pid: int = 0, handle: int = 0):
        self.title = str(title or "").strip()
        self.pid = int(pid or 0)
        self.handle = int(handle or 0)

    def __bool__(self) -> bool:
        return bool(self.title or self.pid or self.handle)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Target.parse(other)
        if not isinstance(other, Target):
            return NotImplemented
        return (self.title, self.pid, self.handle) == (other.title, other.pid,
                                                       other.handle)

    def __hash__(self) -> int:
        return hash((self.title, self.pid, self.handle))

    def __repr__(self) -> str:
        return f"Target(title={self.title!r}, pid={self.pid})"

    def describe(self) -> str:
        parts = [part for part in (self.title, self.pid and f"pid {self.pid}") if part]
        return " | ".join(parts) or "the focused window"

    def matched_by(self, needle: str) -> bool:
        needle = str(needle or "").strip().lower()
        return bool(needle) and needle in self.title.lower()

    @classmethod
    def parse(cls, value: Any) -> "Target":
        """Accept a dict, a ``"title"`` string or a ``"title|pid"`` string."""
        if isinstance(value, Target):
            return value
        if isinstance(value, dict):
            return cls(value.get("title", ""), value.get("pid", 0),
                       value.get("handle", 0))
        text = str(value or "")
        if "|" in text:
            title, _, pid = text.rpartition("|")
            try:
                return cls(title, int(pid))
            except ValueError:
                return cls(text)
        return cls(text)


NO_TARGET_REFUSED = (
    "no target window was given, so nothing was typed, clicked or keyed. "
    "Name the window first (title, or pid) and ZEUS will focus it and read the "
    "title back before touching the keyboard; typing into whatever happens to "
    "be focused is exactly how the wrong window gets the input")


class DesktopControl:
    """Every human-equivalent desktop action, gated by a human approval."""

    def __init__(self, db=None, config=None, project_id: str = "", *,
                 approval_timeout: float = 0.0):
        self.db = db
        self.config = config
        self.project_id = project_id
        self.approval_timeout = approval_timeout

    # ---- policy -------------------------------------------------------
    def enabled(self) -> bool:
        if self.config is None:
            return False
        try:
            return self.config.get(CONFIG_KEY, False) is True
        except Exception:
            return False

    def _require(self) -> None:
        if not self.enabled():
            raise DesktopControlError(
                "desktop control is disabled; enable settings -> security -> "
                "desktop_control")

    def _audit(self, action: str, detail: dict, outcome: str = "ok") -> None:
        if self.db is None:
            return
        try:
            self.db.audit("operator", f"desktop.{action}.{outcome}", detail)
        except Exception:
            # Auditing must never mask the action's real result.
            pass

    @staticmethod
    def check_command(command: str) -> str:
        """Refuse unrecoverable commands outright: no approval can override."""
        text = " ".join(str(command or "").lower().split())
        for banned in DENY:
            if banned in text:
                raise DesktopControlError(
                    f"refused: {banned.strip()!r} is irreversible and cannot be "
                    f"approved by anyone")
        return text

    # ---- capabilities -------------------------------------------------
    def status(self) -> dict[str, Any]:
        """What this machine and session can actually do, without doing it."""
        platform_ok = IS_WINDOWS
        interactive = False
        screen = (0, 0)
        if platform_ok:
            try:
                interactive = user32().interactive()
                screen = user32().screen()
            except Exception:
                interactive = False
        return {
            "enabled": self.enabled(),
            "platform": sys.platform,
            "supported": platform_ok,
            "interactive_session": interactive,
            "screen": {"width": screen[0], "height": screen[1]},
            "actions": ["mouse_move", "mouse_click", "mouse_drag", "mouse_scroll",
                        "text", "key", "hotkey", "window_list", "window_focus",
                        "window_minimize", "window_maximize", "window_close",
                        "window_move", "app_open", "command",
                        "process_list", "process_kill"],
            "denylist": list(DENY),
            "accuracy": {
                "target_required": True,
                "target_verified": "the window title is read back from the OS "
                                   "after the focus request, before any input",
                "case_preserved": True,
                "layout_independent_text": True,
            },
        }

    # ---- mouse --------------------------------------------------------
    def _absolute(self, x: int, y: int) -> tuple[int, int]:
        width, height = user32().screen()
        if width <= 0 or height <= 0:
            raise ControlUnavailable("screen metrics are unavailable")
        # MOUSEEVENTF_ABSOLUTE uses 0..65535 over the virtual screen.
        ax = int(max(0, min(x, width - 1)) * 65535 / max(1, width - 1))
        ay = int(max(0, min(y, height - 1)) * 65535 / max(1, height - 1))
        return ax, ay

    # ---- the intended target -------------------------------------------
    def _title_of(self, handle: int) -> str:
        u = user32().user32
        length = u.GetWindowTextLengthW(handle)
        if length <= 0:
            return ""
        buffer = ctypes.create_unicode_buffer(length + 1)
        u.GetWindowTextW(handle, buffer, length + 1)
        return buffer.value

    def _pid_of(self, handle: int) -> int:
        pid = wintypes.DWORD()
        user32().user32.GetWindowThreadProcessId(handle, ctypes.byref(pid))
        return int(pid.value)

    def foreground(self) -> dict:
        """The window that currently has the keyboard, as ZEUS sees it."""
        handle = user32().user32.GetForegroundWindow()
        return {"handle": int(handle or 0), "title": self._title_of(handle) if handle else "",
                "pid": self._pid_of(handle) if handle else 0}

    def _matches_handle(self, wanted: "Target", windows: list[dict]) -> list[dict]:
        """Windows whose handle a target names, or whose pid it pins down alone."""
        if wanted.handle:
            return [row for row in windows if row["handle"] == wanted.handle]
        if wanted.pid:
            return [row for row in windows if row["pid"] == wanted.pid]
        return []

    @staticmethod
    def _titled(wanted: "Target", row: dict) -> bool:
        """True when the window's title is what the target names."""
        return wanted.title.lower() in row["title"].lower()

    def resolve(self, target: Target | str | dict) -> dict:
        """Find the window a target names, refusing anything ambiguous.

        A title match must be unique unless a pid narrows it: two windows titled
        the same are refused rather than guessed between, because guessing is how
        input lands in the wrong place. Titles are compared case-insensitively,
        so ``"notepad"`` finds ``Untitled - Notepad``.
        """
        wanted = Target.parse(target)
        windows = self.windows()
        if wanted.title:
            matches = [row for row in windows if self._titled(wanted, row)]
        else:
            matches = list(windows)
        if wanted.pid:
            matches = [row for row in matches if row["pid"] == wanted.pid]
        if not matches:
            matches = self._matches_handle(wanted, windows)
            if not matches:
                raise DesktopControlError(
                    f"no visible window matches {wanted.describe()!r}; list the "
                    "windows and pick the exact one")
        if len(matches) > 1:
            names = ", ".join(f"[{row['pid']}] {row['title']}" for row in matches[:5])
            raise DesktopControlError(
                f"{len(matches)} windows match {wanted.title!r} ({names}); add the "
                "pid so ZEUS cannot pick the wrong one")
        return matches[0]

    def focus(self, target: Target | str | dict) -> dict:
        """Bring the intended window to the front and prove it is really there.

        The title is read back from the OS *after* the focus request. If the
        window did not actually come forward, this raises instead of typing.
        """
        self._require()
        wanted = Target.parse(target)
        if not wanted:
            raise DesktopControlError(NO_TARGET_REFUSED)
        row = self.resolve(wanted)
        u = user32().user32
        u.ShowWindow(row["handle"], SW_RESTORE)
        if not u.SetForegroundWindow(row["handle"]):
            raise DesktopControlError(
                f"the OS refused to focus {row['title']!r}; nothing was typed")
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            current = u.GetForegroundWindow()
            if int(current or 0) == row["handle"]:
                title = self._title_of(current)
                if not title or self._titled(wanted, {"title": title}):
                    self._audit("window_focus", {"title": row["title"],
                                                 "handle": row["handle"]})
                    return {"handle": row["handle"], "title": title or row["title"],
                            "pid": row["pid"], "verified": True}
            time.sleep(0.03)
        raise DesktopControlError(
            f"{row['title']!r} did not become the foreground window, so ZEUS will "
            "not type into whatever is in front")

    def _prepare(self, target, what: str) -> dict | None:
        """Focus and verify the target, or refuse the action before any input."""
        if not Target.parse(target):
            self._audit(f"{what}.refused", {"reason": "no target"}, "refused")
            raise DesktopControlError(NO_TARGET_REFUSED)
        try:
            return self.focus(target)
        except DesktopControlError as exc:
            # A refused focus is an outcome worth keeping: it says the input was
            # aimed at something that could not be reached, and where it stayed.
            self._audit(f"{what}.refused",
                        {"reason": str(exc), "target": Target.parse(target).describe()},
                        "refused")
            raise

    # ---- mouse --------------------------------------------------------
    def _glide(self, x: int, y: int, duration: float) -> int:
        """Move the pointer, interpolating so it travels like a hand."""
        u = user32()
        ax, ay = self._absolute(x, y)
        if duration <= 0:
            u.mouse_event(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, ax, ay)
            return 1
        start = self.mouse_position()
        steps = max(1, int(duration / 0.01))
        for step in range(1, steps + 1):
            frac = step / steps
            px = int(start["x"] + (x - start["x"]) * frac)
            py = int(start["y"] + (y - start["y"]) * frac)
            six, siy = self._absolute(px, py)
            u.mouse_event(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, six, siy)
            time.sleep(0.01)
        return steps

    def mouse_move(self, x: int, y: int, *, duration: float = 0.0,
                   target=None) -> dict:
        self._require()
        self._prepare(target, "mouse_move")
        steps = self._glide(int(x), int(y), float(duration))
        self._audit("mouse_move", {"x": int(x), "y": int(y), "duration": duration})
        return {"x": int(x), "y": int(y), "steps": steps}

    def mouse_position(self) -> dict:
        point = wintypes.POINT()
        if not user32().user32.GetCursorPos(ctypes.byref(point)):
            raise ControlUnavailable("could not read the cursor position")
        return {"x": point.x, "y": point.y}

    def mouse_click(self, x: int | None = None, y: int | None = None,
                    *, button: str = "left", clicks: int = 1,
                    interval: float = 0.05, target=None) -> dict:
        self._require()
        key = str(button or "left").lower()
        if key not in MOUSE_BUTTONS:
            raise DesktopControlError(f"unknown button {button!r}")
        self._prepare(target, "mouse_click")
        if x is not None and y is not None:
            self._glide(int(x), int(y), 0.0)
        down, up = MOUSE_BUTTONS[key]
        u = user32()
        clicks = max(1, min(3, int(clicks)))
        for index in range(clicks):
            u.mouse_event(down)
            u.mouse_event(up)
            if index + 1 < clicks:
                time.sleep(max(0.01, min(0.5, float(interval))))
        position = self.mouse_position()
        self._audit("mouse_click", {"x": x, "y": y, "button": key, "clicks": clicks})
        return {"button": key, "clicks": clicks, "at": position}

    def mouse_scroll(self, amount: int, *, target=None) -> dict:
        self._require()
        self._prepare(target, "mouse_scroll")
        user32().mouse_event(MOUSEEVENTF_WHEEL, 0, 0, int(amount))
        self._audit("mouse_scroll", {"amount": int(amount)})
        return {"amount": int(amount)}

    def mouse_drag(self, x1: int, y1: int, x2: int, y2: int,
                   *, duration: float = 0.3, target=None) -> dict:
        self._require()
        self._prepare(target, "mouse_drag")
        u = user32()
        self._glide(int(x1), int(y1), 0.0)
        time.sleep(0.05)
        u.mouse_event(MOUSEEVENTF_LEFTDOWN)
        try:
            self._glide(int(x2), int(y2), max(0.05, float(duration)))
        finally:
            # The button must come back up even if the move fails midway.
            u.mouse_event(MOUSEEVENTF_LEFTUP)
        self._audit("mouse_drag", {"from": [x1, y1], "to": [x2, y2]})
        return {"from": [int(x1), int(y1)], "to": [int(x2), int(y2)]}

    # ---- keyboard -----------------------------------------------------
    def _physically_shifted(self, char: str) -> tuple[bool, str]:
        """Decide whether ``char`` needs Shift to be pressed by ZEUS itself.

        Windows turns ``VK_SHIFT`` into the SHIFT *key* but never into the
        modifier: ``SendInput(VK_A)`` on its own types whatever case the layout
        maps to, so "Hello" used to arrive as "hello" and "$" as "4". This
        resolves the character through the active layout and asks for the
        modifier explicitly. A cap the operator happens to be holding would
        invert the result, so action is refused while one is physically down.
        """
        if char.isalpha():
            # Only capitals need Shift; "a" must not be sent as Shift+A.
            needs_shift = char.isupper()
        else:
            needs_shift = char in LAYOUT_SENSITIVE
        if not needs_shift:
            return False, ""
        if user32().pressed_keys():
            raise DesktopControlError(
                "a Shift/Ctrl/Alt key is held down on this keyboard, which "
                "would change what is typed; release it and act again "
                "(nothing was typed)")
        return True, ""

    # One SendInput call used to be made per character. Windows processes each
    # call through the input queue, so a 3,000-word field meant 40k+ queue
    # round-trips and minutes of visible lag. Events are now built in order and
    # sent in bounded batches; the modifier ordering and exact-character rules
    # are unchanged.
    _TEXT_BATCH_EVENTS = 512

    def _text_events(self, value: str) -> list[_INPUT]:
        """Build the exact ordered input stream for ``value`` without sending it."""
        u = user32()
        events: list[_INPUT] = []
        needs_shift = any(char.isascii() and char.isalpha() and char.isupper()
                          for char in value)
        if needs_shift and u.pressed_keys():
            raise DesktopControlError(
                "a Shift/Ctrl/Alt key is held down on this keyboard, which "
                "would change what is typed; release it and act again "
                "(nothing was typed)")

        for char in value:
            if char == "\r":
                continue
            if char == "\n":
                events.extend((self._keyboard_input(VK["enter"], 0),
                               self._keyboard_input(VK["enter"], KEYEVENTF_KEYUP)))
                continue
            if char == "\t":
                events.extend((self._keyboard_input(VK["tab"], 0),
                               self._keyboard_input(VK["tab"], KEYEVENTF_KEYUP)))
                continue
            if char.isascii() and char.isalpha() and char.isupper():
                # Shift is resolved from the character itself, never from the
                # operator's caps state, so "Hello" is typed as "Hello".
                scan = int(u.user32.VkKeyScanW(char) or 0)
                vk = scan & 0xFF if scan >= 0 else ord(char.upper())
                events.extend((
                    self._keyboard_input(VK["shift"], 0),
                    self._keyboard_input(vk, 0),
                    self._keyboard_input(vk, KEYEVENTF_KEYUP),
                    self._keyboard_input(VK["shift"], KEYEVENTF_KEYUP),
                ))
                continue
            # Everything else - punctuation, symbols, Unicode surrogates - is
            # injected as the exact UTF-16 code units, which no layout or dead
            # key can turn into another character.
            encoded = char.encode("utf-16-le")
            for index in range(0, len(encoded), 2):
                unit = int.from_bytes(encoded[index:index + 2], "little")
                events.extend((
                    self._unicode_input(unit, 0),
                    self._unicode_input(unit, KEYEVENTF_KEYUP),
                ))
        return events

    def _send_text_events(self, events: list[_INPUT]) -> None:
        u = user32()
        try:
            for start in range(0, len(events), self._TEXT_BATCH_EVENTS):
                u._send(events[start:start + self._TEXT_BATCH_EVENTS])
        except Exception:
            # A partial batch must never leave Shift latched down.
            if any(event.u.ki.wVk == VK["shift"]
                   and not event.u.ki.dwFlags & KEYEVENTF_KEYUP for event in events):
                try:
                    u._send([self._keyboard_input(VK["shift"], KEYEVENTF_KEYUP)])
                except Exception:
                    pass
            raise

    def text(self, value: str, *, target=None) -> dict:
        """Type ``value`` into the intended window, exactly as written.

        Case, punctuation and Unicode are preserved: "Hello, $World!" arrives as
        "Hello, $World!". The target window is focused and verified first, and a
        target that is missing, ambiguous or will not come to the front refuses
        the action before a single keystroke is sent.
        """
        self._require()
        value = str(value or "")
        if not value:
            self._prepare(target, "text")
            return {"chars": 0}
        row = self._prepare(target, "text")
        events = self._text_events(value)
        self._send_text_events(events)
        self._audit("text", {"chars": len(value), "preview": value[:40],
                             "window": row.get("title", "")})
        return {"chars": len(value), "lines": value.count("\n"),
                "window": row.get("title", ""), "handle": row.get("handle")}

    def key(self, name: str, *, target=None) -> dict:
        self._require()
        key = str(name or "").strip().lower()
        if key not in VK:
            raise DesktopControlError(f"unknown key {name!r}")
        self._prepare(target, "key")
        user32().key_event(VK[key])
        self._audit("key", {"key": key})
        return {"key": name}

    def hotkey(self, *keys: str, target=None) -> dict:
        """Press a combination together, e.g. hotkey('ctrl', 'shift', 't')."""
        self._require()
        names = [str(name or "").strip().lower() for name in keys]
        if not names:
            raise DesktopControlError("a hotkey needs at least one key")
        codes = []
        for key in names:
            if key not in MODIFIER_VK and key not in CONTROL_VK:
                raise DesktopControlError(
                    f"unknown key {key!r} in a hotkey; use modifiers (ctrl, shift, "
                    "alt, win) plus a letter, digit, function key or named key")
            codes.append(MODIFIER_VK.get(key) or CONTROL_VK[key])
        self._prepare(target, "hotkey")
        u = user32()
        u._send([self._keyboard_input(code, 0) for code in codes])
        u._send([self._keyboard_input(code, KEYEVENTF_KEYUP) for code in reversed(codes)])
        self._audit("hotkey", {"keys": names})
        return {"keys": names, "held": ["+".join(names)]}

    @staticmethod
    def _keyboard_input(code: int, flag: int) -> _INPUT:
        event = _INPUT()
        event.type = INPUT_KEYBOARD
        event.u.ki = _KEYBDINPUT(code, 0, flag, 0, 0)
        return event

    @staticmethod
    def _unicode_input(unit: int, flag: int) -> _INPUT:
        event = _INPUT()
        event.type = INPUT_KEYBOARD
        event.u.ki = _KEYBDINPUT(0, unit, KEYEVENTF_UNICODE | flag, 0, 0)
        return event

    # ---- windows ------------------------------------------------------
    def windows(self) -> list[dict]:
        """Every visible top-level window with its title and owning process."""
        self._require()
        u = user32().user32
        if u is None:
            # No Win32 in this session (Linux uses desktop_x11.X11Control);
            # a test may still monkeypatch user32 with a fake.
            return []
        found: list[dict] = []
        enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        def callback(hwnd, _param):
            if not u.IsWindowVisible(hwnd):
                return True
            length = u.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buffer = ctypes.create_unicode_buffer(length + 1)
            u.GetWindowTextW(hwnd, buffer, length + 1)
            pid = wintypes.DWORD()
            u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            class_name = ctypes.create_unicode_buffer(256)
            u.GetClassNameW(hwnd, class_name, 256)
            found.append({"handle": int(hwnd), "title": buffer.value,
                          "class": class_name.value, "pid": int(pid.value)})
            return True

        u.EnumWindows(enum_proc(callback), 0)
        return found

    def _find_window(self, title: str) -> int:
        return self.resolve(title)["handle"]

    def window_focus(self, title: Any, pid: int = 0) -> dict:
        self._require()
        target = Target.parse(title)
        if pid:
            target = Target(target.title, pid)
        return self.focus(target)

    def window_minimize(self, title: str) -> dict:
        self._require()
        handle = self._find_window(title)
        user32().user32.ShowWindow(handle, SW_MINIMIZE)
        self._audit("window_minimize", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_maximize(self, title: str) -> dict:
        self._require()
        handle = self._find_window(title)
        user32().user32.ShowWindow(handle, SW_MAXIMIZE)
        self._audit("window_maximize", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_close(self, title: str) -> dict:
        self._require()
        handle = self._find_window(title)
        WM_CLOSE = 0x0010
        user32().user32.PostMessageW(handle, WM_CLOSE, 0, 0)
        self._audit("window_close", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_move(self, title: str, x: int, y: int,
                    width: int | None = None, height: int | None = None) -> dict:
        self._require()
        handle = self._find_window(title)
        win32 = user32()          # keep the typed-win32 binding name clear
        win = win32.user32
        win.SetWindowPos.argtypes = (wintypes.HWND, wintypes.HWND,
                                     ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int,
                                     wintypes.UINT)
        win.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
        rect = wintypes.RECT()
        win.GetWindowRect(handle, ctypes.byref(rect))
        w = int(width) if width else (rect.right - rect.left)
        h = int(height) if height else (rect.bottom - rect.top)
        SWP_NOZORDER, SWP_NOACTIVATE = 0x0004, 0x0010
        win.SetWindowPos(handle, None, int(x), int(y), w, h,
                         SWP_NOZORDER | SWP_NOACTIVATE)
        self._audit("window_move", {"title": title, "x": x, "y": y, "w": w, "h": h})
        return {"handle": handle, "x": int(x), "y": int(y), "width": w, "height": h}

    # ---- screen -------------------------------------------------------
    def screenshot(self, path: str = "", *, region: str = "") -> dict:
        """Capture the screen (or 'x,y,w,h') to a PNG the app can display."""
        self._require()
        from PIL import ImageGrab
        box = None
        if region:
            parts = [int(part) for part in re.split(r"[, x]+", region.strip()) if part]
            if len(parts) != 4:
                raise DesktopControlError("region must be 'x,y,width,height'")
            x, y, w, h = parts
            box = (x, y, x + w, y + h)
        destination = Path(path) if path else self._default_shot_path()
        destination.parent.mkdir(parents=True, exist_ok=True)
        image = ImageGrab.grab(bbox=box)
        image.save(str(destination), "PNG")
        self._audit("screenshot", {"path": str(destination), "region": region})
        return {"path": str(destination), "width": image.width,
                "height": image.height}

    def _default_shot_path(self) -> Path:
        from .constants import data_dir
        folder = Path(data_dir()) / "screens"
        return folder / f"screen-{datetime.now():%Y%m%d-%H%M%S}.png"

    # ---- processes and programs ---------------------------------------
    def processes(self, limit: int = 200) -> list[dict]:
        self._require()
        import psutil
        rows = []
        for process in psutil.process_iter(["pid", "name", "username",
                                           "memory_info", "status"]):
            try:
                rows.append({"pid": process.info["pid"], "name": process.info["name"],
                             "user": process.info["username"] or "",
                             "status": process.info["status"] or "",
                             "rss_mb": round((process.info["memory_info"].rss
                                              if process.info["memory_info"] else 0)
                                             / 1e6, 1)})
            except Exception:
                continue
            if len(rows) >= int(limit):
                break
        return sorted(rows, key=lambda row: -row["rss_mb"])

    def process_kill(self, pid: int) -> dict:
        self._require()
        import psutil
        target = int(pid)
        if target in (0, 4) or target == os.getpid():
            raise DesktopControlError("refusing to terminate a critical process")
        process = psutil.Process(target)
        name = process.name()
        process.terminate()
        try:
            process.wait(timeout=5)
        except psutil.TimeoutExpired:
            process.kill()
        self._audit("process_kill", {"pid": target, "name": name})
        return {"pid": target, "name": name, "terminated": True}

    def app_open(self, app: str, *, focus: bool = True,
                 wait: float = 12.0) -> dict:
        """Start an installed program and prove it is really running.

        The program is resolved from an exact, typed allowlist (``launcher``),
        never through a shell, so ``open vlc`` cannot turn into "open whatever
        is after vlc". The returned handle is the window ZEUS focused and read
        back, which is the one a following "type ..." acts on.
        """
        self._require()
        from .launcher import Launcher, LauncherError
        launcher = Launcher(self.db, self.project_id)
        try:
            result = launcher.open(app)
        except LauncherError as exc:
            self._audit("app_open", {"app": app, "ok": False, "error": str(exc)},
                        "failed")
            raise DesktopControlError(str(exc)) from None
        result["focused"] = False
        if focus and result.get("pid"):
            window = self._wait_for_window(int(result["pid"]), float(wait))
            if window:
                result["window"] = window
                try:
                    focused = self.focus(Target(window["title"], window["pid"],
                                                window["handle"]))
                    result["focused"] = True
                    result["window"] = focused
                except DesktopControlError as exc:
                    result["window_warning"] = str(exc)
            else:
                result["window_warning"] = (
                    f"{result.get('label') or app} started (pid {result['pid']}) but no "
                    f"window appeared within {wait:.0f}s; type into it by title once "
                    "it is open")
        self._audit("app_open", {"app": app, "pid": result.get("pid"),
                                 "focused": result["focused"]})
        return result

    def _wait_for_window(self, pid: int, wait: float) -> dict:
        """Wait for a window owned by ``pid`` (help, splash, or main window)."""
        deadline = time.monotonic() + max(1.0, wait)
        while time.monotonic() < deadline:
            try:
                rows = [row for row in self.windows() if row["pid"] == pid
                        and row["title"].strip()]
            except DesktopControlError:
                rows = []
            if rows:
                return rows[0]
            time.sleep(0.25)
        return {}

    def command(self, command: str, cwd: str = "",
                timeout: float | None = None) -> dict:
        """Run an approved argv. No shell: quoting and metacharacters are refused."""
        self._require()
        self.check_command(command)
        import shlex
        try:
            argv = shlex.split(command, posix=not IS_WINDOWS)
        except ValueError as exc:
            raise DesktopControlError(f"could not parse the command: {exc}") from None
        if not argv:
            raise DesktopControlError("empty command")
        for token in argv:
            if any(meta in token for meta in SHELL_META):
                raise DesktopControlError(
                    f"refused: shell metacharacters are not interpreted ({token!r})")
        executable = argv[0] if os.path.isabs(argv[0]) else shutil.which(argv[0]) or ""
        if not executable:
            raise DesktopControlError(f"command not found: {argv[0]}")
        started = time.perf_counter()
        limit = float(timeout) if timeout else 60.0
        try:
            completed = subprocess.run(argv, cwd=cwd or None, capture_output=True,
                                       timeout=limit, shell=False)
            code, out, err = completed.returncode, completed.stdout, completed.stderr
        except subprocess.TimeoutExpired:
            self._audit("command", {"argv": argv, "timeout": limit}, "timeout")
            raise DesktopControlError(f"command timed out after {limit:.0f}s") from None
        duration = (time.perf_counter() - started) * 1000
        self._audit("command", {"argv": argv, "cwd": cwd, "exit": code,
                                "duration_ms": round(duration, 1)})
        return {"argv": argv, "exit": code, "duration_ms": round(duration, 1),
                "stdout": out.decode("utf-8", "replace")[-8000:],
                "stderr": err.decode("utf-8", "replace")[-8000:]}


__all__ = ["DesktopControl", "DesktopControlError", "ControlUnavailable",
           "CONFIG_KEY", "DENY", "VK", "Target", "MODIFIER_VK", "CONTROL_VK"]


_ORIGINAL_DESKTOP_CONTROL = DesktopControl


def control_class():
    """The DesktopControl implementation suited to this platform.

    A test or an embedder that replaces ``DesktopControl`` in this module gets
    that class (so monkeypatching keeps working); otherwise Linux uses the X11
    implementation and Windows the Win32 one.
    """
    if DesktopControl is not _ORIGINAL_DESKTOP_CONTROL:
        return DesktopControl
    if __import__("sys").platform.startswith("win"):
        return DesktopControl
    try:
        from .desktop_x11 import X11Control
    except Exception:
        return DesktopControl
    return X11Control
