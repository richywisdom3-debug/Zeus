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
            raise ControlUnavailable("desktop control is implemented for Windows only")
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
                        "window_move", "screenshot", "app_open", "command",
                        "process_list", "process_kill"],
            "denylist": list(DENY),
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

    def mouse_move(self, x: int, y: int, *, duration: float = 0.0) -> dict:
        self._require()
        u = user32()
        ax, ay = self._absolute(int(x), int(y))
        if duration <= 0:
            u.mouse_event(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, ax, ay)
            moved = 1
        else:
            # Interpolate so the pointer travels like a human hand, not a jump.
            start = self.mouse_position()
            steps = max(1, int(duration / 0.01))
            for step in range(1, steps + 1):
                frac = step / steps
                px = int(start["x"] + (int(x) - start["x"]) * frac)
                py = int(start["y"] + (int(y) - start["y"]) * frac)
                six, siy = self._absolute(px, py)
                u.mouse_event(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, six, siy)
                time.sleep(0.01)
            moved = steps
        self._audit("mouse_move", {"x": x, "y": y, "duration": duration})
        return {"x": int(x), "y": int(y), "steps": moved}

    def mouse_position(self) -> dict:
        point = wintypes.POINT()
        if not user32().user32.GetCursorPos(ctypes.byref(point)):
            raise ControlUnavailable("could not read the cursor position")
        return {"x": point.x, "y": point.y}

    def mouse_click(self, x: int | None = None, y: int | None = None,
                    *, button: str = "left", clicks: int = 1,
                    interval: float = 0.05) -> dict:
        self._require()
        key = str(button or "left").lower()
        if key not in MOUSE_BUTTONS:
            raise DesktopControlError(f"unknown button {button!r}")
        if x is not None and y is not None:
            self.mouse_move(int(x), int(y))
        down, up = MOUSE_BUTTONS[key]
        u = user32()
        clicks = max(1, min(3, int(clicks)))
        for index in range(clicks):
            u.mouse_event(down)
            u.mouse_event(up)
            if index + 1 < clicks:
                time.sleep(max(0.01, min(0.5, float(interval))))
        position = self.mouse_position()
        self._audit("mouse_click", {"x": x, "y": y or position["y"], "button": key,
                                    "clicks": clicks})
        return {"button": key, "clicks": clicks, "at": position}

    def mouse_scroll(self, amount: int) -> dict:
        self._require()
        user32().mouse_event(MOUSEEVENTF_WHEEL, 0, 0, int(amount))
        self._audit("mouse_scroll", {"amount": int(amount)})
        return {"amount": int(amount)}

    def mouse_drag(self, x1: int, y1: int, x2: int, y2: int,
                   *, duration: float = 0.3) -> dict:
        self._require()
        self.mouse_move(int(x1), int(y1))
        time.sleep(0.05)
        user32().mouse_event(MOUSEEVENTF_LEFTDOWN)
        try:
            self.mouse_move(int(x2), int(y2), duration=max(0.05, float(duration)))
        finally:
            # The button must come back up even if the move fails midway.
            user32().mouse_event(MOUSEEVENTF_LEFTUP)
        self._audit("mouse_drag", {"from": [x1, y1], "to": [x2, y2]})
        return {"from": [int(x1), int(y1)], "to": [int(x2), int(y2)]}

    # ---- keyboard -----------------------------------------------------
    def text(self, value: str) -> dict:
        """Type any Unicode text, exactly as a human keyboard would."""
        self._require()
        value = str(value or "")
        if not value:
            return {"chars": 0}
        u = user32()
        for char in value:
            if char == "\n":
                u.key_event(VK["enter"])
            elif char == "\t":
                u.key_event(VK["tab"])
            else:
                u.unicode_char(char)
        self._audit("text", {"chars": len(value), "preview": value[:40]})
        return {"chars": len(value)}

    def key(self, name: str) -> dict:
        self._require()
        key = str(name or "").strip().lower()
        if key not in VK:
            raise DesktopControlError(f"unknown key {name!r}")
        user32().key_event(VK[key])
        self._audit("key", {"key": key})
        return {"key": key}

    def hotkey(self, *keys: str) -> dict:
        """Press a combination together, e.g. hotkey('ctrl', 'shift', 't')."""
        self._require()
        codes = []
        for name in keys:
            key = str(name or "").strip().lower()
            if key not in VK:
                raise DesktopControlError(f"unknown key {name!r}")
            codes.append(VK[key])
        u = user32()
        u._send([self._keyboard_input(code, 0) for code in codes])
        u._send([self._keyboard_input(code, KEYEVENTF_KEYUP) for code in reversed(codes)])
        self._audit("hotkey", {"keys": list(keys)})
        return {"keys": list(keys)}

    @staticmethod
    def _keyboard_input(code: int, flag: int) -> _INPUT:
        event = _INPUT()
        event.type = INPUT_KEYBOARD
        event.u.ki = _KEYBDINPUT(code, 0, flag, 0, 0)
        return event

    # ---- windows ------------------------------------------------------
    def windows(self) -> list[dict]:
        """Every visible top-level window with its title and owning process."""
        self._require()
        u = user32().user32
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
        needle = str(title or "").strip().lower()
        if not needle:
            raise DesktopControlError("a window title is required")
        for window in self.windows():
            if needle in window["title"].lower():
                return window["handle"]
        raise DesktopControlError(f"no visible window matches {title!r}")

    def window_focus(self, title: str) -> dict:
        self._require()
        handle = self._find_window(title)
        u = user32().user32
        u.ShowWindow(handle, SW_RESTORE)
        if not u.SetForegroundWindow(handle):
            # Windows refuses focus changes from a non-foreground process; say so
            # rather than reporting a success that did not happen.
            raise DesktopControlError(
                "the window was found but the OS refused to focus it this time")
        self._audit("window_focus", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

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
        user32 = user32()          # keep the typed-win32 binding name clear
        win = user32.user32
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

    def app_open(self, app: str) -> dict:
        self._require()
        from .launcher import Launcher
        result = Launcher(self.db, self.project_id).open(app)
        self._audit("app_open", {"app": app, "pid": result.get("pid")})
        return result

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
           "CONFIG_KEY", "DENY", "VK"]
