"""X11 (Xorg) implementation of ZEUS's human-equivalent desktop control.

This module is the Linux counterpart of the Win32 layer in ``desktop_control.py``.
It uses ``libX11`` and the ``XTEST`` extension directly through ``ctypes``, so
there is no hidden dependency beyond the X server itself.  Every action goes
through the same approval gate, target verification and audit path as on
Windows; only the OS-level input primitives differ.

The keyboard path types a character by its keysym.  Printable characters that
already live in the active keyboard mapping are sent straight through
``XTestFakeKeyEvent`` (with Shift applied when the character is the shifted
level), which preserves case and punctuation and needs no layout remapping.
Characters outside the active mapping are bound to a spare keycode with
``XChangeKeyboardMapping`` for the duration of the action and restored
afterwards, so arbitrary Unicode is typed exactly as written.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from zeus.desktop_control import (
    DesktopControl, DesktopControlError, ControlUnavailable, Target, IS_WINDOWS,
)

_IS_LINUX = sys.platform.startswith("linux")
_X_DISPLAY = os.environ.get("DISPLAY", ":0")

# ctypes aliases
_c_int = ctypes.c_int
_c_uint = ctypes.c_uint
_c_long = ctypes.c_long
_c_ulong = ctypes.c_ulong
_c_char_p = ctypes.c_char_p
_c_void_p = ctypes.c_void_p
_c_ushort = ctypes.c_ushort

# X11 constants
_CurrentTime = 0
_RevertToParent = 2
_IsViewable = 2
_Success = 0
_Button1 = 1
_Button4 = 4
_Button5 = 5
_ClientMessage = 33
_SubstructureNotifyMask = 1 << 19
_SubstructureRedirectMask = 1 << 20
_NET_WM_STATE_ADD = 1
_NET_WM_STATE_REMOVE = 0
_XK_Shift_L = 0xffe1
_XK_Control_L = 0xffe3
_XK_Alt_L = 0xffe9
_XK_Super_L = 0xffeb
_XK_Return = 0xff0d
_XK_Tab = 0xff09
_XK_Escape = 0xff1b
_XK_BackSpace = 0xff08
_XK_Delete = 0xffff
_XK_Home = 0xff50
_XK_Left = 0xff51
_XK_Up = 0xff52
_XK_Right = 0xff53
_XK_Down = 0xff54
_XK_Page_Up = 0xff55
_XK_Page_Down = 0xff56
_XK_End = 0xff57
_XK_Insert = 0xff63
_XK_Space = 0x0020

_NAME_TO_KEYSYM = {
    "backspace": _XK_BackSpace, "tab": _XK_Tab, "enter": _XK_Return,
    "return": _XK_Return, "esc": _XK_Escape, "escape": _XK_Escape,
    "space": _XK_Space, "delete": _XK_Delete, "del": _XK_Delete,
    "insert": _XK_Insert, "home": _XK_Home, "end": _XK_End,
    "pageup": _XK_Page_Up, "pagedown": _XK_Page_Down,
    "left": _XK_Left, "up": _XK_Up, "right": _XK_Right, "down": _XK_Down,
    "shift": _XK_Shift_L, "ctrl": _XK_Control_L, "control": _XK_Control_L,
    "alt": _XK_Alt_L, "win": _XK_Super_L, "super": _XK_Super_L,
    "f1": 0xffbe, "f2": 0xffbf, "f3": 0xffc0, "f4": 0xffc1,
    "f5": 0xffc2, "f6": 0xffc3, "f7": 0xffc4, "f8": 0xffc5,
    "f9": 0xffc6, "f10": 0xffc7, "f11": 0xffc8, "f12": 0xffc9,
}

# letter keysyms are just their ASCII code; digits too.
for _c in "abcdefghijklmnopqrstuvwxyz":
    _NAME_TO_KEYSYM[_c] = ord(_c)
for _d in "0123456789":
    _NAME_TO_KEYSYM[_d] = ord(_d)


class _XTextProperty(ctypes.Structure):
    _fields_ = [("value", ctypes.POINTER(ctypes.c_ubyte)),
                ("encoding", _c_ulong),
                ("format", _c_int),
                ("nitems", _c_ulong),
                ("bytes_after", _c_ulong)]


class _XClassHint(ctypes.Structure):
    _fields_ = [("res_name", ctypes.c_char_p),
                ("res_class", ctypes.c_char_p)]


class _XClientMessage(ctypes.Structure):
    # 96-byte XClientMessageEvent layout; the full XEvent union is 192 bytes.
    _fields_ = [("type", _c_int),
                ("serial", _c_ulong),
                ("send_event", _c_int),
                ("display", _c_void_p),
                ("window", _c_ulong),
                ("message_type", _c_ulong),
                ("format", _c_int),
                ("data", _c_long * 5)]


#: Explicit ctypes prototypes for every Xlib/Xtst call this module makes.
#: ctypes defaults every unset restype to ``c_int`` and accepts no pointer
#: prototypes, so on a 64-bit display both returned pointers (Display*,
#: Window, KeySym*) and pointer arguments were truncated to 32 bits. The
#: result was a segfault in the first Xlib call on a worker thread.
_X11_SIGNATURES = {
    "XOpenDisplay": ([ctypes.c_char_p], ctypes.c_void_p),
    "XCloseDisplay": ([ctypes.c_void_p], ctypes.c_int),
    "XDefaultScreen": ([ctypes.c_void_p], ctypes.c_int),
    "XDefaultRootWindow": ([ctypes.c_void_p], ctypes.c_ulong),
    "XDisplayWidth": ([ctypes.c_void_p, ctypes.c_int], ctypes.c_int),
    "XDisplayHeight": ([ctypes.c_void_p, ctypes.c_int], ctypes.c_int),
    "XInternAtom": ([ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int], ctypes.c_ulong),
    "XFree": ([ctypes.c_void_p], ctypes.c_int),
    "XGetWindowProperty": (
        [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long,
         ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
         ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
         ctypes.POINTER(ctypes.c_void_p)], ctypes.c_int),
    "XGetWindowAttributes": ([ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p],
                             ctypes.c_int),
    "XQueryTree": (
        [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
         ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)),
         ctypes.POINTER(ctypes.c_uint)], ctypes.c_int),
    "XDisplayKeycodes": ([ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                          ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
    "XGetKeyboardMapping": ([ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_int,
                             ctypes.POINTER(ctypes.c_int)], ctypes.c_void_p),
    "XChangeKeyboardMapping": ([ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                ctypes.POINTER(ctypes.c_long), ctypes.c_int],
                               ctypes.c_int),
    "XKeysymToKeycode": ([ctypes.c_void_p, ctypes.c_ulong], ctypes.c_ubyte),
    "XStringToKeysym": ([ctypes.c_char_p], ctypes.c_ulong),
    "XQueryKeymap": ([ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int),
    "XQueryPointer": (
        [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
         ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_uint)],
        ctypes.c_int),
    "XFlush": ([ctypes.c_void_p], ctypes.c_int),
    "XSync": ([ctypes.c_void_p, ctypes.c_int], ctypes.c_int),
    "XRaiseWindow": ([ctypes.c_void_p, ctypes.c_ulong], ctypes.c_int),
    "XSetInputFocus": ([ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
                        ctypes.c_ulong], ctypes.c_int),
    "XSendEvent": ([ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long,
                    ctypes.c_void_p], ctypes.c_int),
    "XMapWindow": ([ctypes.c_void_p, ctypes.c_ulong], ctypes.c_int),
    "XIconifyWindow": ([ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int], ctypes.c_int),
    "XMoveResizeWindow": ([ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
                           ctypes.c_int, ctypes.c_uint, ctypes.c_uint],
                          ctypes.c_int),
    "XGetGeometry": (
        [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
         ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
         ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)],
        ctypes.c_int),
    "XGetInputFocus": ([ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
                        ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
    "XInitThreads": ([], ctypes.c_int),
}

_XTST_SIGNATURES = {
    "XTestQueryExtension": (
        [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
         ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
    "XTestFakeMotionEvent": (
        [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong],
        ctypes.c_int),
    "XTestFakeButtonEvent": (
        [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong],
        ctypes.c_int),
    "XTestFakeKeyEvent": (
        [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong],
        ctypes.c_int),
}


def _declare_signatures(library, table) -> None:
    for name, (argtypes, restype) in table.items():
        fn = getattr(library, name, None)
        if fn is None:
            continue
        try:
            fn.argtypes = argtypes
            fn.restype = restype
        except Exception:
            pass


class _X11:
    """Cached connection to the X server plus primitive input operations."""

    def __init__(self):
        self.x = ctypes.CDLL("libX11.so.6")
        self.tst = ctypes.CDLL("libXtst.so.6")
        _declare_signatures(self.x, _X11_SIGNATURES)
        _declare_signatures(self.tst, _XTST_SIGNATURES)
        # Xlib is not thread-safe unless told so; ZEUS calls into it from the
        # worker thread that runs a gated desktop action.
        try:
            self.x.XInitThreads()
        except Exception:
            pass
        self.display = self.x.XOpenDisplay(_X_DISPLAY.encode())
        if not self.display:
            raise ControlUnavailable("no X11 display reachable (DISPLAY=%r)" % _X_DISPLAY)
        ev = ctypes.c_int(); er = ctypes.c_int()
        maj = ctypes.c_int(); mn = ctypes.c_int()
        if not self.tst.XTestQueryExtension(self.display, ctypes.byref(ev), ctypes.byref(er),
                                            ctypes.byref(maj), ctypes.byref(mn)):
            raise ControlUnavailable("XTEST extension unavailable")
        self._screen = self.x.XDefaultScreen(self.display)
        self.root = self.x.XDefaultRootWindow(self.display)
        self.width = self.x.XDisplayWidth(self.display, self._screen)
        self.height = self.x.XDisplayHeight(self.display, self._screen)
        self._wm_state = self._atom("WM_STATE")
        self._net_wm_name = self._atom("_NET_WM_NAME")
        self._net_wm_pid = self._atom("_NET_WM_PID")
        self._net_active = self._atom("_NET_ACTIVE_WINDOW")
        self._net_wm_state = self._atom("_NET_WM_STATE")
        self._net_maximized_vert = self._atom("_NET_WM_STATE_MAXIMIZED_VERT")
        self._net_maximized_horz = self._atom("_NET_WM_STATE_MAXIMIZED_HORZ")
        self._net_client_list = self._atom("_NET_CLIENT_LIST")
        self._wm_delete = self._atom("WM_DELETE_WINDOW")
        self._wm_protocols = self._atom("WM_PROTOCOLS")
        self._utf8 = self._atom("UTF8_STRING")
        self._cardinal = self._atom("CARDINAL")
        self._min_kc, self._max_kc = ctypes.c_int(), ctypes.c_int()
        self.x.XDisplayKeycodes(self.display, ctypes.byref(self._min_kc), ctypes.byref(self._max_kc))
        self._keysyms_per_keycode = ctypes.c_int()
        self._keymap_cache = None
        self._window_cache = None
        self._window_cache_at = 0.0

    def _atom(self, name):
        return self.x.XInternAtom(self.display, name.encode(), False)

    def _free(self, ptr):
        if ptr:
            self.x.XFree(ptr)

    def _get_property(self, window, prop, req_type, long_length=1024):
        actual_type = _c_ulong()
        actual_format = _c_int()
        nitems = _c_ulong()
        bytes_after = _c_ulong()
        prop_ptr = ctypes.c_void_p()
        status = self.x.XGetWindowProperty(
            self.display, window, prop, 0, long_length, False, req_type,
            ctypes.byref(actual_type), ctypes.byref(actual_format),
            ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr))
        if status != _Success or not prop_ptr.value or nitems.value == 0:
            if prop_ptr.value:
                self._free(prop_ptr.value)
            return None, None, 0
        data = None
        if actual_format.value == 8:
            data = ctypes.string_at(prop_ptr.value, nitems.value)
        elif actual_format.value == 32:
            data = list(ctypes.cast(prop_ptr.value, ctypes.POINTER(_c_long))[:nitems.value])
        elif actual_format.value == 16:
            data = list(ctypes.cast(prop_ptr.value, ctypes.POINTER(ctypes.c_short))[:nitems.value])
        self._free(prop_ptr.value)
        return data, actual_type.value, actual_format.value

    def _title_of_window(self, window):
        data, typ, fmt = self._get_property(window, self._net_wm_name, self._utf8, 256)
        if data and isinstance(data, bytes):
            try:
                return data.split(b"\x00", 1)[0].decode("utf-8", "replace")
            except Exception:
                pass
        return ""

    def _pid_of_window(self, window):
        data, typ, fmt = self._get_property(window, self._net_wm_pid, self._cardinal, 1)
        if data and isinstance(data, list) and data:
            return int(data[0])
        return 0

    def _class_of_window(self, window):
        # XGetClassHint's freeing is crash-prone on this build; class is only
        # cosmetic, so skip it.
        return ""

    def _map_state(self, window):
        attrs = ctypes.create_string_buffer(96)  # XWindowAttributes ~96 bytes
        # Use XGetWindowAttributes with proper struct; fields we only need map_state (int at offset ~...)
        # XWindowAttributes: x(int), y(int), width(int), height(int), border_width(int), depth(int),
        # visual(ptr), root(Window), class(int), bit_gravity(int), win_gravity(int), backing_store(int),
        # backing_planes(ulong), backing_pixel(ulong), save_under(Bool), colormap(Colormap),
        # map_installed(Bool), map_state(int), all_event_masks(long), your_event_mask(long),
        # do_not_propagate_mask(long), override_redirect(Bool), screen(ptr)
        # map_state is at a known offset; safer: parse with ctypes struct.
        class _XA(ctypes.Structure):
            _fields_ = [("x", _c_int), ("y", _c_int), ("width", _c_int), ("height", _c_int),
                        ("border_width", _c_int), ("depth", _c_int), ("visual", _c_void_p),
                        ("root", _c_ulong), ("c_class", _c_int), ("bit_gravity", _c_int),
                        ("win_gravity", _c_int), ("backing_store", _c_int),
                        ("backing_planes", _c_ulong), ("backing_pixel", _c_ulong),
                        ("save_under", _c_int), ("colormap", _c_ulong), ("map_installed", _c_int),
                        ("map_state", _c_int), ("all_event_masks", _c_long),
                        ("your_event_mask", _c_long), ("do_not_propagate_mask", _c_long),
                        ("override_redirect", _c_int), ("screen", _c_void_p)]
        a = _XA()
        if self.x.XGetWindowAttributes(self.display, window, ctypes.byref(a)):
            return a.map_state
        return 0

    def _client_windows(self):
        data, typ, fmt = self._get_property(self.root, self._net_client_list, 0x1f, 1024)  # XA_WINDOW=31
        # _NET_CLIENT_LIST is type WINDOW (33? actually XA_WINDOW = 31? no, XA_WINDOW atom = 31? XA_WINDOW is 31? Standard: XA_WINDOW = 31? Let me check: XA_INTEGER=6, XA_WINDOW=31? Actually XA_WINDOW = 31? Let me just use req_type=0 (AnyPropertyType) by passing 0.
        # Re-fetch with req_type=0 to be safe.
        data, typ, fmt = self._get_property(self.root, self._net_client_list, 0, 1024)
        if data and isinstance(data, list):
            return list(data)
        # fallback: XQueryTree direct children
        children = ctypes.POINTER(_c_ulong)()
        n = _c_uint()
        root_ret = _c_ulong(); parent_ret = _c_ulong()
        if self.x.XQueryTree(self.display, self.root, ctypes.byref(root_ret),
                             ctypes.byref(parent_ret), ctypes.byref(children), ctypes.byref(n)):
            result = list(children[:n.value]) if children else []
            if children:
                self.x.XFree(children)
            return result
        return []

    def _keyboard_mapping(self):
        if self._keymap_cache is not None:
            return self._keymap_cache
        min_kc = self._min_kc.value
        max_kc = self._max_kc.value
        nkc = max_kc - min_kc + 1
        kpk = ctypes.c_int()
        keysyms = self.x.XGetKeyboardMapping(self.display, min_kc, nkc, ctypes.byref(kpk))
        per = kpk.value if kpk.value > 0 else 1
        # keysyms is a flat array of nkc*per KeySym (unsigned long)
        flat = ctypes.cast(keysyms, ctypes.POINTER(_c_ulong)) if keysyms else None
        mapping = {}  # keysym -> (keycode, level)
        scratch = None
        for i in range(nkc):
            kc = min_kc + i
            levels = []
            for j in range(per):
                if flat is not None:
                    levels.append(flat[i * per + j])
            all_zero = all(v == 0 for v in levels)
            if scratch is None and all_zero:
                scratch = kc
            for level, ks in enumerate(levels):
                if ks and ks not in mapping:
                    mapping[ks] = (kc, level)
        self.x.XFree(keysyms)
        if scratch is None:
            scratch = max_kc
        self._keymap_cache = (mapping, min_kc, max_kc, per, scratch)
        return self._keymap_cache

    def _flush(self):
        self.x.XFlush(self.display)

    def screen(self):
        return (self.width, self.height)

    def interactive(self):
        return True

    def modifiers_held(self):
        # XQueryKeymap bitmap; check shift/ctrl/alt keycodes.
        keymap = (ctypes.c_ubyte * 32)()
        self.x.XQueryKeymap(self.display, keymap)
        mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
        held = 0
        for ks in (_XK_Shift_L, _XK_Control_L, _XK_Alt_L, _XK_Super_L):
            if ks in mapping:
                kc, _ = mapping[ks]
                byte = keymap[kc // 8]
                bit = 1 << (kc % 8)
                if byte & bit:
                    held += 1
        return held

    def pointer_position(self):
        root_ret = _c_ulong(); child_ret = _c_ulong()
        root_x = ctypes.c_int(); root_y = ctypes.c_int()
        win_x = ctypes.c_int(); win_y = ctypes.c_int()
        mask = ctypes.c_uint()
        self.x.XQueryPointer(self.display, self.root, ctypes.byref(root_ret), ctypes.byref(child_ret),
                            ctypes.byref(root_x), ctypes.byref(root_y), ctypes.byref(win_x),
                            ctypes.byref(win_y), ctypes.byref(mask))
        return (root_x.value, root_y.value)

    def pointer_move(self, x, y):
        self.tst.XTestFakeMotionEvent(self.display, self._screen, int(x), int(y), 0)
        self._flush()

    def pointer_button(self, button, down):
        self.tst.XTestFakeButtonEvent(self.display, button, 1 if down else 0, 0)
        self._flush()

    def pointer_click(self, button, clicks, interval):
        for i in range(clicks):
            self.tst.XTestFakeButtonEvent(self.display, button, 1, 0)
            self.tst.XTestFakeButtonEvent(self.display, button, 0, 0)
            if i + 1 < clicks:
                time.sleep(interval)
        self._flush()

    def pointer_scroll(self, amount):
        # positive amount = scroll up
        btn = _Button4 if amount > 0 else _Button5
        for _ in range(abs(int(amount))):
            self.tst.XTestFakeButtonEvent(self.display, btn, 1, 0)
            self.tst.XTestFakeButtonEvent(self.display, btn, 0, 0)
        self._flush()

    def pointer_drag(self, x1, y1, x2, y2, duration):
        self.pointer_move(x1, y1)
        self.pointer_button(1, True)
        time.sleep(0.05)
        # glide
        import time as _t
        steps = max(1, int(duration / 0.01)) if duration > 0 else 1
        for step in range(1, steps + 1):
            frac = step / steps
            px = int(x1 + (x2 - x1) * frac)
            py = int(y1 + (y2 - y1) * frac)
            self.pointer_move(px, py)
            time.sleep(0.01 if duration > 0 else 0)
        self.pointer_button(1, False)
        self._flush()

    def _keysym_for_char(self, ch):
        cp = ord(ch)
        if cp < 0x100:
            return cp  # Latin-1 keysym
        return 0x01000000 | cp

    def _find_keycode(self, keysym):
        mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
        for ks, (kc, level) in mapping.items():
            if ks == keysym:
                return kc, (level % 2 == 1)
        return None, False

    def _type_char(self, ch):
        if ch == "\r":
            return
        if ch == "\n":
            self.tap_key("enter")
            return
        if ch == "\t":
            self.tap_key("tab")
            return
        keysym = self._keysym_for_char(ch)
        kc, need_shift = self._find_keycode(keysym)
        if kc is None:
            # remap scratch keycode
            mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
            self.x.XChangeKeyboardMapping(self.display, scratch, 1, ctypes.pointer(_c_long(keysym)), 1)
            self.x.XSync(self.display, False)
            kc = scratch
            need_shift = False
        if need_shift:
            shift_kc = self._keysym_to_keycode(_XK_Shift_L)
            if shift_kc:
                self.tst.XTestFakeKeyEvent(self.display, shift_kc, True, 0)
        self.tst.XTestFakeKeyEvent(self.display, kc, True, 0)
        self.tst.XTestFakeKeyEvent(self.display, kc, False, 0)
        if need_shift:
            shift_kc = self._keysym_to_keycode(_XK_Shift_L)
            if shift_kc:
                self.tst.XTestFakeKeyEvent(self.display, shift_kc, False, 0)
        # flush once at the end of type_text, not per char

    def _keysym_to_keycode(self, keysym):
        mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
        for ks, (kc, level) in mapping.items():
            if ks == keysym:
                return kc
        return self.x.XKeysymToKeycode(self.display, keysym)

    def type_text(self, value):
        # rebuild mapping once
        self._keymap_cache = None
        self._keyboard_mapping()
        for ch in value:
            self._type_char(ch)
        # restore scratch keycode to NoSymbol
        mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
        self.x.XChangeKeyboardMapping(self.display, scratch, 1, ctypes.pointer(_c_long(0)), 1)
        self._flush()

    def tap_key(self, name):
        ks = _NAME_TO_KEYSYM.get(name.lower())
        if ks is None:
            # try XStringToKeysym for named keys
            ks = self.x.XStringToKeysym(name.encode())
        if not ks:
            raise DesktopControlError(f"unknown key {name!r}")
        kc = self._keysym_to_keycode(ks)
        if not kc:
            raise DesktopControlError(f"key not mapped on this keyboard: {name!r}")
        # determine shift
        mapping, min_kc, max_kc, per, scratch = self._keyboard_mapping()
        shift = False
        # check if keycode has keysym only at shifted level
        # find level index in mapping
        for k, v in mapping.items():
            if v[0] == kc and v[1] == 1 and k == ks:
                shift = True
        shift_kc = self._keysym_to_keycode(_XK_Shift_L)
        if shift and shift_kc:
            self.tst.XTestFakeKeyEvent(self.display, shift_kc, True, 0)
        self.tst.XTestFakeKeyEvent(self.display, kc, True, 0)
        self.tst.XTestFakeKeyEvent(self.display, kc, False, 0)
        if shift and shift_kc:
            self.tst.XTestFakeKeyEvent(self.display, shift_kc, False, 0)
        self._flush()

    def tap_hotkey(self, names):
        # resolve to keycodes
        items = []
        for name in names:
            ks = _NAME_TO_KEYSYM.get(name.lower())
            if ks is None:
                ks = self.x.XStringToKeysym(name.encode())
            if not ks:
                raise DesktopControlError(f"unknown key {name!r} in hotkey")
            kc = self._keysym_to_keycode(ks)
            if not kc:
                raise DesktopControlError(f"key not mapped: {name!r}")
            items.append((name, kc))
        for _, kc in items:
            self.tst.XTestFakeKeyEvent(self.display, kc, True, 0)
        self._flush()
        for _, kc in reversed(items):
            self.tst.XTestFakeKeyEvent(self.display, kc, False, 0)
        self._flush()

    def _client_list(self):
        data, typ, fmt = self._get_property(self.root, self._net_client_list, 0, 256)
        if data and isinstance(data, list):
            return list(data)
        # fallback
        children = ctypes.POINTER(_c_ulong)()
        n = _c_uint()
        root_ret = _c_ulong(); parent_ret = _c_ulong()
        if self.x.XQueryTree(self.display, self.root, ctypes.byref(root_ret),
                             ctypes.byref(parent_ret), ctypes.byref(children), ctypes.byref(n)):
            res = list(children[:n.value]) if children else []
            if children:
                self.x.XFree(children)
            return res
        return []

    def list_windows(self):
        result = []
        for w in self._client_list():
            if self._map_state(w) != _IsViewable:
                continue
            title = self._title_of_window(w)
            if not title.strip():
                continue
            result.append({"handle": int(w), "title": title,
                          "class": self._class_of_window(w), "pid": self._pid_of_window(w)})
        return result

    def foreground_window(self):
        focus = _c_ulong()
        revert = ctypes.c_int()
        self.x.XGetInputFocus(self.display, ctypes.byref(focus), ctypes.byref(revert))
        return int(focus.value or 0)

    def focus_window(self, handle):
        # XRaise + _NET_ACTIVE_WINDOW + XSetInputFocus
        self.x.XRaiseWindow(self.display, handle)
        # _NET_ACTIVE_WINDOW client message to root
        buf = ctypes.create_string_buffer(192)
        ev = ctypes.cast(buf, ctypes.POINTER(_XClientMessage)).contents
        ev.type = _ClientMessage
        ev.serial = 0
        ev.send_event = True
        ev.display = self.display
        ev.window = handle
        ev.message_type = self._net_active
        ev.format = 32
        ev.data[0] = 1  # source indication: application
        ev.data[1] = ctypes.c_long(0).value  # timestamp (CurrentTime-ish)
        ev.data[2] = 0
        ev.data[3] = 0
        ev.data[4] = 0
        self.x.XSendEvent(self.display, self.root, False,
                          _SubstructureNotifyMask | _SubstructureRedirectMask, buf)
        self.x.XSetInputFocus(self.display, handle, _RevertToParent, _CurrentTime)
        self._flush()
        # verify
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            fh = self.foreground_window()
            if fh == handle:
                return True
            time.sleep(0.03)
        return (self.foreground_window() == handle)

    def restore_window(self, handle):
        # un-minimize: map window
        self.x.XMapWindow(self.display, handle) if hasattr(self.x, "XMapWindow") else None
        self._flush()

    def minimize_window(self, handle):
        self.x.XIconifyWindow(self.display, handle, self._screen)
        self._flush()

    def maximize_window(self, handle):
        buf = ctypes.create_string_buffer(192)
        ev = ctypes.cast(buf, ctypes.POINTER(_XClientMessage)).contents
        ev.type = _ClientMessage
        ev.serial = 0
        ev.send_event = True
        ev.display = self.display
        ev.window = handle
        ev.message_type = self._net_wm_state
        ev.format = 32
        ev.data[0] = _NET_WM_STATE_ADD
        ev.data[1] = self._net_maximized_vert
        ev.data[2] = self._net_maximized_horz
        ev.data[3] = 1
        ev.data[4] = 0
        self.x.XSendEvent(self.display, self.root, False,
                          _SubstructureNotifyMask | _SubstructureRedirectMask, buf)
        self._flush()

    def close_window(self, handle):
        # WM_DELETE_WINDOW client message
        buf = ctypes.create_string_buffer(192)
        ev = ctypes.cast(buf, ctypes.POINTER(_XClientMessage)).contents
        ev.type = _ClientMessage
        ev.serial = 0
        ev.send_event = True
        ev.display = self.display
        ev.window = handle
        ev.message_type = self._wm_protocols
        ev.format = 32
        ev.data[0] = self._wm_delete
        ev.data[1] = _CurrentTime
        ev.data[2] = 0
        ev.data[3] = 0
        ev.data[4] = 0
        self.x.XSendEvent(self.display, handle, False, 0, buf)
        self._flush()

    def move_window(self, handle, x, y, width, height):
        if width <= 0 or height <= 0:
            # query current
            root = _c_ulong(); rx = ctypes.c_int(); ry = ctypes.c_int()
            rw = ctypes.c_uint(); rh = ctypes.c_uint(); bw = ctypes.c_uint(); depth = ctypes.c_uint()
            self.x.XGetGeometry(self.display, handle, ctypes.byref(root), ctypes.byref(rx),
                                ctypes.byref(ry), ctypes.byref(rw), ctypes.byref(rh),
                                ctypes.byref(bw), ctypes.byref(depth))
            width = width or int(rw.value)
            height = height or int(rh.value)
        self.x.XMoveResizeWindow(self.display, handle, int(x), int(y), int(width), int(height))
        self._flush()

    def window_title(self, handle):
        return self._title_of_window(handle)

    def window_pid(self, handle):
        return self._pid_of_window(handle)

    def screenshot(self, path, region):
        from PIL import ImageGrab
        box = None
        if isinstance(region, (tuple, list)) and len(region) == 4:
            box = tuple(int(v) for v in region)
        elif region:
            parts = [int(p) for p in re.split(r"[, x]+", str(region).strip()) if p]
            if len(parts) != 4:
                raise DesktopControlError("region must be 'x,y,width,height'")
            x, y, w, h = parts
            box = (x, y, x + w, y + h)
        destination = Path(path) if path else None
        if destination is None:
            return {"path": None}
        destination.parent.mkdir(parents=True, exist_ok=True)
        t0 = time.perf_counter()
        try:
            image = ImageGrab.grab(bbox=box, xdisplay=_X_DISPLAY)
        except TypeError:
            image = ImageGrab.grab(bbox=box)
        image.save(str(destination), "PNG")
        return {"path": str(destination), "width": image.width, "height": image.height,
                "ms": round((time.perf_counter() - t0) * 1000, 1)}


# cached singleton
_X_INSTANCE = None


def x11_backend():
    global _X_INSTANCE
    if _X_INSTANCE is None:
        _X_INSTANCE = _X11()
    return _X_INSTANCE


class X11Control(DesktopControl):
    """DesktopControl whose OS primitives are provided by X11."""

    def __init__(self, db=None, config=None, project_id="", *, approval_timeout=0.0):
        super().__init__(db, config, project_id, approval_timeout=approval_timeout)
        self._x = x11_backend()

    def _os(self):
        return self._x

    # ---- status ----
    def status(self):
        x = self._os()
        screen = x.screen()
        return {
            "enabled": self.enabled(),
            "platform": sys.platform,
            "supported": True,
            "interactive_session": x.interactive(),
            "screen": {"width": screen[0], "height": screen[1]},
            "actions": ["mouse_move", "mouse_click", "mouse_drag", "mouse_scroll",
                        "text", "key", "hotkey", "window_list", "window_focus",
                        "window_minimize", "window_maximize", "window_close",
                        "window_move", "app_open", "command",
                        "process_list", "process_kill"],
            "denylist": list(__import__("zeus.desktop_control", fromlist=["DENY"]).DENY),
            "accuracy": {
                "target_required": True,
                "target_verified": "the window title is read back from the OS "
                                   "after the focus request, before any input",
                "case_preserved": True,
                "layout_independent_text": True,
            },
        }

    # ---- windows ----
    def windows(self):
        self._require()
        return self._os().list_windows()

    def _title_of(self, handle):
        return self._os().window_title(handle)

    def _pid_of(self, handle):
        return self._os().window_pid(handle)

    def foreground(self):
        self._require()
        h = self._os().foreground_window()
        return {"handle": h, "title": self._os().window_title(h) if h else "",
                "pid": self._os().window_pid(h) if h else 0}

    def focus(self, target):
        self._require()
        wanted = Target.parse(target)
        if not wanted:
            raise DesktopControlError(NO_TARGET_REFUSED)
        row = self.resolve(wanted)
        # restore first if minimized
        try:
            self._os().restore_window(row["handle"])
        except Exception:
            pass
        ok = self._os().focus_window(row["handle"])
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            current = self._os().foreground_window()
            if int(current or 0) == row["handle"]:
                title = self._os().window_title(current)
                if not title or wanted.title.lower() in title.lower():
                    self._audit("window_focus", {"title": row["title"],
                                                 "handle": row["handle"]})
                    return {"handle": row["handle"], "title": title or row["title"],
                            "pid": row["pid"], "verified": True}
            time.sleep(0.03)
        if ok and self._os().foreground_window() == row["handle"]:
            title = self._os().window_title(row["handle"])
            self._audit("window_focus", {"title": row["title"], "handle": row["handle"]})
            return {"handle": row["handle"], "title": title or row["title"],
                    "pid": row["pid"], "verified": True}
        raise DesktopControlError(
            f"{row['title']!r} did not become the foreground window, so ZEUS will "
            "not type into whatever is in front")

    # ---- pointer ----
    def _absolute(self, x, y):
        return (int(x), int(y))

    def _glide(self, x, y, duration):
        x = int(x); y = int(y)
        if duration <= 0:
            self._os().pointer_move(x, y)
            return 1
        start = self.mouse_position()
        steps = max(1, int(duration / 0.01))
        for step in range(1, steps + 1):
            frac = step / steps
            px = int(start["x"] + (x - start["x"]) * frac)
            py = int(start["y"] + (y - start["y"]) * frac)
            self._os().pointer_move(px, py)
            time.sleep(0.01)
        return steps

    def mouse_position(self):
        self._require()
        x, y = self._os().pointer_position()
        return {"x": x, "y": y}

    def mouse_move(self, x, y, *, duration=0.0, target=None):
        self._require()
        self._prepare(target, "mouse_move")
        steps = self._glide(int(x), int(y), float(duration))
        self._audit("mouse_move", {"x": int(x), "y": int(y), "duration": duration})
        return {"x": int(x), "y": int(y), "steps": steps}

    def mouse_click(self, x=None, y=None, *, button="left", clicks=1,
                    interval=0.05, target=None):
        self._require()
        key = str(button or "left").lower()
        if key not in ("left", "right", "middle"):
            raise DesktopControlError(f"unknown button {button!r}")
        self._prepare(target, "mouse_click")
        if x is not None and y is not None:
            self._glide(int(x), int(y), 0.0)
        btn = {"left": 1, "middle": 2, "right": 3}[key]
        clicks = max(1, min(3, int(clicks)))
        for i in range(clicks):
            self._os().pointer_button(btn, True)
            self._os().pointer_button(btn, False)
            if i + 1 < clicks:
                time.sleep(max(0.01, min(0.5, float(interval))))
        pos = self.mouse_position()
        self._audit("mouse_click", {"x": x, "y": y, "button": key, "clicks": clicks})
        return {"button": key, "clicks": clicks, "at": pos}

    def mouse_scroll(self, amount, *, target=None):
        self._require()
        self._prepare(target, "mouse_scroll")
        self._os().pointer_scroll(int(amount))
        self._audit("mouse_scroll", {"amount": int(amount)})
        return {"amount": int(amount)}

    def mouse_drag(self, x1, y1, x2, y2, *, duration=0.3, target=None):
        self._require()
        self._prepare(target, "mouse_drag")
        self._glide(int(x1), int(y1), 0.0)
        time.sleep(0.05)
        self._os().pointer_button(1, True)
        try:
            self._glide(int(x2), int(y2), max(0.05, float(duration)))
        finally:
            self._os().pointer_button(1, False)
        self._audit("mouse_drag", {"from": [x1, y1], "to": [x2, y2]})
        return {"from": [int(x1), int(y1)], "to": [int(x2), int(y2)]}

    # ---- keyboard ----
    def text(self, value, *, target=None):
        self._require()
        value = str(value or "")
        if not value:
            self._prepare(target, "text")
            return {"chars": 0}
        row = self._prepare(target, "text")
        if self._os().modifiers_held():
            raise DesktopControlError(
                "a Shift/Ctrl/Alt key is held down on this keyboard, which "
                "would change what is typed; release it and act again "
                "(nothing was typed)")
        self._os().type_text(value)
        self._audit("text", {"chars": len(value), "preview": value[:40],
                             "window": row.get("title", "")})
        return {"chars": len(value), "lines": value.count("\n"),
                "window": row.get("title", ""), "handle": row.get("handle")}

    def key(self, name, *, target=None):
        self._require()
        key = str(name or "").strip().lower()
        self._prepare(target, "key")
        self._os().tap_key(key)
        self._audit("key", {"key": key})
        return {"key": name}

    def hotkey(self, *keys, target=None):
        self._require()
        names = [str(k or "").strip().lower() for k in keys]
        if not names:
            raise DesktopControlError("a hotkey needs at least one key")
        self._prepare(target, "hotkey")
        self._os().tap_hotkey(names)
        self._audit("hotkey", {"keys": names})
        return {"keys": names, "held": ["+".join(names)]}

    # ---- window ops ----
    def window_focus(self, title, pid=0):
        self._require()
        target = Target.parse(title)
        if pid:
            target = Target(target.title, pid)
        return self.focus(target)

    def window_minimize(self, title):
        self._require()
        row = self.resolve(Target.parse(title) if isinstance(title, str) else title)
        handle = row["handle"]
        self._os().minimize_window(handle)
        self._audit("window_minimize", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_maximize(self, title):
        self._require()
        row = self.resolve(Target.parse(title) if isinstance(title, str) else title)
        handle = row["handle"]
        self._os().maximize_window(handle)
        self._audit("window_maximize", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_close(self, title):
        self._require()
        row = self.resolve(Target.parse(title) if isinstance(title, str) else title)
        handle = row["handle"]
        self._os().close_window(handle)
        self._audit("window_close", {"title": title, "handle": handle})
        return {"handle": handle, "title": title}

    def window_move(self, title, x, y, width=None, height=None):
        self._require()
        row = self.resolve(Target.parse(title) if isinstance(title, str) else title)
        handle = row["handle"]
        # get current size if not given
        if width is None or height is None:
            import subprocess
        self._os().move_window(handle, x, y, width or 0, height or 0)
        self._audit("window_move", {"title": title, "x": x, "y": y})
        return {"handle": handle, "x": int(x), "y": int(y)}

    # ---- screenshot ----
    def screenshot(self, path="", *, region=""):
        self._require()
        from PIL import ImageGrab
        box = None
        if region:
            parts = [int(p) for p in re.split(r"[, x]+", region.strip()) if p]
            if len(parts) != 4:
                raise DesktopControlError("region must be 'x,y,width,height'")
            x, y, w, h = parts
            box = (x, y, x + w, y + h)
        destination = Path(path) if path else self._default_shot_path()
        destination.parent.mkdir(parents=True, exist_ok=True)
        res = self._os().screenshot(str(destination), box)
        self._audit("screenshot", {"path": str(destination), "region": region})
        return {"path": str(destination), "width": res["width"], "height": res["height"]}
