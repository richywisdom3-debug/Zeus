"""Regression: mouse_click/mouse_drag must press/release via pointer_button.

_X11.pointer_click(button, clicks, interval) performs full click cycles,
while press/release needs pointer_button(button, down). X11Control used to
call pointer_click(btn, True/False), raising TypeError at runtime.
"""
from __future__ import annotations

from zeus.desktop_x11 import X11Control


class _Recorder:
    def __init__(self):
        self.events = []

    def pointer_button(self, button, down):
        self.events.append((button, bool(down)))

    def pointer_click(self, *args, **kwargs):  # pragma: no cover - tripwire
        raise AssertionError("pointer_click must not be used for press/release")


def _control(recorder):
    ctl = object.__new__(X11Control)
    ctl._require = lambda *a, **k: None
    ctl._prepare = lambda *a, **k: None
    ctl._glide = lambda *a, **k: (0, 0)
    ctl._audit = lambda *a, **k: None
    ctl._os = lambda: recorder
    ctl.mouse_position = lambda: (0, 0)
    return ctl


def test_mouse_click_presses_and_releases():
    rec = _Recorder()
    _control(rec).mouse_click(button="left", clicks=2)
    assert rec.events == [(1, True), (1, False), (1, True), (1, False)]


def test_mouse_drag_holds_button_between_points():
    rec = _Recorder()
    _control(rec).mouse_drag(10, 10, 40, 50)
    assert rec.events == [(1, True), (1, False)]
