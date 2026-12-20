"""Unified desktop actions: multi-step combos, and the wake that lets them run."""
from __future__ import annotations

import json
import threading
import time

import pytest

from zeus.approval_channel import ApprovalChannel
from zeus.workspaces.assistant import _desktop_sequence, _typing_plan, _local_app


def test_combo_parses_open_type_key_screenshot():
    steps = _desktop_sequence(
        "open browser and go to example.com then press enter then screenshot")
    assert steps == [
        {"action": "open", "app": "browser"},
        {"action": "hotkey", "keys": ["ctrl", "l"], "title": ""},
        {"action": "text", "text": "example.com", "title": ""},
        {"action": "key", "name": "enter", "title": ""},
        {"action": "screenshot", "path": ""},
    ]


def test_combo_parses_comma_separated_actions():
    steps = _desktop_sequence("open chrome, type example.com, press enter")
    assert [step["action"] for step in steps] == ["open", "text", "key"]
    assert steps[1]["text"] == "example.com"


def test_combo_keeps_plain_and_inside_typed_text():
    steps = _desktop_sequence("open editor and type rock and roll then press enter")
    assert steps[1]["text"] == "rock and roll"
    assert steps[2] == {"action": "key", "name": "enter", "title": ""}


def test_combo_supports_hotkey_click_wait_and_focus():
    steps = _desktop_sequence(
        "open firefox and hotkey ctrl+l and click 100 200 and wait 2")
    assert [step["action"] for step in steps] == [
        "open", "hotkey", "mouse_click", "wait"]
    assert steps[1]["keys"] == ["ctrl", "l"]
    assert steps[2]["x"] == 100 and steps[2]["y"] == 200
    assert steps[3]["seconds"] == 2.0


def test_single_step_and_ordinary_text_are_not_combos():
    assert _desktop_sequence("open firefox") is None
    assert _desktop_sequence("type hello into the terminal window") is None
    assert _desktop_sequence("find vulnerabilities") is None
    assert _desktop_sequence("what is the scope?") is None
    # Existing simple paths still parse as before.
    assert _local_app("open firefox") == "firefox"
    assert _typing_plan("open notepad and type Hello, World!") == {
        "app": "notepad", "window": "", "text": "Hello, World!"}


class _FakeApi:
    def __init__(self):
        self.calls = []
        self.open_window = {"title": "Mozilla Firefox", "pid": 123, "handle": 1}

    def call(self, capability, method, **arguments):
        self.calls.append((capability, method, arguments))
        if method == "open_app":
            return {"app": arguments["app"], "label": "Web browser", "pid": 123,
                    "window": dict(self.open_window)}
        if method == "text":
            return {"chars": len(arguments.get("value", "")),
                    "window": arguments.get("title", "")}
        if method == "screenshot":
            return {"path": "/tmp/shot.png"}
        if method == "windows":
            return [dict(self.open_window)]
        return {"ok": True, "window": arguments.get("title", "")}


def _assistant(workspace, qapp, theme):
    from PySide6.QtCore import QObject, Signal
    from zeus.workspaces.assistant import AssistantWorkspace

    class _Context(QObject):
        theme_changed = Signal(object)

    ctx = _Context()
    ctx.config = workspace["config"]
    ctx.db = workspace["db"]
    ctx.project_id = workspace["project_id"]
    ctx.approvals = workspace["approvals"]
    ctx.theme = theme
    ctx.play = lambda name: None
    ctx.notify = lambda *a, **k: None
    ctx.project = lambda: workspace["db"].project(workspace["project_id"])
    ctx.findings = lambda limit=20: []
    ctx.api = _FakeApi()
    ctx.mission = None
    view = AssistantWorkspace(ctx)
    lines = []
    orig = view.view.append_line
    view.view.append_line = lambda text, kind="text", timestamp=True: (
        lines.append((kind, text)), orig(text, kind, timestamp))[1]
    return view, ctx, lines


def test_combo_runs_each_step_through_the_boundary(workspace, qapp, theme):
    view, ctx, lines = _assistant(workspace, qapp, theme)
    view.input.setPlainText("open browser and go to example.com then screenshot")
    view.send()
    deadline = time.time() + 5
    while time.time() < deadline and view._busy:
        qapp.processEvents()
        time.sleep(0.02)
    qapp.processEvents()
    assert [(cap, method) for cap, method, _args in ctx.api.calls] == [
        ("desktop.system", "open_app"),
        ("desktop.control", "hotkey"),
        ("desktop.control", "text"),
        ("desktop.control", "key"),
        ("desktop.control", "screenshot"),
    ]
    assert ctx.api.calls[1][2]["keys"] == ["ctrl", "l"]
    text_call = ctx.api.calls[2][2]
    assert text_call["value"] == "example.com"
    assert text_call["title"] == "Mozilla Firefox"
    rendered = "\n".join(text for _kind, text in lines)
    assert "STEP 1/5" in rendered
    assert "STEP 5/5" in rendered
    assert "WINDOW · Mozilla Firefox" in rendered


def test_a_desktop_approval_wakes_the_parked_call(workspace):
    """The consumer must be the channel's observe(request), not the channel object."""
    channel = ApprovalChannel(workspace["approvals"], default_wait=10,
                              project_id=lambda: workspace["project_id"])
    from zeus.validation import ValidationService
    from zeus.security import ExecutionScope

    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    validation = ValidationService(workspace["db"], scope,
                                   workspace["project_id"])
    validation.attach(channel)
    assert channel.observe in workspace["approvals"].consumers()
    result = {}

    def waiter():
        result["granted"] = channel("desktop.control", {"value": "x"},
                                    {"method": "text", "actor": "operator"})

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    for _ in range(200):
        pending = workspace["approvals"].pending()
        if pending:
            workspace["approvals"].approve(pending[0].id, "operator", "ok")
            break
        time.sleep(0.01)
    thread.join(3)
    assert result.get("granted") is True


def test_x11_prototypes_keep_pointer_sized_returns():
    from zeus import desktop_x11

    import ctypes

    for name in ("XOpenDisplay", "XDefaultRootWindow", "XGetKeyboardMapping"):
        _argtypes, restype = desktop_x11._X11_SIGNATURES[name]
        assert restype in (ctypes.c_void_p, ctypes.c_ulong)
    assert desktop_x11._X11_SIGNATURES["XOpenDisplay"][1] is ctypes.c_void_p
