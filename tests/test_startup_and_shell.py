"""Regressions for the launch path, crash capture and the multi-shell build.

Each test here covers a defect that made ZEUS look like it "would not open":
the startup animation raised on every frame, a failure under pythonw vanished
with no record, and the OPS dashboard shipped a second, broken assistant.
"""
from __future__ import annotations

import random
import threading

import pytest

from zeus.startup import StartupOverlay, _Column


class _Recorder:
    """Stand-in theme: the overlay only needs a palette name for tests."""

    reduced_motion = False


# --------------------------------------------------------------------- intro
def test_the_startup_animation_survives_falling_columns(qapp):
    """A column whose tail reset is shorter than its buffer used to IndexError."""
    random.seed(11)
    overlay = StartupOverlay(_Recorder(), None, reduced_motion=False)
    overlay.resize(1280, 720)
    try:
        for _ in range(400):
            overlay._tick()
        assert overlay._columns, "columns must be built on the first frame"
        assert all(len(column.chars) == column.length for column in overlay._columns)
    finally:
        overlay._timer.stop()
        overlay._done = True


def test_a_single_column_keeps_its_glyph_buffer_consistent():
    random.seed(3)
    column = _Column(x=0.0, y=500.0, speed=2.0, length=20, glow=1.0)
    for _ in range(300):
        column.step(rows=10)
        assert len(column.chars) == column.length


def test_the_startup_animation_can_be_skipped(qapp):
    overlay = StartupOverlay(_Recorder(), None, reduced_motion=False)
    try:
        overlay._tick()
        overlay.skip()
        assert overlay._done is True
    finally:
        overlay._timer.stop()


# --------------------------------------------------------------------- crash
def test_uncaught_errors_are_written_to_a_crash_log(tmp_path, monkeypatch):
    from zeus import app as appmod

    log = tmp_path / "zeus-crash.log"
    crash = appmod.logging.getLogger("zeus.crash")
    monkeypatch.setattr(crash, "_installed", False, raising=False)
    monkeypatch.setattr(appmod.logging.getLogger("zeus.crash"), "handlers", [])
    try:
        appmod.install_crash_reporting(log)
        try:
            raise RuntimeError("slot exploded")
        except RuntimeError:
            appmod.sys.excepthook(*appmod.sys.exc_info())
        text = log.read_text(encoding="utf-8")
        assert "slot exploded" in text
        assert "Traceback (most recent call last)" in text
    finally:
        for handler in list(crash.handlers):
            handler.close()
            crash.removeHandler(handler)
        crash._installed = False


# ------------------------------------------------------------- one assistant
def test_ops_hands_the_conversation_to_the_one_assistant(workspace, monkeypatch):
    from PySide6.QtWidgets import QApplication

    from zeus.dashboard import Dashboard
    from zeus.theme import PALETTES, Theme, Typography

    QApplication.instance() or QApplication([])
    from PySide6.QtCore import QObject

    from zeus.context import AppContext

    # A real context (only the services the dashboard reads) is the honest
    # fixture: it carries the Qt signals the OPS workspace subscribes to.
    class _Ctx(AppContext):
        def __init__(self, ws):
            QObject.__init__(self)
            self.db = ws["db"]
            self.project_id = ws["project_id"]
            self.approvals = ws["approvals"]
            self.config = ws["config"]
            self.theme = Theme(palette=PALETTES["matrix"],
                               typography=Typography.discover(base_size=10))

        def project(self):
            return self.db.project(self.project_id)

        def findings(self, limit=20):
            return []

        def pending(self):
            return []

        def notify(self, *args, **kwargs):
            return None

        def play(self, *args, **kwargs):
            return None

    panel = Dashboard(_Ctx(workspace), controller=None)
    try:
        # The second conversation surface is gone; the panel points at `chat`.
        assert not hasattr(panel, "ai_input")
        opened = []
        panel.open_workspace.connect(opened.append)
        panel.open_assistant.click()
        assert opened == ["chat"]
    finally:
        panel._timer.stop()
        panel.deleteLater()


def test_the_assistant_send_path_does_not_reference_missing_names():
    """The removed dashboard copy raised NameError on `stream_enabled`."""
    import inspect

    from zeus import dashboard

    source = inspect.getsource(dashboard)
    assert "def _send_ai" not in source
    assert "self.ai_input" not in source
