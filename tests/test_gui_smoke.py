"""Full shell smoke test: every workspace constructs, refreshes and themes."""
from __future__ import annotations

import os

import pytest


@pytest.fixture()
def shell(tmp_path, monkeypatch, qapp):
    monkeypatch.setenv("ZEUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ZEUS_NO_INTRO", "1")
    from zeus.app import build_context
    from zeus.main_window import MainWindow

    ctx, controller = build_context(qapp)
    window = MainWindow(ctx, controller)
    window.show()
    qapp.processEvents()
    yield ctx, controller, window
    window.close()
    qapp.processEvents()


def test_every_workspace_opens(shell, qapp):
    from zeus.workspaces import WORKSPACES

    ctx, _controller, window = shell
    for key in ["ops", *WORKSPACES]:
        window.show_workspace(key)
        qapp.processEvents()
        widget = window._workspaces[key]
        widget.refresh()
        qapp.processEvents()
        assert window.stack.currentWidget() is widget


def test_theme_change_reaches_every_workspace(shell, qapp):
    ctx, _controller, window = shell
    window.show_workspace("analyst")
    qapp.processEvents()
    ctx.set_theme("tron")
    qapp.processEvents()
    assert window.theme.palette.name == "tron"
    assert window._workspaces["analyst"].theme.palette.name == "tron"
    ctx.set_theme("matrix")


def test_header_reflects_engagement_and_posture(shell, qapp):
    ctx, _controller, window = shell
    project = ctx.project()
    assert project["name"].upper() in window.header.project.text()
    state = ctx.approvals.auto_state()
    window._sync_header()
    assert window.header.posture.text() == ("ARMED" if state["level"] != "OFF"
                                            else "DISARMED")


def test_sampling_and_event_pump_are_safe(shell, qapp):
    _ctx, controller, window = shell
    window._sample()
    window._drain_engine()
    window._sync_approvals()
    controller.sink("log", "[test] synthetic bus line")
    controller.sink("error", "synthetic error")
    qapp.processEvents()


def test_project_switch_updates_scope(shell, qapp):
    ctx, _controller, window = shell
    second = ctx.db.create_project("Second Engagement")
    ctx.select_project(second["id"])
    qapp.processEvents()
    assert ctx.project_id == second["id"]
    assert "SECOND ENGAGEMENT" in window.header.project.text()
    ctx.select_project(window._workspaces["ops"].ctx.project_id)


def test_keyboard_shortcuts_open_their_workspaces(shell, qapp):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication

    _ctx, _controller, window = shell
    window.activateWindow()
    QTest.keyClick(window, Qt.Key.Key_2, Qt.KeyboardModifier.ControlModifier)
    qapp.processEvents()
    assert window.stack.currentWidget() is window._workspaces["analyst"]
    QTest.keyClick(window, Qt.Key.Key_R,
                   Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
    qapp.processEvents()
    assert window.stack.currentWidget() is window._workspaces["reports"]
    QTest.keyClick(window, Qt.Key.Key_Escape)
    qapp.processEvents()
    assert window.stack.currentWidget() is window._workspaces["ops"]
    assert QApplication.instance() is qapp


def test_settings_dialog_saves_and_reapplies(shell, qapp):
    ctx, _controller, window = shell
    from zeus.widgets.settings import SettingsDialog

    dialog = SettingsDialog(ctx, window.theme, window)
    dialog._load()
    index = dialog.theme_box.findData("blade")
    assert index >= 0, [dialog.theme_box.itemData(i) for i in range(dialog.theme_box.count())]
    dialog.theme_box.setCurrentIndex(index)
    dialog.font_size.setValue(12)
    dialog.accent.setText("#123456")
    dialog._save()
    qapp.processEvents()
    assert ctx.config.get("ui.theme") == "blade"
    assert ctx.config.get("ui.font_size") == 12
    assert ctx.config.get("ui.accent") == "#123456"
    assert window.theme.palette.name == "blade"
    dialog._load()
    assert dialog.font_size.value() == 12
    dialog.close()
    dialog.deleteLater()
    ctx.config.set("ui.theme", "matrix")
    ctx.config.set("ui.accent", "#41CD91")
    ctx.config.set("ui.font_size", 10)
    ctx.set_theme("matrix")
    qapp.processEvents()


def test_terminal_workspace_opens_and_dispatches(shell, qapp):
    _ctx, _controller, window = shell
    window.show_workspace("terminal")
    qapp.processEvents()
    terminal = window._workspaces["terminal"]
    assert window.stack.currentWidget() is terminal
    terminal._dispatch("help")
    terminal._dispatch("scope")
    terminal._dispatch("clear")
    qapp.processEvents()
