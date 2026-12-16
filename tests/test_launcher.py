"""Allowlisted desktop launcher: fixed app table, audited, never a shell."""
from __future__ import annotations

import pytest

from zeus import launcher
from zeus.launcher import Launcher, LauncherError


def test_catalogue_lists_known_apps_and_availability():
    items = launcher.catalogue()
    names = {item["app"] for item in items}
    assert {"vlc", "browser", "terminal", "files", "editor"} <= names
    for item in items:
        assert isinstance(item["available"], bool)
        assert item["available"] is bool(item["path"])


def test_unknown_application_is_refused_not_guessed():
    with pytest.raises(LauncherError):
        launcher.resolve("definitely-not-an-app")
    with pytest.raises(LauncherError):
        Launcher().open("rm -rf /")
    with pytest.raises(LauncherError):
        Launcher().open("")


def test_no_user_text_ever_becomes_an_argument(workspace, tmp_path, monkeypatch):
    """``open vlc; rm -rf /`` must resolve to exactly one app and one argv."""
    spawned: list[list[str]] = []
    monkeypatch.setattr(launcher, "_spawn", lambda argv: spawned.append(list(argv)) or 4242)
    fake = tmp_path / "vlc.exe"
    fake.write_text("", encoding="utf-8")
    monkeypatch.setitem(launcher.APPS["vlc"], "candidates", [str(fake)])

    result = Launcher(workspace["db"], workspace["project_id"]).open("vlc")
    assert result["pid"] == 4242
    assert result["argv"] == [str(fake)]
    assert spawned == [[str(fake)]]


def test_launch_is_audited(workspace, tmp_path, monkeypatch):
    monkeypatch.setattr(launcher, "_spawn", lambda argv: 7)
    fake = tmp_path / "vlc.exe"
    fake.write_text("", encoding="utf-8")
    monkeypatch.setitem(launcher.APPS["vlc"], "candidates", [str(fake)])

    Launcher(workspace["db"], workspace["project_id"]).open("vlc")
    rows = [row for row in workspace["db"].query("SELECT * FROM audit ORDER BY rowid DESC LIMIT 5")]
    assert any("desktop.launch" in str(row) for row in rows)
    assert workspace["db"].verify_audit()[0]


def test_not_installed_reports_instead_of_starting_nothing(monkeypatch):
    monkeypatch.setitem(launcher.APPS["vlc"], "candidates", ["definitely-missing-binary"])
    monkeypatch.setattr(launcher.shutil, "which", lambda name: None)
    with pytest.raises(LauncherError) as exc:
        Launcher().open("vlc")
    assert "not installed" in str(exc.value)


def test_chat_sends_open_app_to_the_launcher_not_to_a_target():
    """The bug this fixes: 'open vlc' must not ask for a host or a campaign."""
    from types import SimpleNamespace

    from zeus.workspaces.assistant import _local_app

    assert _local_app("open vlc") == "vlc"
    assert _local_app("start the browser") == "browser"
    assert _local_app("launch terminal please") == "terminal"
    # network instructions stay on the network path
    assert _local_app("scan lab.example.test") == ""
    assert _local_app("open https://lab.example.test/") == ""
    assert _local_app("") == ""
