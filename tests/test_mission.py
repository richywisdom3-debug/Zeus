"""Durable conversational mission: classification, approvals and API surface."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from zeus.mission import (
    DEFAULT_MISSION_GOAL,
    MissionEngine,
    extract_hosts,
    mission_trigger,
    parse_program,
)
from zeus import api_backend as backend
from zeus import api_boundary as ab


@pytest.fixture()
def mission(workspace):
    from zeus.security import ExecutionScope

    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    engine = MissionEngine(workspace["db"], scope, workspace["project_id"])
    return engine


# --------------------------------------------------------------- parsing
def test_extract_hosts_ignores_platform_and_prose():
    found = extract_hosts(
        "find bugs on api.lab.example.test and https://x.example.com/path")
    assert found == ["api.lab.example.test", "x.example.com"]
    assert extract_hosts("continue") == []
    assert extract_hosts("hunt hackerone.com") == []


def test_mission_trigger_classifies_continuations_and_questions():
    assert mission_trigger("continue") == ("continue", "")
    assert mission_trigger("investigate further") == ("continue", "")
    assert mission_trigger("find vulnerabilities") == ("start", "")
    assert mission_trigger("start hackerone") == ("start", "HackerOne")
    assert mission_trigger("what is the scope?") == ("", "")
    assert mission_trigger("how are you today?") == ("", "")


def test_parse_program():
    assert parse_program("start hackerone") == {"platform": "hackerone",
                                                "name": "HackerOne"}
    assert parse_program("hunt api.lab.example.test")["name"] == (
        "api.lab.example.test")


# ---------------------------------------------------------------- mission
def test_start_creates_durable_mission(mission):
    snap = mission.start("HackerOne autonomous research", programme="HackerOne",
                         platform="hackerone")
    assert snap["status"] == "active"
    assert snap["goal"] == "HackerOne autonomous research"
    again = mission.active()
    assert again["id"] == snap["id"]
    # A second start without a new goal keeps the existing objective.
    kept = mission.start("")
    assert kept["goal"] == "HackerOne autonomous research"


def test_propose_classifies_assets_and_raises_one_scope_request(mission, workspace):
    mission.start(programme="HackerOne")
    result = mission.propose(["lab.example.test", "api.lab.example.test",
                              "10.10.9.9", "outside.example.com"])
    by = {row["host"]: row for row in result["results"]}
    assert by["lab.example.test"]["status"] == "in_scope"
    assert by["api.lab.example.test"]["status"] == "in_scope"
    assert by["10.10.9.9"]["status"] == "blocked"
    assert by["outside.example.com"]["status"] == "pending_approval"
    assert result["approval_id"]
    row = workspace["db"].query_one("SELECT * FROM approvals WHERE id=?",
                                    (result["approval_id"],))
    assert row["status"] == "PENDING"
    assert row["classification"] == "UNLISTED"
    assert row["category"] == "scope"


def test_reproposing_keeps_one_pending_approval(mission, workspace):
    mission.start()
    first = mission.propose(["outside.example.com"])
    second = mission.propose(["outside.example.com"])
    assert second["approval_id"] == first["approval_id"]
    count = workspace["db"].query_one("SELECT COUNT(*) AS n FROM approvals")["n"]
    assert count == 1


def test_approval_moves_asset_into_scope_on_reconcile(mission, workspace):
    mission.start()
    result = mission.propose(["outside.example.com"])
    workspace["db"].execute("UPDATE projects SET allow_json=? WHERE id=?",
                            (json.dumps(["lab.example.test", "outside.example.com"]),
                             workspace["project_id"]))
    workspace["approvals"].approve(result["approval_id"], "operator", "ok")
    mission.reconcile()
    status = {a["host"]: a["status"] for a in mission.snapshot()["assets"]}
    assert status["outside.example.com"] == "in_scope"


def test_rejection_marks_asset_refused(mission, workspace):
    mission.start()
    result = mission.propose(["outside.example.com"])
    workspace["approvals"].reject(result["approval_id"], "operator", "no")
    mission.reconcile()
    asset = [a for a in mission.snapshot()["assets"]
             if a["host"] == "outside.example.com"][0]
    assert asset["status"] == "refused"


def test_progress_text_lists_assets_and_next_step(mission):
    mission.start(programme="HackerOne")
    mission.propose(["outside.example.com"])
    text = mission.progress_text()
    assert "MISSION" in text
    assert "outside.example.com" in text
    assert "APPROVALS" in text or "await an operator scope decision" in text


def test_pause_is_still_the_current_mission(mission):
    mission.start()
    mission.set_status("paused")
    assert mission.active()["status"] == "paused"
    mission.set_status("active")
    assert mission.active()["status"] == "active"


# ------------------------------------------------------------------- API
def test_mission_capabilities_through_the_boundary(mission, workspace):
    ctx = SimpleNamespace(db=workspace["db"], config=workspace["config"],
                          mission=mission,
                          project=lambda: workspace["db"].project(
                              workspace["project_id"]))
    client = backend.build_backend(ctx)
    assert client.call("mission.read", "status")["active"] is False
    snap = client.call("mission.intents", "start", goal="go",
                       programme="HackerOne")
    assert snap["active"] is True
    proposed = client.call("mission.intents", "propose",
                           hosts=["lab.example.test", "outside.example.com"])
    assert len(proposed["results"]) == 2
    progress = client.call("mission.read", "progress")
    assert "MISSION" in progress["text"]
    again = client.call("mission.intents", "continue")
    assert again["snapshot"]["active"] is True
    paused = client.call("mission.intents", "pause", status="paused")
    assert paused["status"] == "paused"
    resumed = client.call("mission.intents", "continue")
    assert resumed["snapshot"]["status"] == "active"


def test_agent_cannot_drive_a_mission(mission, workspace):
    ctx = SimpleNamespace(db=workspace["db"], config=workspace["config"],
                          mission=mission,
                          project=lambda: workspace["db"].project(
                              workspace["project_id"]))
    client = backend.build_backend(ctx)
    agent = ab.ApiClient(client._server, "agent:scout")
    with pytest.raises(ab.CapabilityDenied):
        agent.call("mission.intents", "start", goal="x")
    assert agent.can("mission.read") is False


def test_mission_workspace_opens(workspace, qapp, theme):
    from PySide6.QtCore import QObject, Signal

    from zeus.security import ExecutionScope
    from zeus.workspaces.mission_ws import MissionWorkspace

    class _Context(QObject):
        theme_changed = Signal(object)
        project_changed = Signal(dict)
        approvals_changed = Signal()

    ctx = _Context()
    ctx.config = workspace["config"]
    ctx.db = workspace["db"]
    ctx.project_id = workspace["project_id"]
    ctx.approvals = workspace["approvals"]
    ctx.theme = theme
    ctx.notify = lambda *a, **k: None
    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    ctx.mission = MissionEngine(workspace["db"], scope, workspace["project_id"])
    page = MissionWorkspace(ctx)
    page.refresh()
    assert "No active mission" in page.state_label.text()
    ctx.mission.start("x")
    ctx.mission.propose(["lab.example.test", "outside.example.com"])
    page.refresh()
    assert "lab.example.test" in page.assets.toPlainText()
    page._intent("pause")
    assert ctx.mission.active()["status"] == "paused"
    page._intent("continue")
    assert ctx.mission.active()["status"] == "active"


def _assistant_with_mission(workspace, qapp, theme):
    from PySide6.QtCore import QObject, Signal
    from zeus.security import ExecutionScope
    from zeus.workspaces.assistant import AssistantWorkspace

    class _Context(QObject):
        theme_changed = Signal(object)

    ctx = _Context()
    ctx.config = workspace["config"]
    ctx.db = workspace["db"]
    ctx.project_id = workspace["project_id"]
    ctx.api = None
    ctx.approvals = workspace["approvals"]
    ctx.theme = theme
    ctx.play = lambda name: None
    ctx.notify = lambda *a, **k: None
    ctx.project = lambda: workspace["db"].project(workspace["project_id"])
    ctx.findings = lambda limit=20: []
    ctx.ai = None
    scope = ExecutionScope(workspace["db"], workspace["approvals"])
    ctx.mission = MissionEngine(workspace["db"], scope, workspace["project_id"])
    view = AssistantWorkspace(ctx)
    lines = []
    view.view.append_line = lambda text, kind="text", timestamp=True: lines.append(
        (kind, text))
    return view, ctx, lines


def test_assistant_starts_and_continues_a_mission(workspace, qapp, theme):
    view, ctx, lines = _assistant_with_mission(workspace, qapp, theme)
    view.input.setPlainText("start hackerone")
    view.send()
    text = "\n".join(part for _kind, part in lines)
    assert "MISSION" in text
    assert ctx.mission.active()["programme"] == "HackerOne"

    lines.clear()
    view.input.setPlainText("hunt api.lab.example.test and outside.example.com")
    view.send()
    text = "\n".join(part for _kind, part in lines)
    assert "in_scope" in text
    assert "pending_approval" in text
    assert "APPROVALS" in text
    # No network was touched and the unlisted host stays pending for a human.
    assert ctx.mission.snapshot()["counts"].get("pending_approval") == 1

    lines.clear()
    view.input.setPlainText("continue")
    view.send()
    text = "\n".join(part for _kind, part in lines)
    assert "continued" in text
    assert "outside.example.com" in text

    # "continue" also resumes a paused mission instead of leaving it paused.
    ctx.mission.set_status("paused")
    assert ctx.mission.active()["status"] == "paused"
    lines.clear()
    view.input.setPlainText("continue")
    view.send()
    assert ctx.mission.active()["status"] == "active"


def test_assistant_does_not_treat_questions_as_mission(workspace, qapp, theme):
    view, ctx, lines = _assistant_with_mission(workspace, qapp, theme)
    assert view._handle_mission_message("what is the scope?") is False
    assert ctx.mission.active() is None


def test_assistant_resumes_mission_after_restart(workspace, qapp, theme):
    view, ctx, _lines = _assistant_with_mission(workspace, qapp, theme)
    ctx.mission.start("resume me", programme="HackerOne")
    ctx.mission.propose(["outside.example.com"])
    # A fresh assistant over the same database must show the mission state
    # without waiting for the operator to retype it.
    from zeus.workspaces.assistant import AssistantWorkspace

    again = AssistantWorkspace(ctx)
    text = again.view.toPlainText()
    assert "MISSION" in text
    assert "outside.example.com" in text
