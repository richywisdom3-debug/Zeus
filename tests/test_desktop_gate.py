"""Contract tests: machine control cannot happen without a human, ever.

These use real objects - a real SQLite gate, a real approval channel, a real
``ApiServer`` - and a stub desktop backend, so the assertions are about the
permission and approval layer rather than about driving the test machine.
"""
from __future__ import annotations

import threading
import time

import pytest

from zeus import api_backend
from zeus.api_boundary import ApprovalRequired, CapabilityDenied
from zeus.approval_channel import ApprovalChannel


class _FakeDesktop:
    """Stands in for the Win32 layer and records what it was asked to do."""

    def __init__(self, *_args, **_kwargs):
        self.calls = []
        self.enabled = True

    def _log(self, name, **kwargs):
        self.calls.append((name, kwargs))
        return {"action": name, **kwargs}

    def status(self):
        return self._log("status")

    def mouse_move(self, x, y, duration=0.0, target=None):
        return self._log("mouse_move", x=x, y=y, target=str(target))

    def text(self, value, target=None):
        return self._log("text", value=value, target=str(target))

    def command(self, command, cwd="", timeout=None):
        return self._log("command", command=command)

    def processes(self, limit=200):
        return []


class _Ctx:
    def __init__(self, db, config, project_id):
        self.db, self.config, self.project_id = db, config, project_id
        self.scope = self.engine = self.telemetry = None


@pytest.fixture()
def rig(workspace, monkeypatch):
    monkeypatch.setattr("zeus.desktop_control.DesktopControl", _FakeDesktop)
    channel = ApprovalChannel(workspace["approvals"], default_wait=20,
                              project_id=lambda: workspace["project_id"])
    workspace["approvals"].set_on_resolved(channel.observe)
    ctx = _Ctx(workspace["db"], workspace["config"], workspace["project_id"])
    api = api_backend.build_backend(ctx, approvals=channel, actor="operator")
    workspace["config"].set("security.desktop_control", True)
    return {"api": api, "channel": channel, "workspace": workspace,
            "approvals": workspace["approvals"]}


def _call_in_thread(api, capability, method, **arguments):
    box = {}

    def run():
        try:
            box["value"] = api.call(capability, method, **arguments)
        except Exception as exc:  # noqa: BLE001 - reported to the assertions
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return box, thread


def _pending(approvals, target):
    for _ in range(400):
        rows = [r for r in approvals.pending() if r.target == target]
        if rows:
            return rows
        time.sleep(0.01)
    return []


def test_every_control_method_requires_a_human(rig):
    catalogue = {row["capability"]: row for row in rig["api"].catalogue()}
    for name in ("desktop.control", "desktop.system", "desktop.command"):
        assert catalogue[name]["granted"] is True
        assert catalogue[name]["requires_human"] is True
        assert catalogue[name]["dangerous"] is True
    assert len(catalogue["desktop.control"]["methods"]) == 18


def test_the_call_waits_then_runs_once_after_approval(rig):
    api, approvals = rig["api"], rig["approvals"]
    box, thread = _call_in_thread(api, "desktop.control", "mouse_move", x=40, y=50,
                            title="Notepad")
    raised = _pending(approvals, "desktop.control")
    assert raised, "a gated call must put a request in front of the human"
    assert raised[0].tier == "T3", "machine control is never a low-risk tier"
    thread.join(0.2)
    assert thread.is_alive(), "the call must block, not fail fast, while a human decides"

    approvals.approve(raised[0].id, "human", "yes")
    thread.join(10)
    assert box.get("value") == {"action": "mouse_move", "x": 40, "y": 50,
                                  "target": "Target(title='Notepad', pid=0)"}
    assert "error" not in box


def test_a_rejection_never_runs_the_action(rig):
    api, approvals = rig["api"], rig["approvals"]
    box, thread = _call_in_thread(api, "desktop.control", "text", value="hello",
                            title="Notepad")
    raised = _pending(approvals, "desktop.control")
    assert raised
    approvals.reject(raised[0].id, "human", "no")
    thread.join(10)
    assert isinstance(box.get("error"), ApprovalRequired)
    assert "value" not in box


def test_a_grant_cannot_be_replayed_for_the_next_call(rig):
    api, approvals = rig["api"], rig["approvals"]
    box, thread = _call_in_thread(api, "desktop.control", "mouse_move", x=1, y=2,
                            title="Notepad")
    raised = _pending(approvals, "desktop.control")
    approvals.approve(raised[0].id, "human", "yes")
    thread.join(10)
    assert "value" in box
    # Same call again: it must raise its own request, not inherit the last one.
    box2, thread2 = _call_in_thread(api, "desktop.control", "mouse_move", x=1, y=2,
                            title="Notepad")
    thread2.join(0.3)
    assert thread2.is_alive()
    raised2 = [r for r in approvals.pending() if r.target == "desktop.control"]
    assert raised2 and raised2[0].id != raised[0].id
    approvals.reject(raised2[0].id, "human", "stop")
    thread2.join(10)
    assert isinstance(box2.get("error"), ApprovalRequired)


def test_the_request_shows_the_exact_arguments(rig):
    api, approvals = rig["api"], rig["approvals"]
    box, thread = _call_in_thread(api, "desktop.control", "text", value="rm -rf /tmp/x",
                            title="Notepad")
    raised = _pending(approvals, "desktop.control")
    assert "rm -rf /tmp/x" in raised[0].reason
    assert "rm -rf /tmp/x" in raised[0].action
    approvals.reject(raised[0].id, "human", "no")
    thread.join(10)


def test_an_agent_cannot_hold_or_use_control(rig):
    agent = api_backend.build_backend(
        _Ctx(rig["workspace"]["db"], rig["workspace"]["config"],
             rig["workspace"]["project_id"]), actor="agent:desktop",
        approvals=rig["channel"])
    with pytest.raises(CapabilityDenied):
        agent.call("desktop.control", "mouse_move", x=0, y=0, title="Notepad")


def test_no_callback_means_no_action(workspace):
    """A server built without the gate refuses instead of falling open."""
    api = api_backend.build_backend(
        _Ctx(workspace["db"], workspace["config"], workspace["project_id"]),
        actor="operator")
    with pytest.raises(ApprovalRequired):
        api.call("desktop.control", "text", value="x", title="Notepad")


def test_an_auto_approved_policy_verdict_is_not_a_human_approval(workspace):
    """The gate answering PERMIT on its own must not authorise a control call."""
    channel = ApprovalChannel(workspace["approvals"], default_wait=1,
                              project_id=lambda: workspace["project_id"])
    workspace["approvals"].set_on_resolved(channel.observe)
    # Enable blanket auto-approval: the engine will mark requests APPROVED itself.
    workspace["config"].set("security.auto_approve_level", "PERMANENT")
    workspace["config"].set("security.auto_approve_tiers",
                            ["T0", "T1", "T2", "T3"])
    workspace["config"].set("security.auto_approve_classifications",
                            ["UNLISTED", "ALLOWLISTED"])
    api = api_backend.build_backend(
        _Ctx(workspace["db"], workspace["config"], workspace["project_id"]),
        approvals=channel, actor="operator")
    with pytest.raises(ApprovalRequired):
        api.call("desktop.control", "mouse_move", x=5, y=5, title="Notepad")
    assert channel.snapshot()["granted"] == 0


def test_open_app_delegates_to_the_allowlisted_launcher(workspace, monkeypatch):
    from zeus.desktop_control import DesktopControl

    argv_seen = []
    workspace["config"].set("security.desktop_control", True)
    monkeypatch.setattr("zeus.launcher.resolve", lambda app: r"C:\Tools\editor.exe")
    monkeypatch.setattr("zeus.launcher._spawn",
                        lambda argv: argv_seen.append(argv) or 4242)
    result = DesktopControl(workspace["db"], workspace["config"],
                            workspace["project_id"]).app_open("editor")
    assert result["pid"] == 4242
    assert argv_seen == [[r"C:\Tools\editor.exe"]]


def test_channel_reports_its_state(rig):
    api, channel = rig["api"], rig["channel"]
    assert channel.snapshot()["connected"] is True
    box, thread = _call_in_thread(api, "desktop.control", "status")
    for _ in range(200):
        if channel.snapshot()["waiting"]:
            break
        time.sleep(0.01)
    waiting = channel.snapshot()["waiting"]
    assert waiting and waiting[0]["capability"] == "desktop.control"
    for request in rig["approvals"].pending():
        if request.target == "desktop.control":
            rig["approvals"].approve(request.id, "human", "ok")
    thread.join(10)
