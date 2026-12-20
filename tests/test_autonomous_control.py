"""Operator-configured autonomy for machine control.

When ``security.autonomous_control`` is the literal boolean ``True`` the
``desktop.control`` / ``desktop.system`` / ``desktop.command`` families run
through the operator API without a per-call human approval. Every other
capability, every malformed target and every denylisted command keeps the
human gate or the hard refusal it had before.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from zeus import api_backend
from zeus.approval_channel import (ApprovalChannel, AUTONOMY_CONFIG_KEY,
                                   AUTONOMY_CAPABILITIES_KEY)


class _FakeDesktop:
    def __init__(self, db=None, config=None, project_id=""):
        self.config = config

    def status(self):
        return {"enabled": True, "platform": "linux", "supported": True}

    def windows(self):
        return [{"handle": 1, "title": "x", "pid": 2}]

    def text(self, value, *, target=None):
        return {"chars": len(value), "window": target.title if target else ""}

    def command(self, command, cwd="", timeout=None):
        return {"command": command, "exit_code": 0}


@pytest.fixture()
def rig(workspace, monkeypatch):
    monkeypatch.setattr("zeus.desktop_control.DesktopControl", _FakeDesktop)
    monkeypatch.setattr("zeus.desktop_control.control_class", lambda: _FakeDesktop)
    workspace["config"].set("security.desktop_control", True)
    channel = ApprovalChannel(workspace["approvals"], default_wait=20,
                              project_id=lambda: workspace["project_id"],
                              config=workspace["config"])
    workspace["approvals"].set_on_resolved(channel.observe)
    ctx = SimpleNamespace(db=workspace["db"], config=workspace["config"],
                          project_id=workspace["project_id"])
    api = api_backend.build_backend(ctx, approvals=channel, actor="operator")
    return {"api": api, "channel": channel, "workspace": workspace,
            "config": workspace["config"], "approvals": workspace["approvals"]}


def test_off_by_default_keeps_the_human_gate(rig):
    assert rig["channel"].autonomy_enabled() is False
    assert rig["channel"].autonomous_capabilities() == ()
    # Without the flag the channel has no autonomous verdict: it would park the
    # call on a human, which is exactly the old behaviour.
    assert rig["channel"]._autonomy("desktop.control", {}, {})[0] is None


def test_literal_true_runs_machine_control_without_a_human(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    out = rig["api"].call("desktop.control", "status")
    assert out["supported"] is True
    assert rig["approvals"].pending() == []
    assert rig["channel"]._autonomous_grants == 1
    assert rig["channel"].granted == 0 and rig["channel"].raised == 0


def test_non_boolean_truthy_does_not_enable_autonomy(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, "true")
    assert rig["channel"].autonomy_enabled() is False
    assert rig["channel"]._autonomy("desktop.control", {}, {})[0] is None


def test_autonomy_covers_the_three_machine_control_families_only(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    assert rig["api"].call("desktop.control", "windows") == [{"handle": 1, "title": "x", "pid": 2}]
    assert rig["api"].call("desktop.command", "run",
                           command="echo hi")["exit_code"] == 0
    verdict, reason = rig["channel"]._autonomy("gating.review", {}, {})
    assert verdict is False and "autonomous_capabilities" in reason


def test_capability_list_can_be_narrowed(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    rig["config"].set(AUTONOMY_CAPABILITIES_KEY, ["desktop.control"])
    assert rig["channel"].autonomous_capabilities() == ("desktop.control",)
    assert rig["channel"]._autonomy("desktop.system", {}, {})[0] is False


def test_denylisted_command_stays_refused_under_autonomy(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    verdict, reason = rig["channel"]._autonomy(
        "desktop.command", {"command": "mkfs.ext4 /dev/sda"}, {})
    assert verdict is False and "refused" in reason


def test_malformed_target_is_still_rejected_before_anything_runs(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    with pytest.raises(Exception) as caught:
        rig["api"].call("desktop.control", "text", value="hello")
    assert "target window" in str(caught.value)
    assert rig["approvals"].pending() == []


def test_autonomy_is_audited(workspace):
    seen = []
    channel = ApprovalChannel(workspace["approvals"], default_wait=5,
                              project_id=lambda: workspace["project_id"],
                              config=workspace["config"],
                              audit=lambda event, detail: seen.append((event, detail)))
    workspace["config"].set(AUTONOMY_CONFIG_KEY, True)
    assert channel("desktop.control", {}, {"method": "status",
                                           "actor": "network-api", "role": "operator"}) is True
    assert seen and seen[0][0] == "approval.autonomous"
    assert seen[0][1]["outcome"] == "granted"
    assert seen[0][1]["capability"] == "desktop.control"


def test_disabling_autonomy_returns_to_the_human_gate(rig):
    rig["config"].set(AUTONOMY_CONFIG_KEY, True)
    rig["config"].set(AUTONOMY_CONFIG_KEY, False)
    assert rig["channel"]._autonomy("desktop.control", {}, {})[0] is None
