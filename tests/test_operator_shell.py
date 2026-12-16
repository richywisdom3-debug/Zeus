"""Operator shell (Tier B): disabled by default, approved per call, audited."""
from __future__ import annotations

import sys

import pytest

from zeus import operator_shell
from zeus.operator_shell import OperatorShell, OperatorShellError


def _shell(workspace, enabled: bool = True) -> OperatorShell:
    workspace["config"].set(operator_shell.CONFIG_KEY, enabled)
    return OperatorShell(workspace["db"], workspace["config"], workspace["project_id"])


def test_shell_is_off_by_default(workspace):
    workspace["config"].set(operator_shell.CONFIG_KEY, False)
    shell = OperatorShell(workspace["db"], workspace["config"], workspace["project_id"])
    assert shell.enabled() is False
    with pytest.raises(OperatorShellError) as exc:
        shell.run("echo hi")
    assert "disabled" in str(exc.value)
    # and no config at all is equally closed
    assert OperatorShell(workspace["db"], None).enabled() is False


def test_destructive_commands_cannot_be_approved(workspace):
    shell = _shell(workspace)
    for command in ("mkfs.ext4 /dev/sda1", "rm -rf /", "diskpart", "format c:",
                    "dd if=/dev/zero of=/dev/sda"):
        with pytest.raises(OperatorShellError):
            shell.argv(command)


def test_shell_metacharacters_are_refused_not_interpreted(workspace):
    shell = _shell(workspace)
    for command in ("echo hi; rm -rf /", "echo hi && whoami", "echo $(id)",
                    "echo hi | cat", "echo hi > /tmp/x"):
        with pytest.raises(OperatorShellError):
            shell.argv(command)


def test_approved_command_runs_and_is_audited(workspace):
    shell = _shell(workspace)
    result = shell.run(f'"{sys.executable}" -c "print(6*7)"')
    assert result["exit"] == 0
    assert "42" in result["stdout"]
    assert result["argv"][0] == sys.executable
    assert result["duration_ms"] >= 0
    rows = [row for row in workspace["db"].query("SELECT * FROM audit ORDER BY rowid DESC LIMIT 5")]
    assert any("desktop.command" in str(row) for row in rows)
    assert workspace["db"].verify_audit()[0]


def test_unknown_binary_is_refused(workspace):
    shell = _shell(workspace)
    with pytest.raises(OperatorShellError) as exc:
        shell.run("definitely-not-a-real-binary --version")
    assert "PATH" in str(exc.value)


def test_timeout_is_reported_not_raised(workspace, tmp_path):
    script = tmp_path / "sleepy.py"
    script.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
    shell = _shell(workspace)
    result = shell.run(f'"{sys.executable}" "{script}"', timeout=0.4)
    assert result["exit"] == -1
    assert "timed out" in result["stderr"]
