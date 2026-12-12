"""Isolated execution through the real service: scope first, then the sandbox.

The guard must fire *before* a child process exists, so an out-of-scope helper
never starts. Both refusals and runs land in the audit trail.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from zeus.runtime_isolation import Limits, PolicyDenied
from zeus.security import ExecutionScope, ScopeDenied

PY = sys.executable


@pytest.fixture()
def service(tmp_path, workspace):
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data", workspace["db"].path)
    svc.events_queue = []
    try:
        yield svc, workspace
    finally:
        svc.close()


def test_out_of_scope_command_never_starts_a_process(service):
    svc, workspace = service
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    marker = Path(workspace["db"].path).parent / "should-not-exist.txt"
    with pytest.raises(ScopeDenied):
        svc.run_isolated([PY, "-c", f"print('ran')"], project_id="p",
                         target="203.0.113.9")
    assert not marker.exists()


def test_no_installed_scope_refuses_isolated_runs(service):
    svc, _workspace = service
    with pytest.raises(ScopeDenied):
        svc.run_isolated([PY, "-c", "print('ran')"], project_id="p",
                         target="10.10.4.4", ips=["10.10.4.4"])


def test_in_scope_command_runs_inside_the_sandbox(service):
    svc, workspace = service
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    run = svc.run_isolated([PY, "-c", "import os; print(os.environ['ZEUS_ISOLATED'])"],
                            project_id=workspace["project_id"], target="10.10.4.4", ips=["10.10.4.4"],
                            purpose="integration test", limits=Limits(wall_seconds=60))
    assert run.ok and run.stdout.strip() == "1"
    assert Path(run.workdir).exists() is False
    assert "temporary workdir" in run.controls_applied


def test_refusal_is_audited_and_reported_to_the_bus(service):
    svc, workspace = service
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    with pytest.raises(PolicyDenied):
        svc.run_isolated(["definitely-not-installed-xyz"], project_id=workspace["project_id"],
                         target="10.10.4.4", ips=["10.10.4.4"])
    topics = [topic for topic, _payload in svc.drain(50)]
    assert "runtime.audit" in topics


def test_isolation_status_reports_only_enforceable_controls(service):
    svc, _workspace = service
    status = svc.isolation_status()
    assert status["capabilities"]["posix_rlimits"] in (True, False)
    assert status["tool_roots"] and all(Path(root).exists() for root in status["tool_roots"])
    assert isinstance(status["network_isolation"], bool)


def test_close_cancels_isolated_children_and_removes_workdirs(tmp_path, workspace):
    import shutil
    import tempfile
    import threading
    import time

    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data2", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    outcome: dict[str, object] = {}

    def launch() -> None:
        try:
            outcome["run"] = svc.run_isolated(
                [PY, "-c", "import time; time.sleep(60)"],
                project_id=workspace["project_id"], target="10.10.4.4",
                ips=["10.10.4.4"], limits=Limits(wall_seconds=60))
        except Exception as exc:  # recorded, then asserted below
            outcome["error"] = exc

    worker = threading.Thread(target=launch, daemon=True)
    worker.start()
    time.sleep(1.0)
    svc.close()
    worker.join(timeout=40)
    assert worker.is_alive() is False
    assert "error" not in outcome, f"run raised: {outcome.get('error')!r}"
    assert outcome["run"].timed_out is True
    assert not list(Path(tempfile.gettempdir()).glob("zeus-run-*"))
    shutil.rmtree(tmp_path / "data2", ignore_errors=True)

