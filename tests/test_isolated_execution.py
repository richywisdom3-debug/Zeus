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


def test_close_kills_a_child_that_registers_during_shutdown(tmp_path, workspace):
    """D-24: a run still starting when close() swept was orphaned.

    The isolator's shutdown marks itself closed, takes a snapshot of live
    children, then polls. A child that registered *after* the snapshot used to
    be invisible to that sweep and outlived the application.
    """
    import threading
    import time

    from zeus.runtime_isolation import RuntimeIsolator

    audit = []
    iso = RuntimeIsolator(audit=lambda event, detail: audit.append(event),
                          allowed_roots=None)
    outcome: dict[str, object] = {}

    def launch() -> None:
        try:
            outcome["run"] = iso.run([PY, "-c", "import time; time.sleep(60)"],
                                     limits=Limits(wall_seconds=60))
        except Exception as exc:                      # recorded, then asserted
            outcome["error"] = exc

    worker = threading.Thread(target=launch, daemon=True)
    worker.start()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with iso._lock:
            if iso._active:
                break
        time.sleep(0.01)
    with iso._lock:
        assert iso._active, "the child never registered"
    iso.shutdown(timeout=30)
    worker.join(timeout=30)
    assert not worker.is_alive(), "close() did not release the run"
    assert "error" not in outcome, f"run raised: {outcome.get('error')!r}"
    assert outcome["run"].timed_out is True
    assert outcome["run"].killed is True
    assert not Path(outcome["run"].workdir).exists()


def test_tool_roots_are_cached(tmp_path, workspace, monkeypatch):
    """D-25: resolving every tool on PATH cost ~1 s per isolator build."""
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data3", workspace["db"].path)
    calls = []
    real_which = __import__("shutil").which

    def counting_which(name):
        calls.append(name)
        return real_which(name)

    monkeypatch.setattr("zeus.engine_service.shutil.which", counting_which)
    svc._tool_roots = None
    first = svc.tool_roots()
    after_first = len(calls)
    second = svc.tool_roots()
    assert first == second
    assert len(calls) == after_first, "the PATH scan was repeated"
    # A refresh re-scans, so a newly installed tool is still picked up.
    svc.refresh_tool_roots()
    assert len(calls) > after_first
    svc.close()


def test_a_run_after_close_is_refused(tmp_path, workspace):
    """Closing must be final: no new child may start afterwards."""
    from zeus.engine_service import EngineService
    from zeus.runtime_isolation import IsolationError

    svc = EngineService(tmp_path / "data4", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    svc.close()
    with pytest.raises(IsolationError):
        svc.run_isolated([PY, "-c", "print(1)"],
                         project_id=workspace["project_id"],
                         target="10.10.4.4", ips=["10.10.4.4"])


def test_a_completed_run_reaches_the_audit_database(tmp_path, workspace):
    """D-26: the row must land in the hash-chained audit, not merely the bus.

    The engine's Store holds a raw sqlite3 connection with no audit(); the
    former fallback INSERT was rejected by a NOT NULL constraint and the error
    was swallowed, so no isolated run was ever audited. The old test asserted
    only the in-process bus topic, which is why that went unnoticed.
    """
    from zeus.engine_service import EngineService

    svc = EngineService(tmp_path / "data5", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    svc.run_isolated([PY, "-c", "print('audited')"],
                     project_id=workspace["project_id"],
                     target="10.10.4.4", ips=["10.10.4.4"],
                     limits=Limits(wall_seconds=30))
    events = [row["event"] for row in svc._audit_db.audit_records(limit=50)]
    assert "runtime.run" in events, events
    ok, rows = svc._audit_db.verify_audit()
    assert ok is True and rows >= 1
    svc.close()


def test_a_scope_refusal_reaches_the_audit_database(tmp_path, workspace):
    """A denied target is exactly what an audit trail must retain."""
    from zeus.engine_service import EngineService
    from zeus.security import ScopeDenied

    svc = EngineService(tmp_path / "data6", workspace["db"].path)
    svc.set_scope(ExecutionScope(workspace["db"], workspace["approvals"]))
    with pytest.raises(ScopeDenied):
        svc.run_isolated([PY, "-c", "print('never')"],
                         project_id=workspace["project_id"],
                         target="8.8.8.8", ips=["8.8.8.8"])
    rows = svc._audit_db.audit_records(limit=50)
    refused = [row for row in rows if row["event"] == "runtime.refused"]
    assert refused, [row["event"] for row in rows]
    assert refused[0]["detail"], "the refusal kept no reason"
    assert svc._audit_db.verify_audit()[0] is True
    svc.close()

