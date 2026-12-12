"""Runtime isolation: policy, environment scrubbing, timeouts, cleanup, audit."""
from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

import pytest

from zeus import runtime_isolation as ri

PY = sys.executable


def _isolator():
    events: list[tuple[str, dict]] = []
    return ri.RuntimeIsolator(audit=lambda event, detail: events.append((event, detail))), events


def test_capabilities_are_reported_honestly():
    caps = ri.platform_capabilities()
    assert set(caps) == {"posix_rlimits", "privilege_drop", "process_group_kill",
                         "job_objects", "network_isolation", "filesystem_jail"}
    assert all(isinstance(value, bool) for value in caps.values())
    # Never claim a control this host cannot enforce.
    if ri.WINDOWS:
        assert caps["posix_rlimits"] is False


def test_runs_in_a_temporary_workdir_that_is_removed(tmp_path):
    iso, events = _isolator()
    run = iso.run([PY, "-c", "import os; print(os.getcwd())"],
                  limits=ri.Limits(wall_seconds=30))
    assert run.ok, run.stderr
    reported = run.stdout.strip()
    assert "zeus-run-" in reported
    assert Path(reported).exists() is False, "workdir must be cleaned up"
    assert events[-1][0] == "runtime.run"


def test_environment_is_scrubbed_of_secrets(monkeypatch):
    monkeypatch.setenv("ZEUS_TEST_SECRET", "must-not-leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak")
    iso, _ = _isolator()
    run = iso.run([PY, "-c",
                   "import os; print(os.environ.get('AWS_SECRET_ACCESS_KEY'), "
                   "os.environ.get('ZEUS_TEST_SECRET'), os.environ.get('ZEUS_ISOLATED'))"],
                  limits=ri.Limits(wall_seconds=30))
    assert "must-not-leak" not in run.stdout
    assert run.stdout.split() == ["None", "None", "1"]


def test_environment_extras_must_be_strings():
    iso, _ = _isolator()
    with pytest.raises(ri.PolicyDenied):
        iso.run([PY, "-c", "print(1)"], environment={"X": 5})


@pytest.mark.parametrize("command", [
    ["cmd.exe", "/c", "echo hi && del important.txt"],
    ["cmd.exe", "/c", "echo hi || calc"],
    ["definitely-not-a-real-binary-xyz"],
    [],
    [PY, "-c", "print(1)", "$(whoami)"],
    [PY, "-c", "print(1)", "`id`"],
])
def test_policy_denies_chaining_and_unknown_binaries(command):
    iso, events = _isolator()
    with pytest.raises(ri.PolicyDenied):
        iso.run(command, limits=ri.Limits(wall_seconds=5))
    assert events and events[-1][0] == "runtime.refused"


def test_newlines_and_nul_bytes_are_denied():
    iso, _ = _isolator()
    for argument in ("a\nb", "a\rb", "a\x00b"):
        with pytest.raises(ri.PolicyDenied):
            iso.run([PY, "-c", "print(1)", argument])


def test_interpreter_code_may_contain_statement_separators():
    iso, _ = _isolator()
    run = iso.run([PY, "-c", "x = 1; print(x + 1)"], limits=ri.Limits(wall_seconds=30))
    assert run.ok and run.stdout.strip() == "2"


def test_wall_clock_timeout_kills_the_child():
    iso, events = _isolator()
    started = time.perf_counter()
    run = iso.run([PY, "-c", "import time; time.sleep(60)"],
                  limits=ri.Limits(wall_seconds=1.5, cpu_seconds=5))
    elapsed = time.perf_counter() - started
    assert run.timed_out is True
    assert elapsed < 20.0, "the timeout must actually stop the process"
    assert "timeout" in run.summary()
    assert events[-1][1]["timed_out"] is True


def test_output_is_capped_and_flagged():
    iso, _ = _isolator()
    run = iso.run([PY, "-c", "print('y' * 200000)"],
                  limits=ri.Limits(wall_seconds=30, output_bytes=4096))
    assert len(run.stdout) <= 4096
    assert run.truncated is True


def test_nonzero_exit_and_stderr_are_preserved():
    iso, _ = _isolator()
    run = iso.run([PY, "-c",
                   "import sys; print('out'); print('err', file=sys.stderr); "
                   "sys.exit(3)"], limits=ri.Limits(wall_seconds=30))
    assert run.exit_status == 3
    assert run.ok is False
    assert run.stdout.strip() == "out"
    assert "err" in run.stderr


def test_stdin_is_delivered():
    iso, _ = _isolator()
    run = iso.run([PY, "-c", "import sys; print(sys.stdin.read().upper())"],
                  limits=ri.Limits(wall_seconds=30), input_bytes=b"hello")
    assert run.stdout.strip() == "HELLO"


def test_working_directory_contents_are_writable_then_discarded():
    iso, _ = _isolator()
    run = iso.run([PY, "-c",
                   "import pathlib; print(pathlib.Path('poc.txt').read_text()); "
                   "pathlib.Path('out.txt').write_text('written')"],
                  limits=ri.Limits(wall_seconds=30),
                  cwd_contents={"poc.txt": b"payload"})
    assert run.stdout.strip() == "payload"
    assert Path(run.workdir).exists() is False
    assert not list(Path(tempfile.gettempdir()).glob("zeus-run-*"))


def test_no_leftover_directories_after_failure():
    iso, _ = _isolator()
    iso.run([PY, "-c", "raise SystemExit(1)"], limits=ri.Limits(wall_seconds=30))
    assert not list(Path(tempfile.gettempdir()).glob("zeus-run-*"))


def test_allowed_roots_restrict_which_binaries_may_run(tmp_path):
    iso = ri.RuntimeIsolator(allowed_roots=[tmp_path])
    # Interpreters ship with the platform and are trusted by name.
    run = iso.run([PY, "-c", "print('ok')"], limits=ri.Limits(wall_seconds=30))
    assert run.stdout.strip() == "ok"
    # Anything else must live under a permitted root: a real system binary that
    # is not an interpreter is refused because it sits outside the roots.
    import shutil as _shutil

    candidate = next((_shutil.which(name) for name in ("whoami", "hostname", "ver")
                      if _shutil.which(name)), None)
    if candidate is None:  # pragma: no cover - no system binary at all
        pytest.skip("no non-interpreter system binary on PATH")
    with pytest.raises(ri.PolicyDenied, match="outside the permitted tool roots"):
        iso.run([candidate], limits=ri.Limits(wall_seconds=10))


def test_audit_records_actor_and_purpose():
    events: list[tuple[str, dict]] = []
    iso = ri.RuntimeIsolator(audit=lambda event, detail: events.append((event, detail)))
    iso.run([PY, "-c", "print('x')"], limits=ri.Limits(wall_seconds=30),
            actor="richy", purpose="unit test: print")
    event, detail = events[-1]
    assert event == "runtime.run"
    assert detail["actor"] == "richy"
    assert "unit test" in detail["purpose"]
    assert detail["workdir_removed"] is True


def test_shutdown_kills_running_children():
    iso, _ = _isolator()
    import threading

    holder: dict[str, object] = {}

    def launch() -> None:
        holder["run"] = iso.run([PY, "-c", "import time; time.sleep(60)"],
                                limits=ri.Limits(wall_seconds=60))

    worker = threading.Thread(target=launch, daemon=True)
    worker.start()
    time.sleep(1.0)
    iso.shutdown()
    worker.join(timeout=20)
    assert worker.is_alive() is False
    assert holder["run"].timed_out is True


def test_invalid_limits_are_refused():
    for kwargs in ({"wall_seconds": 0}, {"cpu_seconds": 0}, {"memory_mb": 1},
                   {"file_mb": 0}):
        with pytest.raises(ValueError):
            ri.Limits(**kwargs)
