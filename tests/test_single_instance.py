"""One ZEUS per data directory, enforced by the kernel rather than by a file."""
from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

from zeus.single_instance import AlreadyRunning, acquire


def test_a_second_instance_is_refused(tmp_path):
    first = acquire(tmp_path)
    try:
        with pytest.raises(AlreadyRunning) as caught:
            acquire(tmp_path)
        assert caught.value.owner == __import__("os").getpid()
        assert "already running" in str(caught.value)
    finally:
        first.release()


def test_the_lock_is_released_so_a_restart_works(tmp_path):
    acquire(tmp_path).release()
    second = acquire(tmp_path)
    try:
        assert second.path.exists()
    finally:
        second.release()


def test_a_stale_file_from_a_killed_process_does_not_block(tmp_path):
    """The file may outlive the process; the lock may not."""
    path = tmp_path / "zeus-instance.lock"
    path.write_text("999999", encoding="ascii")
    lock = acquire(tmp_path)
    try:
        assert lock.owner() == __import__("os").getpid()
    finally:
        lock.release()


def test_the_lock_survives_across_processes(tmp_path):
    """A child process holding the lock blocks the parent - the real scenario."""
    helper = textwrap.dedent("""
        import sys, time
        sys.path.insert(0, r"{root}")
        from zeus.single_instance import acquire
        lock = acquire(r"{data}")
        print("held", flush=True)
        time.sleep(30)
        lock.release()
    """).format(root=str(__import__("pathlib").Path(__file__).resolve().parents[1]),
                data=str(tmp_path))

    child = subprocess.Popen([sys.executable, "-c", helper],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout is not None
        assert child.stdout.readline().strip() == "held"
        with pytest.raises(AlreadyRunning) as caught:
            acquire(tmp_path)
        assert caught.value.owner == child.pid
    finally:
        child.kill()
        child.wait(timeout=10)
        if child.stdout is not None:
            child.stdout.close()
    # The kernel dropped the dead child's lock, so the directory is usable again.
    lock = acquire(tmp_path)
    lock.release()
