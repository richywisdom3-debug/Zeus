"""One ZEUS per data directory, enforced inside the process itself.

The launchers refuse a second start, but that guard only covers launches that
go through ``Zeus.vbs``/``Zeus.bat``. Starting ``python -m zeus`` twice - from a
shortcut, a shell, a test harness or a service manager - put two processes on
the same SQLite database and the same API port. One of them then lost the port
and both fought over the WAL.

This module takes an OS-level advisory lock on a file inside the data directory
before any service is opened. The lock is held by the process, so it is released
by the kernel even if the process is killed, which a PID file alone cannot
promise.
"""
from __future__ import annotations

import os
from pathlib import Path

LOCK_NAME = "zeus-instance.lock"
# The lock is taken on a byte well past the pid text. Windows refuses to open a
# file region that another process has locked, so locking byte 0 would make the
# owner's pid unreadable - and an unreadable owner turns a clear "already
# running (pid N)" into a mystery. The offset is beyond any plausible read, and
# the handle is unbuffered so a read never spans the locked byte.
LOCK_OFFSET = 4096
_SYSTEM = os.name


class AlreadyRunning(RuntimeError):
    """Another live ZEUS owns this data directory."""

    def __init__(self, path: Path, owner: int | None = None):
        self.path = Path(path)
        self.owner = owner
        detail = f" (pid {owner})" if owner else ""
        super().__init__(
            f"ZEUS is already running for {self.path.parent}{detail}. "
            f"Switch to the existing window, or delete {self.path.name} if that "
            f"process is gone.")


class InstanceLock:
    """An exclusive, non-blocking lock on ``<data_dir>/zeus-instance.lock``."""

    def __init__(self, path: Path, handle):
        self.path = Path(path)
        self._handle = handle

    # ---- owner diagnostics ----
    def owner(self) -> int | None:
        """The pid written by the holding process, when it is readable."""
        try:
            with open(self.path, "rb", buffering=0) as handle:
                text = handle.read(64).decode("ascii", "ignore").strip()
            return int(text.split()[0]) if text else None
        except (OSError, ValueError, IndexError):
            return None

    # ---- lifecycle ----
    def release(self) -> None:
        handle, self._handle = self._handle, None
        if handle is None:
            return
        try:
            if _SYSTEM == "nt":
                import msvcrt
                handle.seek(LOCK_OFFSET)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            handle.close()
        except OSError:
            pass

    def __enter__(self) -> "InstanceLock":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def _try_lock(handle) -> bool:
    try:
        handle.seek(LOCK_OFFSET if _SYSTEM == "nt" else 0)
        if _SYSTEM == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def acquire(data_dir: str | Path | None = None, *,
            name: str = LOCK_NAME) -> InstanceLock:
    """Take the instance lock, or raise :class:`AlreadyRunning`.

    The file is created if missing and its first byte is locked. A stale file
    left behind by a killed process is harmless: the lock itself dies with the
    process, so the next start locks it successfully.
    """
    root = Path(data_dir) if data_dir else Path(os.environ.get(
        "ZEUS_DATA_DIR") or (Path.home() / "ZEUS"))
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    # Create without truncating, then open for update: append mode ("a+b")
    # ignores seek() and would write the pid past the end of the file.
    if not path.exists():
        path.touch()
    handle = open(path, "r+b", buffering=0)
    if not _try_lock(handle):
        owner = None
        try:
            handle.seek(0)
            text = handle.read(64).decode("ascii", "ignore").strip()
            owner = int(text.split()[0]) if text else None
        except (OSError, ValueError, IndexError):
            owner = None
        try:
            handle.close()
        except OSError:
            pass
        raise AlreadyRunning(path, owner)
    # Record the owner for diagnostics. The lock covers byte 0, which this
    # process owns, so rewriting it never disturbs another holder.
    try:
        handle.seek(0)
        handle.write(f"{os.getpid():<20}".encode("ascii"))
        handle.truncate()
        handle.flush()
    except OSError:
        pass
    return InstanceLock(path, handle)


__all__ = ["AlreadyRunning", "InstanceLock", "LOCK_NAME", "acquire"]
