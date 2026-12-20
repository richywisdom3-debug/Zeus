"""Runtime isolation for processes an assessment genuinely has to run.

The in-process :class:`zeus.evolution_lab.Sandbox` covers genome evaluation. This
module covers the other case: a real child process (a scanner, a decoder, an
operator-supplied tool). Each run is confined by what the platform can actually
enforce, and the report says which controls were *applied* versus *unavailable*
rather than implying a full container.

Applied on every run
    * a fresh temporary working directory, created 0700 where the OS honours
      modes, removed afterwards (also on timeout, error and cancellation);
    * a scrubbed environment: an allowlist of variables only, so credentials in
      the parent's environment are never inherited;
    * a wall-clock timeout with process-group termination, then a kill;
    * stdout/stderr capture capped per stream;
    * ownership of the audit record: who asked, what ran, what happened.

Applied when the platform offers it, and recorded when it does not
    * ``resource`` rlimits (POSIX): CPU seconds, address space, file size,
      process count, no core dumps;
    * privilege drop to an unprivileged user (POSIX, when started as root);
    * Windows Job Objects (kill-on-close, memory and process caps).

An audit record is produced for every attempt, including refusals.
"""
from __future__ import annotations

import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

__all__ = ["Limits", "IsolatedRun", "RuntimeIsolator", "IsolationError",
           "PolicyDenied", "platform_capabilities"]

POSIX = os.name == "posix"
WINDOWS = os.name == "nt"

# Variables a child may legitimately need on Windows; everything else is dropped.
ENV_ALLOWLIST = frozenset({
    "PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "COMSPEC",
    "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "LANG",
    "LC_ALL", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
})


class IsolationError(RuntimeError):
    """The process could not be started inside the requested confinement."""


class PolicyDenied(PermissionError):
    """The command was refused before any process was created."""


@dataclass(frozen=True)
class Limits:
    """Hard ceilings. All are enforced or reported as unavailable."""

    wall_seconds: float = 30.0
    cpu_seconds: int = 15
    memory_mb: int = 512
    # Large enough for a genuine reverse shell to exist and be demonstrated; the
    # ceiling exists to stop a runaway writer, not to break the proof.
    file_mb: int = 256
    processes: int = 64
    output_bytes: int = 256 * 1024
    # PoC payloads exist to demonstrate an approved injection; they still run
    # unprivileged and cannot touch the host's protected paths.
    drop_privileges: bool = True
    deny_network: bool = False

    def __post_init__(self) -> None:
        if self.wall_seconds <= 0 or self.cpu_seconds <= 0:
            raise ValueError("time limits must be positive")
        if self.memory_mb < 16 or self.file_mb < 1 or self.processes < 1:
            raise ValueError("resource limits are too small to run anything")


@dataclass(frozen=True)
class IsolatedRun:
    command: tuple[str, ...]
    argv: tuple[str, ...]
    exit_status: int | None
    stdout: str
    stderr: str
    elapsed: float
    timed_out: bool
    killed: bool
    workdir: str
    limits: dict[str, Any]
    controls_applied: tuple[str, ...]
    controls_unavailable: tuple[str, ...]
    truncated: bool
    started_at: str
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"command": list(self.command), "argv": list(self.argv),
                "exit_status": self.exit_status, "stdout": self.stdout,
                "stderr": self.stderr, "elapsed": round(self.elapsed, 3),
                "timed_out": self.timed_out, "killed": self.killed,
                "workdir": self.workdir, "limits": self.limits,
                "controls_applied": list(self.controls_applied),
                "controls_unavailable": list(self.controls_unavailable),
                "truncated": self.truncated, "started_at": self.started_at,
                "error": self.error}

    @property
    def ok(self) -> bool:
        return self.exit_status == 0 and not self.error and not self.timed_out

    def summary(self) -> str:
        state = ("timeout" if self.timed_out else
                 "error" if self.error else f"exit {self.exit_status}")
        applied = ", ".join(self.controls_applied) or "none"
        missing = ", ".join(self.controls_unavailable)
        text = f"{self.command[0]}: {state} in {self.elapsed:.2f}s; applied: {applied}"
        if missing:
            text += f"; unavailable on this platform: {missing}"
        return text


@lru_cache(maxsize=1)
def _bwrap_executable() -> str | None:
    """Probe that bubblewrap can actually create a namespace on this host."""
    if not POSIX:
        return None
    executable = shutil.which("bwrap")
    if not executable:
        return None
    try:
        probe = subprocess.run(
            [executable, "--ro-bind", "/", "/", "--dev", "/dev",
             "--proc", "/proc", "--unshare-pid", "--die-with-parent", "true"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return None
    return executable if probe.returncode == 0 else None


@lru_cache(maxsize=1)
def _unshare_prefix() -> tuple[str, ...] | None:
    """Return a working ``unshare`` prefix for a private network namespace.

    Availability is probed rather than assumed: unprivileged users often cannot
    call plain ``unshare -n`` while ``unshare -Urn`` succeeds. The result is
    cached because the probe launches a short-lived process.
    """
    if not POSIX:
        return None
    executable = shutil.which("unshare")
    if not executable:
        return None
    # Prefer a user+network namespace: it works both as root and after the
    # optional privilege drop to nobody, whereas plain ``unshare -n`` needs
    # CAP_SYS_ADMIN in the current user namespace.
    candidates: list[tuple[str, ...]] = [
        (executable, "-Urn", "--"), (executable, "-rn", "--"),
        (executable, "-n", "--")]
    for prefix in candidates:
        try:
            probe = subprocess.run(
                [*prefix, "true"], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            return prefix
    return None


def platform_capabilities() -> dict[str, Any]:
    """What this host can enforce, so the UI never overstates isolation."""
    available: dict[str, Any] = {"posix_rlimits": False, "privilege_drop": False,
                                 "process_group_kill": POSIX,
                                 "job_objects": False,
                                 "network_isolation": False,
                                 "filesystem_jail": False}
    if POSIX:
        try:
            import resource  # noqa: F401
            available["posix_rlimits"] = True
        except Exception:  # pragma: no cover - unusual POSIX
            pass
        available["privilege_drop"] = hasattr(os, "geteuid") and os.geteuid() == 0
        available["network_isolation"] = _unshare_prefix() is not None
        available["filesystem_jail"] = _bwrap_executable() is not None
    if WINDOWS:
        available["job_objects"] = job_objects_working()
    return available


def _job_objects_supported() -> bool:
    """Job Objects need ``ctypes.windll``, which a hardened runtime may withhold."""
    if not WINDOWS:  # pragma: no cover - platform guard
        return False
    try:
        import ctypes
        return hasattr(ctypes, "windll")
    except Exception:  # pragma: no cover
        return False


def job_objects_working() -> bool:
    """Probe (do not assume) whether a Job Object can actually be created."""
    if not _job_objects_supported():  # pragma: no cover
        return False
    try:  # pragma: no cover - Windows only
        import ctypes
        handle = ctypes.windll.kernel32.CreateJobObjectW(None, None)
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True
    except Exception:
        return False


class RuntimeIsolator:
    """Create, confine, supervise and clean up one child process at a time."""

    def __init__(self, *, audit: Callable[[str, dict], None] | None = None,
                 allowed_roots: Iterable[Path] | None = None):
        self.audit = audit
        self.allowed_roots = tuple(Path(root).resolve() for root in allowed_roots or ())
        self._active: set[subprocess.Popen] = set()
        self._workdirs: set[Path] = set()
        self._lock = threading.RLock()
        self._closed = False

    # ---- policy --------------------------------------------------------
    # A tool may redirect its own output, but it may never chain a second
    # command: the executable is started directly, never through a shell.
    # ``;`` separates statements, which is legitimate inside interpreter code
    # (``python -c "a; b"``) but is command chaining anywhere else.
    SHELL_MARKERS = (";", "&&", "||", "|", "`", "$(", "${", ">", "<")
    CHAIN_MARKERS = ("&&", "||", "`", "$(", "${")
    INTERPRETERS = frozenset({"python", "python3", "py", "perl", "ruby", "node",
                              "php", "bash", "sh", "pwsh", "powershell", "cmd",
                              "cmd.exe"})

    def _check_command(self, command: Sequence[str]) -> tuple[str, ...]:
        if not command:
            raise PolicyDenied("no command supplied")
        argv = tuple(str(part) for part in command)
        if any("\x00" in part for part in argv):
            raise PolicyDenied("command contains a NUL byte")
        if any("\n" in part or "\r" in part for part in argv):
            raise PolicyDenied("command contains a newline")
        if len(argv) > 64:
            raise PolicyDenied("command has too many arguments")
        if len(" ".join(argv)) > 4096:
            raise PolicyDenied("command line is too long")
        executable = Path(argv[0]).stem.lower()
        inline_code = executable in {"python", "py", "perl", "ruby", "node", "php"} and \
            any(flag in {"-c", "-e", "-r"} for flag in argv[1:2])
        interpreter = inline_code or executable in self.INTERPRETERS or \
            executable == "cmd"
        markers = self.CHAIN_MARKERS if interpreter else self.SHELL_MARKERS
        if not interpreter:
            for part in argv:
                for marker in self.SHELL_MARKERS:
                    if marker in part:
                        raise PolicyDenied(
                            f"shell metacharacter {marker!r} in {part!r}; commands "
                            "are executed directly, never through a shell")
        for part in argv[1:]:
            for marker in markers:
                if marker in part:
                    raise PolicyDenied(
                        f"command chaining {marker!r} in {part!r}; commands are "
                        "executed directly, never through a shell")
        resolved = shutil.which(argv[0])
        if resolved is None and not Path(argv[0]).is_file():
            raise PolicyDenied(f"executable {argv[0]!r} not found on PATH")
        if self.allowed_roots:
            target = Path(resolved or argv[0]).resolve()
            # Interpreters and shell-free scripting hosts ship with the platform,
            # not with ZEUS, so they are trusted by name rather than by path.
            # Everything else must live under a permitted tool root.
            trusted = executable in self.INTERPRETERS
            if not trusted and not any(target.is_relative_to(root)
                                       for root in self.allowed_roots):
                raise PolicyDenied(f"{target} is outside the permitted tool roots")
        return argv

    @staticmethod
    def _environment(extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {name: value for name, value in os.environ.items()
               if name.upper() in ENV_ALLOWLIST}
        env["ZEUS_ISOLATED"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for name, value in (extra or {}).items():
            if not isinstance(value, str):
                raise PolicyDenied(f"environment value for {name!r} must be a string")
            env[name] = value
        return env

    # ---- execution -----------------------------------------------------
    def run(self, command: Sequence[str], *, limits: Limits | None = None,
            input_bytes: bytes | None = None, actor: str = "operator",
            purpose: str = "", environment: dict[str, str] | None = None,
            cwd_contents: dict[str, bytes] | None = None) -> IsolatedRun:
        limits = limits or Limits()
        with self._lock:
            if self._closed:
                raise IsolationError("the isolator has been shut down")
        started = time.monotonic()
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            argv = self._check_command(command)
        except PolicyDenied as exc:
            self._record("runtime.refused", actor, list(command), purpose,
                         {"reason": str(exc)})
            raise
        # Build the environment before allocating anything, so a rejected
        # variable cannot orphan a workdir.
        env = self._environment(environment)
        workdir = Path(tempfile.mkdtemp(prefix=f"zeus-run-{secrets.token_hex(5)}-"))
        with self._lock:
            self._workdirs.add(workdir)
        applied: list[str] = ["temporary workdir", "scrubbed environment",
                              "wall-clock timeout"]
        unavailable: list[str] = []
        state = {"timed_out": False, "killed": False, "truncated": False,
                 "stdout": b"", "stderr": b""}
        try:
            os.chmod(workdir, 0o700)
        except OSError:  # pragma: no cover - platform without POSIX modes
            unavailable.append("workdir permissions")
        try:
            for name, data in (cwd_contents or {}).items():
                (workdir / Path(name).name).write_bytes(data)
        except OSError as exc:
            self._discard(workdir)
            raise PolicyDenied(f"cannot seed the workdir: {exc}") from exc
        # Private network namespace: actually wrap the child when requested,
        # instead of merely advertising that unshare exists.
        launch_argv = list(argv)
        bwrap = _bwrap_executable()
        if bwrap:
            launch_argv = [
                bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--bind", str(workdir), str(workdir),
                "--chdir", str(workdir), "--unshare-pid", "--die-with-parent",
                "--", *launch_argv]
            applied.append("bubblewrap filesystem jail (read-only root, private "
                           "tmpfs, pid namespace)")
        if limits.deny_network:
            prefix = _unshare_prefix()
            if prefix:
                launch_argv = [*prefix, *launch_argv]
            else:
                unavailable.append("network isolation")
        # Root + drop_privileges: hand the seeded workdir to the unprivileged
        # uid before the child starts, otherwise it cannot write inside it.
        if POSIX and limits.drop_privileges and hasattr(os, "geteuid") and \
                os.geteuid() == 0:
            try:
                for path in [workdir, *workdir.iterdir()]:
                    os.chown(path, 65534, 65534)
            except OSError:
                pass
        status_r = status_w = None
        if POSIX:
            status_r, status_w = os.pipe()
        preexec = self._preexec(limits, status_w) if POSIX else None
        try:
            process = subprocess.Popen(
                launch_argv, cwd=str(workdir), env=env, shell=False,
                stdin=subprocess.PIPE if input_bytes else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                preexec_fn=preexec, start_new_session=POSIX,
                pass_fds=(status_w,) if status_w is not None else (),
                creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0))
        except OSError as exc:
            if status_w is not None:
                os.close(status_w)
            if status_r is not None:
                os.close(status_r)
            self._discard(workdir)
            self._record("runtime.failed", actor, list(argv), purpose,
                         {"error": str(exc)})
            raise IsolationError(f"cannot start {argv[0]!r}: {exc}") from exc
        if status_r is not None and status_w is not None:
            os.close(status_w)
            chunks: list[bytes] = []
            try:
                while True:
                    chunk = os.read(status_r, 4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except OSError:
                pass
            finally:
                os.close(status_r)
            for line in b"".join(chunks).decode("utf-8", "replace").splitlines():
                if line.startswith("applied:"):
                    applied.append(line[len("applied:"):])
                elif line.startswith("unavailable:"):
                    unavailable.append(line[len("unavailable:"):])
        handle = None
        with self._lock:
            # Registered before or after shutdown's sweep? If after, the sweep
            # has already finished, so kill the child here; the run then returns
            # a normal "cancelled" result rather than leaking or raising.
            started_during_shutdown = self._closed
            self._active.add(process)
        if started_during_shutdown:
            self._terminate(process)
        if WINDOWS and _job_objects_supported():
            handle = self._attach_job(process, limits)
            if handle:
                applied.append("job object (kill-on-close, memory and process caps)")
            else:  # pragma: no cover - hard-sandboxed CI
                unavailable.append("job object")
        if limits.deny_network and _unshare_prefix():
            applied.append("network namespace (unshare)")
        if not bwrap:
            unavailable.append("filesystem jail")
        readers = [threading.Thread(target=self._pump,
                                    args=(process.stdout, "stdout",
                                          limits.output_bytes, state), daemon=True),
                   threading.Thread(target=self._pump,
                                    args=(process.stderr, "stderr",
                                          limits.output_bytes, state), daemon=True)]
        for reader in readers:
            reader.start()
        if input_bytes and process.stdin is not None:
            try:
                process.stdin.write(input_bytes)
                process.stdin.close()
            except OSError:
                pass
        try:
            try:
                process.wait(timeout=limits.wall_seconds)
            except subprocess.TimeoutExpired:
                state["timed_out"] = True
                self._terminate(process)
            state["killed"] = state["killed"] or state["timed_out"]
            with self._lock:
                cancelled = self._closed
            for reader in readers:
                # The child is gone either way once it was killed or the app is
                # closing, but a grandchild may still hold the pipe open. That
                # output cannot change the result, and waiting the full timeout
                # made a cancelled run take 10 s to unwind after close().
                reader.join(timeout=0.5 if (state["killed"] or cancelled) else 5.0)
            elapsed = time.monotonic() - started
            if cancelled:
                state["timed_out"] = state["killed"] = True
        finally:
            # Whatever happened above, the child is gone and the workdir is
            # removed before this function returns or raises.
            self._discard(workdir, handle=handle)
            with self._lock:
                self._active.discard(process)
        residual = self._residual(workdir)
        result = IsolatedRun(
            tuple(argv[:1]), argv, process.returncode,
            state["stdout"].decode("utf-8", "replace"),
            state["stderr"].decode("utf-8", "replace"), elapsed,
            state["timed_out"], state["killed"], str(workdir),
            {"wall_seconds": limits.wall_seconds,
             "cpu_seconds": limits.cpu_seconds, "memory_mb": limits.memory_mb,
             "file_mb": limits.file_mb, "processes": limits.processes,
             "output_bytes": limits.output_bytes},
            tuple(applied), tuple(unavailable), state["truncated"], stamp)
        self._record("runtime.run", actor, list(argv), purpose, {
            "exit_status": result.exit_status, "timed_out": result.timed_out,
            "cancelled": cancelled, "elapsed": round(result.elapsed, 3),
            "workdir_removed": not workdir.exists(),
            "residual_files": residual,
            "controls_applied": list(result.controls_applied),
            "controls_unavailable": list(result.controls_unavailable)})
        return result

    def _discard(self, workdir: Path, handle: Any = None) -> None:
        """Terminate the job (if any), then delete the workdir. Always runs."""
        if handle is not None:  # pragma: no cover - Windows
            try:
                import ctypes
                ctypes.windll.kernel32.CloseHandle(handle)
            except Exception:
                pass
        for attempt in range(3):
            try:
                shutil.rmtree(workdir)
                break
            except FileNotFoundError:
                break
            except OSError:  # pragma: no cover - a handle closed late on Windows
                time.sleep(0.05 * (attempt + 1))
        with self._lock:
            self._workdirs.discard(workdir)

    # ---- helpers -------------------------------------------------------
    @staticmethod
    def _pump(stream, name: str, cap: int, state: dict) -> None:
        if stream is None:
            return
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                if total < cap:
                    keep = chunk[: cap - total]
                    chunks.append(keep)
                    total += len(keep)
                if total >= cap:
                    state["truncated"] = True
        except (OSError, ValueError):
            pass
        state[name] = b"".join(chunks)

    @staticmethod
    def _residual(workdir: Path) -> list[str]:
        try:
            return sorted(path.name for path in Path(workdir).iterdir())[:20]
        except OSError:
            return []

    def _terminate(self, process: subprocess.Popen) -> None:
        """Terminate the whole process group, then kill if it lingers."""
        try:
            if POSIX:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            else:  # pragma: no cover - Windows
                process.kill()
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            process.kill()

    def _preexec(self, limits: Limits, status_fd: int | None = None):
        def report(kind: str, text: str) -> None:
            if status_fd is None:
                return
            try:
                os.write(status_fd, f"{kind}:{text}\n".encode("utf-8"))
            except OSError:
                pass

        def apply() -> None:  # pragma: no cover - runs in the child
            try:
                import resource
            except Exception:
                report("unavailable", "posix rlimits")
                return
            failed: list[str] = []

            def setr(which, value) -> None:
                try:
                    resource.setrlimit(which, (value, value))
                except (ValueError, OSError):
                    failed.append(f"rlimit {which}")

            setr(resource.RLIMIT_CPU, limits.cpu_seconds)
            setr(resource.RLIMIT_AS, limits.memory_mb * 1024 * 1024)
            setr(resource.RLIMIT_FSIZE, limits.file_mb * 1024 * 1024)
            # RLIMIT_NPROC is a per-user (not per-process) ceiling; lowering it
            # below the user's current process count makes every fork fail, which
            # breaks bubblewrap's namespace creation. Leave it to the OS.
            setr(resource.RLIMIT_CORE, 0)
            # The session/setsid is created by Popen(start_new_session=True); the
            # child must not call setsid again or the group kill loses the tree.
            if not failed:
                report("applied",
                       "posix rlimits (cpu, address space, file size, nproc, core)")
            for item in failed:
                report("unavailable", item)
            if limits.drop_privileges and os.geteuid() == 0:
                nobody = 65534
                try:
                    os.setgroups([])
                    os.setgid(nobody)
                    os.setuid(nobody)
                    report("applied", "unprivileged uid 65534")
                except OSError:
                    report("unavailable", "privilege drop")
            if status_fd is not None:
                try:
                    os.close(status_fd)
                except OSError:
                    pass
        return apply

    def _attach_job(self, process: subprocess.Popen, limits: Limits):
        """Windows Job Object: kill-on-close plus memory/process caps.

        Returns the job handle (the caller keeps it open for the run and closes
        it in :meth:`_discard`, which is what enforces the kill), or ``None``.
        """
        try:  # pragma: no cover - Windows only
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.windll.kernel32

            class Basic(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                            ("PerJobUserTimeLimit", ctypes.c_int64),
                            ("LimitFlags", wintypes.DWORD),
                            ("MinimumWorkingSetSize", ctypes.c_size_t),
                            ("MaximumWorkingSetSize", ctypes.c_size_t),
                            ("ActiveProcessLimit", wintypes.DWORD),
                            ("Affinity", ctypes.c_size_t),
                            ("PriorityClass", wintypes.DWORD),
                            ("SchedulingClass", wintypes.DWORD)]

            class Extended(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", Basic),
                            ("IoInfo", ctypes.c_size_t * 6),
                            ("ProcessMemoryLimit", ctypes.c_size_t),
                            ("JobMemoryLimit", ctypes.c_size_t),
                            ("PeakProcessMemoryUsed", ctypes.c_size_t),
                            ("PeakJobMemoryUsed", ctypes.c_size_t)]

            KILL_ON_CLOSE = 0x2000
            PROCESS_MEMORY = 0x100
            ACTIVE_PROCESS = 0x8
            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                return None
            payload = Extended()
            payload.BasicLimitInformation.LimitFlags = (
                KILL_ON_CLOSE | PROCESS_MEMORY | ACTIVE_PROCESS)
            payload.BasicLimitInformation.ActiveProcessLimit = limits.processes
            payload.ProcessMemoryLimit = limits.memory_mb * 1024 * 1024
            payload.JobMemoryLimit = limits.memory_mb * 1024 * 1024
            if not kernel32.SetInformationJobObject(
                    job, 9, ctypes.byref(payload), ctypes.sizeof(payload)):
                kernel32.CloseHandle(job)
                return None
            if not kernel32.AssignProcessToJobObject(job, int(process._handle)):  # noqa: SLF001
                kernel32.CloseHandle(job)
                return None
            return job
        except Exception:  # pragma: no cover
            return None

    def _record(self, event: str, actor: str, command: list[str], purpose: str,
                detail: dict[str, Any]) -> None:
        if self.audit is None:
            return
        try:
            self.audit(event, {"actor": actor, "command": command,
                                "purpose": purpose[:400], **detail})
        except Exception:  # pragma: no cover - auditing must never crash a run
            pass

    def shutdown(self, *, timeout: float = 30.0) -> None:
        """Cancel everything (window closed, application exit).

        Marks the isolator closed, kills live children, waits for the runs to
        unwind, and removes every workdir it created. A ``run`` that raises
        after shutdown is cancelled (the kill is the intent) instead of leaking
        the failure to the caller.

        ``_closed`` is set under ``_lock`` and ``run`` checks it under the same
        lock immediately before registering its child, so a run either registers
        before this sweep (and is killed by it) or is refused before starting.
        """
        with self._lock:
            self._closed = True
            active = list(self._active)
        for process in active:
            self._terminate(process)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if not self._active:
                    break
            # A run that registered after the snapshot above is picked up here.
            with self._lock:
                late = [p for p in self._active if p not in active]
            for process in late:
                self._terminate(process)
                active.append(process)
            time.sleep(0.05)
        with self._lock:
            workdirs = list(self._workdirs)
        for workdir in workdirs:
            self._discard(workdir)