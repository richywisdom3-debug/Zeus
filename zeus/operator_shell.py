"""Operator shell (Tier B): run a local command the human just approved.

Every guard is explicit and cannot be relaxed per call:

* **off by default** - ``security.operator_shell`` must be enabled in settings;
* **approval** - the capability that reaches this module is declared
  ``requires_human=True``, so the boundary raises ``ApprovalRequired`` unless a
  human approved that exact call. This module never approves itself;
* **no shell** - the command is parsed with :func:`shlex.split` and executed as
  an argv list, so quoting, ``;``, ``|``, ``&&``, redirects and ``$(...)`` are
  refused instead of being interpreted;
* **unrecoverable denylist** - destructive system/storage/credential commands
  cannot be approved at all;
* **audit** - argv, cwd, exit code, duration and output tails are written to the
  hash-chained audit log whether the command succeeds or fails.
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

CONFIG_KEY = "security.operator_shell"

# Substrings that are refused outright: these are the ones a wrong keystroke
# cannot undo. Matching is on the normalised lower-case command line.
DENY = (
    "mkfs", "wipefs", "diskpart", "clean all", "format ", "format.com",
    "rm -rf /", "rm -rf /*", "rmdir /s /q c:\\", "del /f /s /q c:\\",
    "dd if=", "shred ", "cipher /w", "vssadmin delete", "bcdedit",
    "shutdown", "reboot", "halt", "init 0", "poweroff",
    "net user", "net localgroup administrators", "chpasswd", "passwd ",
    "reg delete hklm", "reg delete hkcu\\software\\microsoft\\windows\\currentversion",
    ":(){", "> /dev/sda", "of=/dev/",
)

# Characters that would make the command's meaning depend on a shell parser.
SHELL_META = (";", "|", "&", "`", "$(", ">", "<", "\n", "\r", "||", "&&")


class OperatorShellError(PermissionError):
    """The command is disabled, refused, or could not be parsed."""


class OperatorShell:
    """Human-approved local command execution with an audit record."""

    def __init__(self, db=None, config=None, project_id: str = "", *,
                 timeout: float = 60.0):
        self.db = db
        self.config = config
        self.project_id = project_id
        self.timeout = float(timeout)

    # ---- policy ----
    def enabled(self) -> bool:
        if self.config is None:
            return False
        try:
            # Strict identity check: only a real boolean True enables the shell.
            return self.config.get(CONFIG_KEY, False) is True
        except Exception:
            return False

    def argv(self, command: str) -> list[str]:
        """Parse and validate a command line into a concrete argv list."""
        if not self.enabled():
            raise OperatorShellError(
                "the operator shell is disabled; enable security.operator_shell in settings")
        text = str(command or "").strip()
        if not text:
            raise OperatorShellError("empty command")
        if len(text) > 4000:
            raise OperatorShellError("command is too long")
        lowered = text.lower()
        for token in DENY:
            if token in lowered:
                raise OperatorShellError(f"refused: {token.strip()!r} cannot be approved")
        for token in SHELL_META:
            if token in text:
                raise OperatorShellError(
                    f"refused: shell metacharacter {token!r}; pass a single argv")
        try:
            parts = shlex.split(text, posix=True)
        except ValueError as exc:
            raise OperatorShellError(f"could not parse command: {exc}") from None
        if not parts:
            raise OperatorShellError("empty command")
        resolved = shutil.which(parts[0]) or ""
        if not resolved:
            raise OperatorShellError(f"{parts[0]!r} is not on PATH")
        return [resolved, *parts[1:]]

    # ---- execution ----
    def run(self, command: str, cwd: str = "", timeout: float | None = None) -> dict[str, Any]:
        argv = self.argv(command)
        default_limit = self.timeout if self.timeout > 0 else 60.0
        try:
            limit = default_limit if timeout is None else float(timeout)
        except (TypeError, ValueError):
            limit = default_limit
        if not (limit > 0) or limit != limit or limit == float("inf"):
            limit = default_limit
        started = time.perf_counter()
        try:
            completed = subprocess.run(argv, cwd=cwd or None, capture_output=True,
                                       timeout=limit, text=True, errors="replace")
            result = {"exit": int(completed.returncode),
                      "stdout": (completed.stdout or "")[-4000:],
                      "stderr": (completed.stderr or "")[-4000:]}
        except subprocess.TimeoutExpired:
            result = {"exit": -1, "stdout": "", "stderr": f"timed out after {limit:.0f}s"}
        except OSError as exc:
            result = {"exit": -1, "stdout": "", "stderr": str(exc)}
        duration_ms = round((time.perf_counter() - started) * 1000.0, 3)
        outcome = {**result, "argv": argv, "cwd": cwd or "", "duration_ms": duration_ms,
                   "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self._audit(outcome)
        return outcome

    def _audit(self, detail: dict[str, Any]) -> None:
        if self.db is None:
            return
        try:
            self.db.audit("operator", "desktop.command",
                          {**detail, "project_id": self.project_id})
        except Exception:
            pass
