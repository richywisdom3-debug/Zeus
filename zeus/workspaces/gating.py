"""Approval-gated execution helper for workspace actions."""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QObject

from ..widgets.tasks import run_async


def gated(ctx, owner: QObject, *, action: str, tier: str, reason: str,
          work: Callable[[], Any], on_done: Callable[[Any], None] | None = None,
          on_error: Callable[[str], None] | None = None,
          target: str = "", evidence: str = "", category: str = "operation",
          rollback: str = "", timeout: float = 3600.0) -> None:
    """Submit an approval request, then run ``work`` only if it is granted."""
    request = ctx.approvals.submit(
        project_id=ctx.project_id, requester="operator", category=category,
        action=action, target=target or ctx.project().get("name", ""), tier=tier,
        reason=reason, evidence=evidence,
        rollback=rollback or "No automatic rollback; review generated artifacts.")
    ctx.approvals_changed.emit()

    if request.status in ("BLOCKED", "REJECTED"):
        message = request.comments or request.reason or f"request {request.status.lower()}"
        ctx.notify(f"Blocked: {message}", "danger")
        ctx.play("reject")
        if on_error:
            on_error(message)
        return
    if request.status == "APPROVED":
        _execute(ctx, owner, work, on_done, on_error)
        return

    ctx.notify(f"{tier} action awaits approval — open APPROVALS to decide", "warn")
    ctx.play("alert")

    def wait_for_decision():
        return ctx.approvals.wait(request.id, timeout=timeout)

    def decided(result) -> None:
        if result is None:
            ctx.notify("Approval request timed out", "warn")
            if on_error:
                on_error("approval timed out")
            return
        if result.status != "APPROVED":
            ctx.notify(f"Action {result.status.lower()} by {result.reviewer or 'operator'}",
                       "warn")
            if on_error:
                on_error(f"{result.status.lower()}")
            return
        _execute(ctx, owner, work, on_done, on_error)

    run_async(owner, wait_for_decision, decided,
              lambda message: on_error(message) if on_error else None,
              name="zeus-approval-wait")


def _execute(ctx, owner: QObject, work, on_done, on_error) -> None:
    def done(result) -> None:
        if on_done:
            on_done(result)

    def failed(message: str) -> None:
        ctx.notify(message, "danger")
        if on_error:
            on_error(message)

    run_async(owner, work, done, failed, name="zeus-gated-work")
