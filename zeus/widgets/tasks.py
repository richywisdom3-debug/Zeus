"""Run blocking work off the UI thread and deliver the result safely."""
from __future__ import annotations

import threading
import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal


class Bridge(QObject):
    done = Signal(object)
    failed = Signal(str)


def run_async(owner: QObject, work: Callable[[], Any],
              on_done: Callable[[Any], None] | None = None,
              on_error: Callable[[str], None] | None = None,
              name: str = "zeus-task") -> Bridge:
    """Execute ``work`` in a daemon thread, deliver on the owner's thread.

    The bridge is parented to ``owner`` so it lives as long as the widget and is
    destroyed with it; the worker never touches Qt widgets directly.
    """
    bridge = Bridge(owner)
    if on_done is not None:
        bridge.done.connect(on_done)
    if on_error is not None:
        bridge.failed.connect(on_error)

    def runner() -> None:
        try:
            result = work()
        except Exception as exc:  # noqa: BLE001 - surfaced to the operator
            detail = f"{type(exc).__name__}: {exc}"
            try:
                bridge.failed.emit(detail)
            except RuntimeError:
                pass
            return
        try:
            bridge.done.emit(result)
        except RuntimeError:
            pass

    thread = threading.Thread(target=runner, name=name, daemon=True)
    bridge._thread = thread  # keep a reference for diagnostics
    thread.start()
    return bridge


def describe_error(exc: BaseException) -> str:
    return "".join(traceback.format_exception_only(type(exc), exc)).strip()
