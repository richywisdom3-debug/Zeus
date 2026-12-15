"""Capture real screenshots of the running ZEUS application.

This is not a mockup: it builds the same context and MainWindow the application
uses, shows every workspace, and grabs the widget as Qt actually painted it.

Run with a visible window (best fidelity on Windows)::

    py tools/screenshots.py

Output goes to ``docs/screenshots/``.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "docs" / "screenshots"


def main() -> int:
    # A real platform window, not offscreen: offscreen renders glyphs as boxes.
    os.environ.pop("QT_QPA_PLATFORM", None)
    tmp = tempfile.mkdtemp(prefix="zeus-shot-")
    os.environ["ZEUS_DATA_DIR"] = tmp
    os.environ["ZEUS_NO_INTRO"] = "1"
    try:
        return _run()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run() -> int:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication
    from zeus.app import build_context, shutdown
    from zeus.main_window import MainWindow
    from zeus.workspaces import WORKSPACES

    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    ctx, controller = build_context(app)
    window = MainWindow(ctx, controller)
    window.resize(1600, 1000)
    window.show()

    def settle(frames: int = 12) -> None:
        """Let layout, painting and any animation finish before grabbing."""
        for _ in range(frames):
            app.processEvents()
            QTimer.singleShot(0, lambda: None)
            app.processEvents()

    settle(30)
    keys = ["ops", *WORKSPACES]
    written: list[str] = []
    for key in keys:
        try:
            window.show_workspace(key)
            settle()
            pixmap = window.grab()
            safe = key.replace("/", "-").replace(" ", "-")
            path = OUT / f"{safe}.png"
            pixmap.save(str(path), "PNG")
            written.append(f"{key}: {pixmap.width()}x{pixmap.height()} -> {path.name}")
        except Exception as exc:  # keep going: one bad workspace must not stop all
            written.append(f"{key}: FAILED {type(exc).__name__}: {exc}")

    window.close()
    shutdown(ctx)
    for line in written:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
