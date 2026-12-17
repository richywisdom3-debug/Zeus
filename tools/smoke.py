"""Offscreen GUI smoke: construct every workspace and exercise the shell.

Run with::

    QT_QPA_PLATFORM=offscreen ZEUS_DATA_DIR=<tmp> py tools/smoke.py

Exit code 0 means every workspace constructed, was shown, refreshed, and the
window shut down cleanly. Failures print their traceback and exit non-zero.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    tmp = tempfile.mkdtemp(prefix="zeus-smoke-")
    os.environ["ZEUS_DATA_DIR"] = tmp
    os.environ["ZEUS_NO_INTRO"] = "1"
    code = 1
    try:
        code = _run()
    finally:
        # Always remove the scratch data directory, including on failure, so a
        # smoke run never leaves a database behind in the temp folder. A failure
        # to remove is reported rather than hidden: it means something still
        # holds the database open, which is itself a defect worth seeing.
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.exists(tmp):
            print(f"WARNING: could not remove {tmp} (files still open)",
                  file=sys.stderr)
    return code


def _run() -> int:
    from PySide6.QtWidgets import QApplication
    from zeus.app import build_context, shutdown
    from zeus.main_window import MainWindow
    from zeus.workspaces import WORKSPACES

    app = QApplication.instance() or QApplication([])
    failures: list[str] = []
    ctx, controller = build_context(app)
    window = MainWindow(ctx, controller)
    window.show()
    app.processEvents()

    keys = ["ops", *WORKSPACES]
    for key in keys:
        try:
            window.show_workspace(key)
            app.processEvents()
            workspace = window._workspaces[key]
            workspace.refresh()
            app.processEvents()
        except Exception:
            failures.append(f"{key}:\n{traceback.format_exc()}")

    try:
        window._sample()
        window._drain_engine()
        window._sync_approvals()
        window.close()
        app.processEvents()
    except Exception:
        failures.append(f"shell:\n{traceback.format_exc()}")
    finally:
        # Release the database, store and log file, exactly as a real exit does.
        shutdown(ctx)

    print(f"workspaces: {len(keys)}  failures: {len(failures)}")
    for failure in failures:
        print(failure)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
