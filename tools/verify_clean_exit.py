"""Does ZEUS release its data directory on exit?

Drives the real window through the same calls ``zeus.app.main`` makes, then runs
the same shutdown that ``main`` performs in its ``finally`` block, and finally
checks from a *separate* process that the directory can be deleted. A separate
process matters: holding the files would otherwise be masked by the same
interpreter that holds them.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHILD = r'''
import os, sys
sys.path.insert(0, {root!r})
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["ZEUS_NO_INTRO"] = "1"
os.environ["ZEUS_DATA_DIR"] = {data!r}
from PySide6.QtWidgets import QApplication
from zeus.app import build_context, shutdown
from zeus.main_window import MainWindow

app = QApplication.instance() or QApplication([])
ctx, controller = build_context(app)
window = MainWindow(ctx, controller)
window.show()
app.processEvents()
window.show_workspace("ops")
app.processEvents()
window.close()
app.processEvents()
del window, controller
shutdown(ctx)
print("child: shutdown complete")
'''


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="zeus-exit-"))
    data = base / "profile"
    script = CHILD.format(root=str(ROOT), data=str(data))
    try:
        proc = subprocess.run([sys.executable, "-c", script], cwd=str(ROOT),
                              capture_output=True, text=True, timeout=180)
        print(f"child exit code: {proc.returncode}")
        if "shutdown complete" not in (proc.stdout or ""):
            print((proc.stderr or "")[-1200:])
            print("RESULT: FAILED - child did not reach shutdown")
            return 1
        # From this process, delete what the child left behind.
        if not data.exists():
            print("RESULT: OK - nothing left behind")
            return 0
        try:
            import shutil
            shutil.rmtree(data)
            print("RESULT: OK - every file released on exit")
            return 0
        except OSError as exc:
            leftovers = sorted(p.name for p in data.rglob("*") if p.is_file())
            print(f"RESULT: FAILED - still locked: {exc}")
            print("  leftovers:", leftovers[:8])
            return 1
    except subprocess.TimeoutExpired:
        print("RESULT: FAILED - child hung (did not exit)")
        return 1
    finally:
        import shutil
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
