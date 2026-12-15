"""Capture the real startup intro at several points in its animation."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "docs" / "screenshots"


def main() -> int:
    os.environ.pop("QT_QPA_PLATFORM", None)
    tmp = tempfile.mkdtemp(prefix="zeus-intro-")
    os.environ["ZEUS_DATA_DIR"] = tmp
    os.environ["ZEUS_NO_INTRO"] = "1"
    try:
        return _run()
    finally:
        # A capture run must not leave a profile behind, and a failure to remove
        # it is worth seeing rather than hiding.
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.exists(tmp):
            print(f"WARNING: could not remove {tmp} (files still open)",
                  file=sys.stderr)


def _run() -> int:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication
    from zeus.app import build_context, shutdown
    from zeus.startup import PHRASE, StartupOverlay

    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    ctx, _ = build_context(app)
    overlay = StartupOverlay(ctx.theme, ctx, reduced_motion=False)
    overlay.resize(1600, 1000)
    overlay.show()

    print("PHRASE in source:", repr(PHRASE))
    for frame, label in ((10, "early"), (45, "rain"), (90, "phrase")):
        for _ in range(frame if frame == 10 else 1):
            app.processEvents()
        # advance the animation by pumping events
        deadline = frame
        for _ in range(deadline):
            app.processEvents()
            QTimer.singleShot(1, lambda: None)
            app.processEvents()
        pix = overlay.grab()
        path = OUT / f"intro-{frame:03d}-{label}.png"
        pix.save(str(path), "PNG")
        print(f"  {label}: {pix.width()}x{pix.height()} -> {path.name}")

    overlay.close()
    shutdown(ctx)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
