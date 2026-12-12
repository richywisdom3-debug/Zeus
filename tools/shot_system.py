"""Render the SYSTEM workspace (isolation panel) to a PNG for visual review."""
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["ZEUS_NO_INTRO"] = "1"
os.environ["ZEUS_DATA_DIR"] = str(Path(tempfile.gettempdir()) / "zeus-shot")
sys.path.insert(0, ".")

from PySide6.QtWidgets import QApplication  # noqa: E402

from zeus.app import build_context  # noqa: E402
from zeus.workspaces.system_ws import SystemWorkspace  # noqa: E402

app = QApplication.instance() or QApplication([])
ctx, _controller = build_context(app)
from zeus.theme import PALETTES, Theme, Typography  # noqa: E402

theme = Theme(palette=PALETTES["matrix"], typography=Typography.discover(base_size=10))
ws = SystemWorkspace(ctx)
ws.set_theme(theme)
ws.resize(1500, 1000)
ws.show()
ws.refresh()
app.processEvents()
out = Path(tempfile.gettempdir()) / "zeus-system-isolation.png"
ws.grab().save(str(out))
print("saved", out)
print("isolation labels:", {k: v.text() for k, v in ws.isolation_labels.items()})
ctx.engine.close() if hasattr(ctx.engine, "close") else None
