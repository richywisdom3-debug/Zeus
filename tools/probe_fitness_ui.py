"""Drive the EVOLUTION workspace's MEASURE FITNESS path end to end."""
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["ZEUS_NO_INTRO"] = "1"
os.environ["ZEUS_DATA_DIR"] = str(Path(tempfile.gettempdir()) / "zeus-fitness-ui")
sys.path.insert(0, ".")

from PySide6.QtWidgets import QApplication  # noqa: E402

from zeus.app import build_context  # noqa: E402
from zeus.theme import PALETTES, Theme, Typography  # noqa: E402
from zeus.workspaces.evolution import EvolutionWorkspace  # noqa: E402

app = QApplication.instance() or QApplication([])
ctx, _controller = build_context(app)
theme = Theme(palette=PALETTES["matrix"], typography=Typography.discover(base_size=10))
ws = EvolutionWorkspace(ctx)
ws.set_theme(theme)
ws.resize(1500, 950)
ws.show()

# Snapshot the live genome (first snapshot becomes champion), then breed a
# candidate: the dropdown intentionally lists only non-champion genomes.
ws._snapshot_live()
app.processEvents()
ws._propose()
for _ in range(200):
    app.processEvents()
    if ws.candidate_box.count():
        break
    import time
    time.sleep(0.05)
app.processEvents()
print("candidates:", [ws.candidate_box.itemText(i) for i in range(ws.candidate_box.count())])
print("current data:", ws.candidate_box.currentData())

ws._measure_fitness()
for _ in range(600):
    app.processEvents()
    if ws.fitness_button.isEnabled():
        break
    import time
    time.sleep(0.05)
app.processEvents()
print("button re-enabled:", ws.fitness_button.isEnabled())
print("mapping:", ws.mapping_label.text())
out = Path(tempfile.gettempdir()) / "zeus-fitness-lab.txt"
logger = ws.fitness_view
try:
    text = "\n".join(block.text() for block in logger._blocks)  # noqa: SLF001
except Exception:
    text = str(logger.toPlainText()) if hasattr(logger, "toPlainText") else "?"
print("---- fitness view ----")
print(text)
out.write_text(text, encoding="utf-8")
