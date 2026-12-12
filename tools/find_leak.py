import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TEMP = Path(tempfile.gettempdir())
names = subprocess.run([sys.executable, "-m", "pytest", "tests/test_runtime_isolation.py",
                         "--collect-only", "-q", "-p", "no:cacheprovider",
                         "-o", "addopts="], capture_output=True, text=True).stdout.splitlines()
ids = [line.strip() for line in names if line.strip().startswith("tests/test_runtime_isolation.py::")]
print("collected", len(ids))
for stale in TEMP.glob("zeus-run-*"):
    shutil.rmtree(stale, ignore_errors=True)

for test_id in ids:
    for stale in TEMP.glob("zeus-run-*"):
        shutil.rmtree(stale, ignore_errors=True)
    result = subprocess.run([sys.executable, "-m", "pytest", test_id, "-q",
                             "-p", "no:cacheprovider", "-o", "addopts="],
                            capture_output=True, text=True)
    leftover = [p.name for p in TEMP.glob("zeus-run-*")]
    status = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else "?"
    print(f"{test_id.split('::')[-1]:50s} {status:20s} leftover={leftover}")
