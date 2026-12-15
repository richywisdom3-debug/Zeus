import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, ".")
from zeus import runtime_isolation as ri  # noqa: E402

PY = sys.executable


def leftovers():
    return sorted(p.name for p in Path(tempfile.gettempdir()).glob("zeus-run-*"))


for name in leftovers():
    shutil.rmtree(Path(tempfile.gettempdir()) / name, ignore_errors=True)

iso = ri.RuntimeIsolator()

cases = {
    "plain": dict(command=[PY, "-c", "print(1)"]),
    "exit1": dict(command=[PY, "-c", "raise SystemExit(1)"]),
    "withfile": dict(command=[PY, "-c", "print(open('poc.txt').read())"],
                     cwd_contents={"poc.txt": b"payload"}),
    "timeout": dict(command=[PY, "-c", "import time; time.sleep(30)"],
                    limits=ri.Limits(wall_seconds=1.0, cpu_seconds=5)),
    "bigout": dict(command=[PY, "-c", "print('y'*200000)"],
                   limits=ri.Limits(wall_seconds=30, output_bytes=4096)),
    "stdin": dict(command=[PY, "-c", "import sys; print(sys.stdin.read())"],
                  input_bytes=b"hello"),
}
for label, kwargs in cases.items():
    kwargs.setdefault("limits", ri.Limits(wall_seconds=30))
    run = iso.run(**kwargs)
    print(f"{label:10s} exit={run.exit_status} leftover={leftovers()} "
          f"workdir_exists={Path(run.workdir).exists()}")
