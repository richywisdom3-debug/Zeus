import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, ".")

from zeus import runtime_isolation as ri  # noqa: E402

events: list[tuple[str, dict]] = []
iso = ri.RuntimeIsolator(audit=lambda event, detail: events.append((event, detail)))
print("capabilities:", ri.platform_capabilities())

run = iso.run([sys.executable, "-c",
               "import os,sys; print('cwd', os.getcwd()); print('secret', "
               "os.environ.get('AWS_SECRET_ACCESS_KEY')); "
               "print('zeus', os.environ.get('ZEUS_ISOLATED'))"],
              limits=ri.Limits(wall_seconds=20))
print("run:", run.summary())
print("stdout:", run.stdout.strip())
print("applied:", run.controls_applied)
print("unavailable:", run.controls_unavailable)
print("audit:", [(e, d.get('exit_status')) for e, d in events])

timeout_run = iso.run([sys.executable, "-c", "while True: pass"],
                       limits=ri.Limits(wall_seconds=1.5, cpu_seconds=5))
print("timeout:", timeout_run.summary(), "killed:", timeout_run.killed)

big = iso.run([sys.executable, "-c", "print('x'*100000)"],
              limits=ri.Limits(wall_seconds=20, output_bytes=1000))
print("output cap:", len(big.stdout), "truncated:", big.truncated)

for bad in (["cmd.exe", "/c", "echo hi"], ["cmd.exe", "/c", "echo hi && del x"],
            ["definitely-not-a-real-binary"]):
    try:
        iso.run(bad, limits=ri.Limits(wall_seconds=5))
        print("ERROR allowed:", bad)
    except ri.PolicyDenied as exc:
        print("refused:", " ".join(bad)[:30], "->", exc)

leftovers = [p for p in Path(tempfile.gettempdir()).glob("zeus-run-*")]
print("leftover temp dirs:", leftovers)

started = time.perf_counter()
quick = iso.run([sys.executable, "-c", "print('hi')"], limits=ri.Limits(wall_seconds=10))
print(f"startup overhead: {quick.elapsed:.3f}s exit={quick.exit_status}")
iso.shutdown()
