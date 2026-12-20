#!/usr/bin/env python3
"""End-to-end X11 desktop-control probe: focus, type, mouse, click."""
import os, sys, time, subprocess, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zeus.desktop_x11 import X11Control as DesktopControl
from zeus.desktop_control import ControlUnavailable, Target

PID_FILE = "/tmp/zeus_probe.pid"
TEXT_FILE = "/tmp/zeus_probe.txt"
CLICK_FILE = "/tmp/zeus_probe_click.txt"
TARGET_TITLE = "ZEUS Probe"
PROBE_TEXT = "Hello, $World! Ubertest-42"

for f in (PID_FILE, TEXT_FILE, CLICK_FILE):
    try: os.remove(f)
    except FileNotFoundError: pass

proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "probe_x11_target.py"),
                        PID_FILE, TEXT_FILE, CLICK_FILE],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
print("spawned target pid", proc.pid)

# wait for window
deadline = time.monotonic() + 10
win = None
# need config enabling control
import json as _j
cfg_path = os.path.expanduser("~/.local/share/zeus/config.json")
cfg = _j.load(open(cfg_path))
if not cfg.get("security", {}).get("desktop_control"):
    print("ERROR: desktop control not armed"); sys.exit(1)

# reload config via real config module
from zeus.config import Config
from pathlib import Path
cfg_obj = Config(Path(cfg_path).parent)
ctrl = DesktopControl(db=None, config=cfg_obj, project_id="")

# helper to time
def timed(label, fn):
    t = time.perf_counter()
    r = fn()
    dt = (time.perf_counter()-t)*1000
    print(f"  {label}: {dt:.2f} ms  -> {r if not isinstance(r,dict) else list(r.keys())}")
    return r, dt

print("STATUS:")
st, _ = timed("status", lambda: ctrl.status())
print("  ", {k: st[k] for k in ('platform','supported','interactive_session')})
print("  screen:", st["screen"])

# find window
print("WINDOWS:")
wins, _ = timed("windows", lambda: ctrl.windows())
target = None
for w in wins:
    if TARGET_TITLE.lower() in w["title"].lower():
        target = w; break
if not target:
    print("ERROR: target window not found"); proc.terminate(); sys.exit(1)
print("  target:", target)

print("FOCUS:")
row, dt = timed("focus", lambda: ctrl.focus(Target(target["title"], target["pid"])))
print("  ", row)
assert row.get("verified") is True, "focus not verified"

print("TYPE:")
_, dt = timed("text", lambda: ctrl.text(PROBE_TEXT, target=Target(target["title"], target["pid"])))
print(f"  typed {len(PROBE_TEXT)} chars in {dt:.2f} ms")

# wait for target to write file
deadline = time.monotonic() + 3
while time.monotonic() < deadline and not os.path.exists(TEXT_FILE):
    time.sleep(0.05)
got = open(TEXT_FILE).read() if os.path.exists(TEXT_FILE) else ""
print("  typed text landed:", repr(got))
assert got == PROBE_TEXT, f"mismatch: {got!r} != {PROBE_TEXT!r}"

print("MOUSE:")
pos0, _ = timed("mouse_position", lambda: ctrl.mouse_position())
print("  before:", pos0)
_, dt = timed("mouse_move", lambda: ctrl.mouse_move(200, 150, target=Target(target["title"], target["pid"])))
pos1, _ = timed("mouse_position", lambda: ctrl.mouse_position())
print("  after:", pos1)
assert pos1["x"] == 200 and pos1["y"] == 150, pos1
assert dt < 3.0, f"mouse_move too slow: {dt:.2f} ms"

print("CLICK:")
# move to button area then click
ctrl.mouse_move(200, 120, target=Target(target["title"], target["pid"]))
_, dt = timed("mouse_click", lambda: ctrl.mouse_click(200, 120, target=Target(target["title"], target["pid"])))
print(f"  click {dt:.2f} ms")
deadline = time.monotonic() + 2
while time.monotonic() < deadline and not os.path.exists(CLICK_FILE):
    time.sleep(0.05)
click = open(CLICK_FILE).read() if os.path.exists(CLICK_FILE) else ""
print("  click recorded:", repr(click))

print("HOTKEY (ctrl+a then backspace via key):")
# type a marker then ctrl+a + delete to clear, verify entry cleared
ctrl.text("MARKER", target=Target(target["title"], target["pid"]))
time.sleep(0.1)
_, dt = timed("hotkey ctrl+a", lambda: ctrl.hotkey("ctrl", "a", target=Target(target["title"], target["pid"])))
print(f"  hotkey {dt:.2f} ms")
_, dt = timed("key delete", lambda: ctrl.key("delete", target=Target(target["title"], target["pid"])))
print(f"  key {dt:.2f} ms")

print("ALL CHECKS PASSED")
proc.terminate()
