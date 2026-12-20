#!/usr/bin/env python3
"""A tiny X11 target window used by probe_desktop_x11.py."""
import os, sys, time
import tkinter as tk

pid_file = sys.argv[1] if len(sys.argv) > 1 else "/tmp/zeus_probe.pid"
text_file = sys.argv[2] if len(sys.argv) > 2 else "/tmp/zeus_probe.txt"
click_file = sys.argv[3] if len(sys.argv) > 3 else "/tmp/zeus_probe_click.txt"

with open(pid_file, "w") as f:
    f.write(str(os.getpid()))

root = tk.Tk()
root.title("ZEUS Probe")
root.geometry("400x200+100+100")
entry = tk.Entry(root, width=40)
entry.pack(padx=20, pady=20)

def commit(event=None):
    with open(text_file, "w") as f:
        f.write(entry.get())

entry.bind("<Return>", commit)

btn = tk.Button(root, text="Probe Button")
def on_click(event):
    with open(click_file, "w") as f:
        f.write(f"{event.x},{event.y}")
btn.bind("<Button-1>", on_click)
btn.pack(pady=10)

root.update_idletasks()
root.update()
# keep running
try:
    root.mainloop()
except KeyboardInterrupt:
    pass
