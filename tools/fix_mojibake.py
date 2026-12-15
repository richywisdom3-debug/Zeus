"""Find and repair UTF-8 text that was double-encoded (Latin-1 read as UTF-8).

The signature: a correctly-encoded character like ``·`` (``C2 B7``) was read as
Latin-1 (producing ``Â·``) and saved as UTF-8 again (``C3 82 C2 B7``). Repair is
the inverse and is only applied when the round-trip is provably lossless.

Usage::

    py tools/fix_mojibake.py          # report only
    py tools/fix_mojibake.py --write  # repair in place
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist",
             "build", ".pytest_cache"}
SUFFIXES = {".py", ".md", ".txt", ".toml", ".cfg", ".sh", ".desktop", ".json"}

# Sequences that can only arise from mojibake, not from deliberate text.
# Each maps the broken form to the character it was meant to be. The broken
# forms arise when UTF-8 bytes are decoded with different legacy code pages, so
# they arrive as several distinct characters rather than a clean Latin-1 round
# trip; the round-trip repair below still handles the simple one-round cases.
KNOWN = {
    "\u00e2\u20ac\u201d": "\u2014",   # â€"  em dash
    "\u00e2\u20ac\u201c": "\u2013",   # â€œ  en dash
    "\u00e2\u20ac\u2122": "\u2019",   # â€™  right single quote
    "\u00e2\u20ac\u0153": "\u201c",   # â€œ  left double quote
    "\u00e2\u20ac\u009d": "\u201d",   # â€   right double quote
    "\u00e2\u20ac\u00a6": "\u2026",   # â€¦  ellipsis
    "\u00e2\u20ac\u00a2": "\u2022",   # â€¢  bullet
    "\u00c3\u0082\u00c2\u00b7": "\u00b7",  # Â· middle dot
    "\u00c2\u00b7": "\u00b7",         # Â· middle dot (one round)
    "\u00c3\u00a2\u00c2\u00a6": "\u2026",
    "\u00c3\u00a2\u00e2\u201a\u00ac\u00e2\u20ac\u009d": "\u2014",
}

SUSPECT = re.compile(r"(?:Ã[\x80-\xbf]|â€[\x80-\xbf]|Â[\x80-\xbf\xa0-\xbf]|â€)")


def _once(line: str) -> str | None:
    """Undo one round of UTF-8 -> Latin-1 corruption, or None if not possible."""
    try:
        candidate = line.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return None
    return None if "\ufffd" in candidate else candidate


def repair(text: str) -> tuple[str, int]:
    """Return (fixed_text, replacements).

    Known broken sequences are replaced directly; anything left that a clean
    UTF-8 -> Latin-1 round trip can unwind is unwound too. Applied repeatedly
    because an already-broken file can have been saved again.
    """
    out: list[str] = []
    changed = 0
    for line in text.splitlines(keepends=True):
        if not SUSPECT.search(line):
            out.append(line)
            continue
        current = line
        for _ in range(4):
            before = current
            for broken, fixed in KNOWN.items():
                if broken in current:
                    current = current.replace(broken, fixed)
            if current == before:
                candidate = _once(current)
                if candidate and candidate != current and not SUSPECT.search(candidate):
                    current = candidate
            if current == before or not SUSPECT.search(current):
                break
        if current != line and not SUSPECT.search(current):
            out.append(current)
            changed += 1
        else:
            out.append(line)  # leave anything ambiguous untouched
    return "".join(out), changed


def main(argv: list[str]) -> int:
    write = "--write" in argv
    total_files = 0
    total_lines = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in SUFFIXES:
            continue
        if SKIP_DIRS & set(path.relative_to(ROOT).parts):
            continue
        if path.name == "fix_mojibake.py":  # this file quotes the broken forms
            continue
        try:
            original = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        fixed, n = repair(original)
        if not n:
            continue
        total_files += 1
        total_lines += n
        print(f"{path.relative_to(ROOT)}: {n} line(s)")
        for before in original.splitlines():
            if SUSPECT.search(before):
                print(f"    BEFORE: {before.strip()[:100]}")
                break
        if write:
            path.write_text(fixed, encoding="utf-8", newline="")
    mode = "repaired" if write else "would repair"
    print(f"\n{mode}: {total_lines} line(s) in {total_files} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
