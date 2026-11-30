#!/usr/bin/env python3
"""What the containers and the operator log print, made safe for the operator's terminal, and still readable.

Reads stdin, writes stdout, a line at a time (so that `deploy logs -f` follows). Text is taken as UTF-8: every
printable character passes, accented letters included (the party's Portuguese words, read as a person at the till
will read them: ç, ã, é). Replaced by `?`: each control character (C0 but tab and line end, DEL, C1: so no escape
sequence ever reaches the terminal, nor the one-byte CSI U+009B), each format character (the direction overrides and
the invisible ones, which can make a line read other than it is), each surrogate, private-use or unassigned code
point, the line and paragraph separators, and each byte that is not UTF-8.

    ... | python3 -I deploy/pilot/printable.py
"""

from __future__ import annotations

import sys
import unicodedata

KEPT = {"\n", "\t"}
REPLACED = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def clean(text: str) -> str:
    return "".join(
        char if char in KEPT or unicodedata.category(char) not in REPLACED else "?" for char in text
    )


def main() -> int:
    out = sys.stdout.buffer
    for raw in sys.stdin.buffer:
        out.write(clean(raw.decode("utf-8", errors="replace").replace("�", "?")).encode("utf-8"))
        out.flush()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # (a pager or head closed the pipe: nothing more to show)
        sys.exit(0)
