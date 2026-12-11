"""Startup banner (with the use-at-your-own-risk advisory): an old red oak (giant furrowed trunk, mossy root flare, a person for scale)
and the name in big letters. Printed to stderr so piped/JSON output stays clean.
Disable with --no-banner or REDREDOAK_NO_BANNER=1."""
from __future__ import annotations

import os
import sys

TREE = r"""
  \    |   /      |(|  )|  |) (|  |(  )| |) ||  )| (|  |                \  |  /
   \   |  /       | |) (|  |(  )| |) ||  )| (|  |( |)  |                 \ | /
    \  | /        | |(  )| |) ||  )| (|  |( |)  (|  )| |                  \|/
     \ |/         | |) ||  )| (|  |( |)  (|  )|  |) (| |                   |
      \|          | )| (|  |( |)  (|  )|  |) (|  |(  )||                   |
       |          | |( |)  (|  )|  |) (|  |(  )| |) || |                   |
       |          | (|  )|  |) (|  |(  )| |) ||  )| (| |                   |
       |          |  |) (|  |(  )| |) ||  )| (|  |( |) |      ___          |
       |          |% |(  )| |) ||  )| (|  |( |)  (|  )%|     (o_o)         |
       |          |%%|) ||  )| (|  |( |)  (|  )|  |) %%|=====|##|\         |
       |          |%%%| (|  |( |)  (|  )|  |) (|  |(%%%|     |##|          |
       |         /%%%%% |)  (|  )|  |) (|  |(  )| |%%%%%\    |##|          |
       |        /%%%%%%% )|  |) (|  |(  )| |) ||  %%%%%%%\   /  \          |
       |       /%%%%%%%%%(|  |(  )| |) ||  )| (| %%%%%%%%%\ /    \         |
            /%%%%%%%%%%%%%%%%%%%%%%%/\%%%%%%%%%%%%%%%%%%%%%%%\
      ,;'/%%%%%%%%%%%%%%%%%%%%%%%%%/  \%%%%%%%%%%%%%%%%%%%%%%%%%\,;',;',;
,;',;'/%%%%%%%%%%%%%%%%%%%%%%%%%%%/    \%%%%%%%%%%%%%%%%%%%%%%%%%%%\,;',;',;
;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;',;
"""

FONT = {
    "R": [" ____  ", "|  _ \\ ", "| |_) |", "|  _ < ", "|_| \\_\\"],
    "E": [" _____ ", "| ____|", "|  _|  ", "| |___ ", "|_____|"],
    "D": [" ____  ", "|  _ \\ ", "| | | |", "| |_| |", "|____/ "],
    "O": ["  ___  ", " / _ \\ ", "| | | |", "| |_| |", " \\___/ "],
    "A": ["    _    ", "   / \\   ", "  / _ \\  ", " / ___ \\ ", "/_/   \\_\\"],
    "K": [" _  __", "| |/ /", "| ' / ", "| . \\ ", "|_|\\_\\"],
    " ": ["   "] * 5,
}


def big(text: str) -> str:
    rows = ["" for _ in range(5)]
    for ch in text.upper():
        glyph = FONT.get(ch, FONT[" "])
        for i in range(5):
            rows[i] += glyph[i]
    return "\n".join(r.rstrip() for r in rows)


def _color_ok(stream) -> bool:
    if os.environ.get("NO_COLOR") or not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing in the Windows console
    return True


def _paint_tree(tree: str) -> str:
    brown, moss, leaf, reset = "\033[38;5;94m", "\033[38;5;64m", "\033[38;5;130m", "\033[0m"
    out = []
    for ch in tree:
        if ch == "%":
            out.append(moss + ch + reset)
        elif ch in ",;'.":
            out.append(leaf + ch + reset)
        elif ch in "|()/\\_":
            out.append(brown + ch + reset)
        else:
            out.append(ch)
    return "".join(out)


ADVISORY = ("ADVISORY: Red Red Oak does not replace GCP container scanning (or any managed "
            "scanner) for\nproduction-level security. Results can miss vulnerabilities and AI "
            "repairs can be wrong.\nNo warranty: you use this software at your own risk.")


def render(color: bool = False) -> str:
    title = big("Red Red Oak")
    sub = "local container vulnerability scanner  |  scan -> root cause -> repair -> verify"
    if color:
        return (_paint_tree(TREE) + "\n\033[1;31m" + title + "\033[0m\n  " + sub + "\n\n"
                + "\033[1;33m" + ADVISORY + "\033[0m\n")
    return TREE + "\n" + title + "\n  " + sub + "\n\n" + ADVISORY + "\n"


def show_advisory(stream=None) -> None:
    """Advisory alone, for runs with the banner turned off."""
    stream = stream or sys.stderr
    try:
        stream.write(ADVISORY.replace("\n", " ") + "\n")
        stream.flush()
    except (UnicodeEncodeError, OSError):
        pass


def show(stream=None) -> None:
    stream = stream or sys.stderr
    try:
        stream.write(render(_color_ok(stream)) + "\n")
        stream.flush()
    except (UnicodeEncodeError, OSError):
        pass


if __name__ == "__main__":
    show(sys.stdout)
