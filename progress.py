"""Live status bar for `redredoak run`: stage name, stage number, percent complete, elapsed time.

On a terminal the bar sits on the last line of stderr and is redrawn several times a second;
log lines print above it. Inside a long stage (a Trivy scan, a model reply, a docker build) the
percent creeps toward the end of that stage on an estimate of how long it usually takes, so it
never stands still and never passes the stage's share. When stderr is not a terminal (a pipe, a
log file, CI) it prints one plain line per stage instead.
"""
from __future__ import annotations

import math
import os
import shutil
import sys
import threading
import time

# key -> (label, start %, end %, typical seconds). Attempts share the "repair" span.
STAGES = {
    "preflight": ("checking Docker and the scan engine", 0, 3, 3),
    "db":        ("updating vulnerability databases", 3, 10, 20),
    "build":     ("building the image from the Dockerfile", 10, 20, 90),
    "scan":      ("scanning the image (Trivy; no AI)", 20, 40, 20),
    "report":    ("root-cause analysis (deterministic; no AI)", 40, 48, 15),
    "model":     ("preparing the repair: runtime check and backups", 48, 52, 12),
    "rules":     ("rule-based fixes (no AI)", 52, 66, 100),
    "repair":    ("repairing with the model", 66, 96, 0),
    "finish":    ("writing the summary", 96, 100, 2),
}
ORDER = list(STAGES)
# share of one attempt, and typical seconds, for each step inside it
ATTEMPT_STEPS = {"ask": ("asking the model", 0.0, 0.5, 90), "build": ("building the candidate", 0.5, 0.75, 90),
                 "smoke": ("runtime check", 0.75, 0.8, 10), "rescan": ("rescanning the candidate", 0.8, 1.0, 20)}
SPIN = "|/-\\"


class StatusBar:
    def __init__(self, stream=None, enabled: bool | None = None, interval: float = 0.2):
        self.stream = stream or sys.stderr
        tty = hasattr(self.stream, "isatty") and self.stream.isatty()
        self.live = tty if enabled is None else (enabled and tty)
        self.plain = enabled is not False and not self.live
        if self.live and os.name == "nt":
            os.system("")  # turn on ANSI escape handling in the Windows console
        self.interval = interval
        self.lock = threading.RLock()
        self.t0 = time.monotonic()
        self.label, self.lo, self.hi, self.tau = "starting", 0.0, 0.0, 1.0
        self.stage_t0 = self.t0
        self.num, self.floor = 0, 0.0
        self._stop = threading.Event()
        self._thread = None
        self._drawn = False

    # ---------------------------------------------------------------- state
    def stage(self, key: str, detail: str = "", attempt: int | None = None, of: int | None = None,
              step: str | None = None) -> None:
        label, lo, hi, tau = STAGES[key]
        if key == "repair" and attempt and of:
            span = (hi - lo) / of
            s_label, a, b, tau = ATTEMPT_STEPS[step or "ask"]
            lo, hi = lo + span * (attempt - 1 + a), lo + span * (attempt - 1 + b)
            label = f"attempt {attempt}/{of}: {s_label}"
        if detail:
            label = f"{label} - {detail}"
        with self.lock:
            # percent never goes backwards, even if a stage is skipped or repeated
            self.floor = max(self.floor, self.percent())
            self.label, self.lo, self.hi, self.tau = label, float(lo), float(hi), float(tau or 1)
            self.stage_t0 = time.monotonic()
            self.num = ORDER.index(key) + 1
            if self.plain:
                self.stream.write(f"[{self.percent():3.0f}%] stage {self.num}/{len(ORDER)}: {label}\n")
                self.stream.flush()
            else:
                self._draw()

    def done(self, label: str = "done") -> None:
        with self.lock:
            self.label, self.lo, self.hi, self.floor, self.num = label, 100.0, 100.0, 100.0, len(ORDER)
            if self.plain:
                self.stream.write(f"[100%] {label} ({self._elapsed()})\n")
                self.stream.flush()
            else:
                self._draw()

    def percent(self) -> float:
        t = time.monotonic() - self.stage_t0
        creep = (self.hi - self.lo) * 0.95 * (1 - math.exp(-t / self.tau))
        return min(100.0, max(self.floor, self.lo + creep))

    def _elapsed(self) -> str:
        s = int(time.monotonic() - self.t0)
        return f"{s // 60:02d}:{s % 60:02d}"

    # ---------------------------------------------------------------- drawing
    def line(self) -> str:
        pct = self.percent()
        width = shutil.get_terminal_size((100, 20)).columns
        spin = SPIN[int(time.monotonic() * 5) % len(SPIN)] if pct < 100 else "*"
        head = f" {spin} {pct:3.0f}% "
        tail = f" stage {self.num}/{len(ORDER)}  {self._elapsed()}  {self.label}"
        barw = max(10, min(30, width - len(head) - 30))
        fill = int(round(barw * pct / 100))
        text = f"{head}[{'#' * fill}{'-' * (barw - fill)}]{tail}"
        return text[: width - 1]

    def _draw(self) -> None:
        if not self.live:
            return
        self.stream.write("\r\x1b[2K" + self.line())
        self.stream.flush()
        self._drawn = True

    def _clear(self) -> None:
        if self.live and self._drawn:
            self.stream.write("\r\x1b[2K")
            self.stream.flush()
            self._drawn = False

    def log(self, *parts, file=None) -> None:
        """print() that keeps the bar on the bottom line."""
        out = file or sys.stdout
        with self.lock:
            self._clear()
            print(*parts, file=out, flush=True)
            self._draw()

    # ---------------------------------------------------------------- lifecycle
    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            with self.lock:
                self._draw()

    def __enter__(self):
        if self.live:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self._thread:
            self._thread.join(1)
        with self.lock:
            if self.live and self._drawn:
                self.stream.write("\n")  # leave the final bar on screen
                self.stream.flush()
        return False
