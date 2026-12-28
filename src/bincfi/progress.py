# SPDX-License-Identifier: BSD-2-Clause
"""Progress of long commands: a bar, and what is being done right now.

A command that is silent for more than a couple of seconds looks hung, so every command that
can take longer uses a `Progress` (CLAUDE.md, Conventions). What it keeps:

- On a terminal something changes at least every second, inside one large module too: its
  stage, a percentage, its elapsed time.
- The bar counts work (code size), not modules: by count it would stand still at 94% for the
  ten minutes libLLVM takes.
- Everything goes to stderr, so stdout stays usable in scripts. Off a terminal (a log, CI):
  a plain line at most every `PLAIN_EVERY` seconds, so a short command prints nothing.
- The API (`deploy.prewarm`, `store.put`, `rewrite`) is silent unless given one.

Who redraws: while this process works (discovery, `rewrite` of one module), a thread
(`ticking`); while rewrites run in forked processes, the loop that waits for them
(`deploy._put_parallel`), since a process must not fork while it has a second thread.
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
import time
from collections.abc import Callable, Hashable
from contextlib import contextmanager
from dataclasses import dataclass, field

# A rewrite's stages: name -> (share of the work before it, its own share). Measured
# 2026-12-27 on libc, libstdc++, libcrypto and libpython3.12.
STAGES = {"analyzing": (0.0, 0.70), "translating": (0.70, 0.19), "assembling": (0.89, 0.07), "writing": (0.96, 0.04)}
# A rewrite takes about 0.06 s and 6 us per byte of code: the 0.06 s as bytes of code.
WEIGHT_BASE = 10 << 10
BAR = 24  # characters
DRAW_EVERY = 0.2  # seconds between two redraws, at most this often
TICK = 0.5  # seconds between two redraws when nothing is reported
FIRST_DRAW = 0.3  # a command that ends sooner draws nothing
PLAIN_EVERY = 10.0  # off a terminal: seconds between two lines
ETA_AFTER = 3.0  # seconds of work before a time left is shown

Stage = Callable[[str, float], None]  # a rewrite reports (stage, share of the stage done)


def duration(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m{s % 60:02d}s" if s < 3600 else f"{s // 3600}h{s % 3600 // 60:02d}m"


def about(seconds: float) -> str:
    """A time left, no more exact than it is."""
    if seconds < 60:
        return f"about {max(5, 5 * round(seconds / 5))}s left"
    return f"about {max(1, round(seconds / 60))} min left"


@dataclass
class Task:
    """One module being rewritten."""

    name: str
    weight: float
    alone: bool
    started: float
    stage: str = "starting"
    share: float = 0.0  # of the stage
    stages: dict[str, tuple[float, float]] = field(default_factory=lambda: STAGES)

    @property
    def done(self) -> float:
        before, own = self.stages.get(self.stage, (0.0, 0.0))
        return before + own * self.share


class Progress:
    """`quiet`: draws nothing. `stream`: stderr by default; live on a terminal."""

    def __init__(self, quiet: bool = False, stream=None, clock: Callable[[], float] = time.monotonic):
        self.stream = stream if stream is not None else sys.stderr
        self.quiet = quiet
        self.clock = clock
        self.live = not quiet and self.stream.isatty() and os.environ.get("TERM") != "dumb"
        self._lock = threading.RLock()
        self._start = self._last = clock()
        self._height = 0  # lines of the bar now on the screen
        self._finding: tuple[str, str, str] | None = None  # what is looked for, how many so far, the current item
        self._finding_start = 0.0
        self._tasks: dict[Hashable, Task] = {}
        self._total = self._finished = 0
        self._weight = self._weight_done = 0.0  # of all tasks; of the finished ones
        self._alone_left = 0.0  # weight not finished yet that runs with nothing beside it
        self._work_start = 0.0
        self._spent = 0.0  # seconds of the finished tasks, added up

    # -- what the work reports -------------------------------------------------------

    def finding(self, what: str, count: str, now: str = "") -> None:
        """Looking for modules, or checking them: how many so far, and the current one."""
        if self.quiet:
            return
        with self._lock:
            if self._finding is None or self._finding[0] != what:
                self._finding_start = self.clock()
            self._finding = what, count, now
        self.tick()

    def plan(self, tasks: list[tuple[float, bool]]) -> None:
        """The rewrites to come: (weight, whether it runs alone), so that the bar and the
        time left count all of them from the start."""
        with self._lock:
            self._finding = None
            self._total, self._finished = len(tasks), 0
            self._weight, self._weight_done = sum(w for w, _ in tasks), 0.0
            self._alone_left = sum(w for w, alone in tasks if alone)
            self._work_start, self._spent = self.clock(), 0.0
            self._tasks.clear()

    def begin(self, key: Hashable, name: str, weight: float, alone: bool = False, stages=None) -> None:
        with self._lock:
            self._tasks[key] = Task(name, weight, alone, self.clock(), stages=stages or STAGES)
        self.tick()

    def stage(self, key: Hashable, stage: str, share: float) -> None:
        with self._lock:
            if (t := self._tasks.get(key)) is not None:
                t.stage, t.share = stage, min(1.0, max(0.0, share))
        self.tick()

    def end(self, key: Hashable) -> None:
        with self._lock:
            if (t := self._tasks.pop(key, None)) is not None:
                self._finished += 1
                self._weight_done += t.weight
                self._alone_left -= t.weight if t.alone else 0.0
                self._spent += self.clock() - t.started
        self.tick()

    # -- showing it ------------------------------------------------------------------

    def tick(self) -> None:
        """Redraw if it is time to. Cheap: called from loops."""
        if self.quiet:
            return
        now = self.clock()
        if self.live:
            if now - self._last >= DRAW_EVERY and now - self._start >= FIRST_DRAW:
                self.draw()
        elif now - self._last >= PLAIN_EVERY:
            with self._lock:
                self._last = now
                if lines := self.lines():
                    self._write("bincfi: " + "; ".join(" ".join(x.split()) for x in lines) + "\n")

    def draw(self) -> None:
        with self._lock:
            self._last = self.clock()
            size = shutil.get_terminal_size()
            lines = [x[: size.columns - 1] for x in self.lines()[: max(1, size.lines - 1)]]
            self._write(self._clear() + "\n".join(lines))
            self._height = len(lines)

    @contextmanager
    def ticking(self):
        """Redraw from a thread while this process itself does the work. No fork inside."""
        if self.quiet:
            yield
            return
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(TICK):
                self.tick()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()

    @contextmanager
    def one(self, path: str | os.PathLike, stages=None):
        """The rewrite (or analysis: `stages`) of one module in this process: yields what to
        report its stages to."""
        self.plan([(1.0, False)])
        self.begin("one", os.path.basename(path), 1.0, stages=stages)
        try:
            with self.ticking():
                yield lambda name, share: self.stage("one", name, share)
        finally:
            self.close()

    def print(self, text: str, file=None) -> None:
        """Print a line that stays, above the bar."""
        with self._lock:
            self.clear()
            print(text, file=file if file is not None else self.stream, flush=True)

    def clear(self) -> None:
        """Take the bar off the screen (the next redraw brings it back)."""
        with self._lock:
            if self._height:
                self._write(self._clear())
                self._height = 0

    def close(self) -> None:
        with self._lock:
            self.clear()
            self._finding = None
            self._total = 0
            self._tasks.clear()

    def _clear(self) -> str:
        if not self._height:
            return ""
        return "\r" + (f"\x1b[{self._height - 1}A" if self._height > 1 else "") + "\x1b[J"

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):  # the terminal went away: the work goes on
            self.quiet, self.live = True, False

    # -- the text --------------------------------------------------------------------

    def lines(self) -> list[str]:
        """What to show now: a line for the whole, then one for each module in work."""
        now = self.clock()
        if self._finding is not None:
            return ["   ".join([*filter(None, self._finding), duration(now - self._finding_start)])]
        if not self._total:
            return []
        done = self._weight_done + sum(t.weight * t.done for t in self._tasks.values())
        share = min(1.0, done / self._weight) if self._weight else 1.0
        fill = int(BAR * share)
        head = f"[{'#' * fill}{'.' * (BAR - fill)}] {int(100 * share):3d}%"
        if self._total > 1:
            head += f"   {self._finished} of {self._total} modules"
        left = self.left(now, done)
        if left is not None:
            head += f"   {about(left)}"
        tasks = sorted(self._tasks.values(), key=lambda t: t.started)
        width = max((len(t.name) for t in tasks), default=0)
        out = [head]
        for t in tasks:
            pct = f" {int(100 * t.share)}%" if t.stage in ("analyzing", "translating") else ""
            out.append(f"  {t.name:<{width}}   {t.stage + pct:<16} {duration(now - t.started):>6}")
        return out

    def left(self, now: float, done: float) -> float | None:
        """Seconds left, from this run's own speed, or None while there is too little to go on.
        Speed is per process: modules that run side by side share the time left, one that runs
        alone does not."""
        spent = self._spent + sum(now - t.started for t in self._tasks.values())
        if spent < ETA_AFTER or now - self._work_start < ETA_AFTER or done < 0.02 * self._weight:
            return None
        speed = done / spent
        side_by_side = max(1.0, spent / (now - self._work_start))
        alone = self._alone_left - sum(t.weight * t.done for t in self._tasks.values() if t.alone)
        shared = max(0.0, self._weight - done - alone)
        longest = max((t.weight * (1 - t.done) for t in self._tasks.values() if not t.alone), default=0.0)
        return (max(shared / side_by_side, longest) + max(0.0, alone)) / speed


SILENT = Progress(quiet=True)
