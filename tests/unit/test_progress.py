# SPDX-License-Identifier: BSD-2-Clause
"""Progress of long commands (progress.py): something changes every second, the bar counts work,
stdout stays clean, and a stopped prewarm leaves nothing behind (docs/cases.md DEP-9)."""

from __future__ import annotations

import io
import os
import pty
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from bincfi import deploy, progress, store
from bincfi.elf import ElfImage
from bincfi.progress import Progress
from tests.system import system_lib

BINCFI = [sys.executable, "-m", "bincfi.cli"]


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_bar_counts_work_not_modules():
    """Sixteen small modules done and a large one a third analyzed: far from finished."""
    clock = Clock()
    p = Progress(stream=Terminal(), clock=clock)
    p.plan([(1.0, False)] * 16 + [(84.0, True)])
    for k in range(16):
        p.begin(k, f"small{k}", 1.0)
        clock.now += 1
        p.end(k)
    p.begin("big", "libLLVM.so.18.1", 84.0, alone=True)
    clock.now += 100
    p.stage("big", "analyzing", 0.5)
    head, big = p.lines()
    done = 16 + 84 * 0.35
    assert f"] {int(done):3d}%   16 of 17 modules   about " in head, head
    assert head.count("#") == int(progress.BAR * done / 100)
    assert re.fullmatch(r"  libLLVM\.so\.18\.1   analyzing 50%\s+1m40s", big), big


def test_time_left():
    """From this run's own speed: modules side by side share it, one that runs alone does not;
    nothing while there is too little to go on."""
    clock = Clock()
    p = Progress(stream=Terminal(), clock=clock)
    p.plan([(100.0, False)] * 6 + [(1000.0, True)])
    for k in range(4):
        p.begin(k, str(k), 100.0)
    clock.now += 1
    assert "left" not in p.lines()[0]
    clock.now += 9
    for k in range(4):
        p.end(k)  # 10 units of work a second per process, four at a time
    left = p.left(clock.now, 400.0)
    assert left == pytest.approx(200 / 4 / 10 + 1000 / 10)
    assert progress.about(left) == "about 2 min left" and progress.about(41) == "about 40s left"
    assert [progress.duration(s) for s in (9, 171, 3725)] == ["9s", "2m51s", "1h02m"]


def test_live_terminal_redraws_in_place():
    clock, term = Clock(), Terminal()
    p = Progress(stream=term, clock=clock)
    p.finding("Finding libraries", "3 found", "scanning a.so")
    assert term.getvalue() == ""  # a command that ends at once draws nothing
    clock.now += 1
    p.finding("Finding libraries", "9 found", "scanning b.so")
    assert term.getvalue() == "Finding libraries   9 found   scanning b.so   1s"
    p.plan([(1.0, False)] * 2)
    clock.now += 1
    p.begin(0, "b.so", 1.0)
    assert term.getvalue().endswith("\r\x1b[J[........................]   0%   0 of 2 modules\n  b.so   starting             0s")
    out = io.StringIO()
    p.print("failed b.so", file=out)
    assert out.getvalue() == "failed b.so\n" and term.getvalue().endswith("\r\x1b[1A\x1b[J")  # both lines cleared first
    p.close()
    assert p.lines() == []


def test_plain_lines_off_a_terminal():
    clock, log = Clock(), io.StringIO()
    p = Progress(stream=log, clock=clock)
    p.plan([(1.0, False)] * 2)
    p.begin(0, "b.so", 1.0)
    for _ in range(25):
        clock.now += 1
        p.stage(0, "analyzing", 0.5)
    lines = log.getvalue().splitlines()
    assert len(lines) == 2 and "\x1b" not in log.getvalue() and "\r" not in log.getvalue()
    assert lines[0].startswith("bincfi: [") and lines[0].endswith("0 of 2 modules about 45s left; b.so analyzing 50% 10s"), lines
    quiet = Progress(quiet=True, stream=log, clock=clock)
    quiet.plan([(1.0, False)])
    with quiet.one("x"):
        clock.now += 60
        quiet.tick()
    assert log.getvalue().splitlines() == lines


def _on_a_terminal(argv: list[str]) -> tuple[int, str, list[float]]:
    """Run argv with a pseudo-terminal as its stdout and stderr: exit status, what it wrote,
    and when it wrote (seconds since its start, the end included)."""
    main, side = pty.openpty()
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=side, stderr=side, env={**os.environ, "TERM": "xterm"})
    os.close(side)
    t0, text, times = time.monotonic(), b"", [0.0]
    while True:
        if select.select([main], [], [], 60)[0]:
            try:
                data = os.read(main, 1 << 16)
            except OSError:  # EIO: the last writer is gone
                break
            text += data
            times.append(time.monotonic() - t0)
    os.close(main)
    status = proc.wait()
    return status, text.decode(), [*times, time.monotonic() - t0]


@pytest.mark.parametrize("command", ["store", "prewarm"])
def test_something_changes_every_second(command, tmp_path):
    """One module of a few seconds, rewritten by the command's own process (store put) and by a
    process of its own (prewarm): its name, its stages, and no silence that looks like a hang."""
    lib = system_lib("libm.so.6")
    argv = {
        "store": ["store", "put", str(lib)],
        "prewarm": ["prewarm", str(lib), "--exclude", "libc.so.6", "--no-default-manifest", "--no-discover"],
    }[command]
    status, text, times = _on_a_terminal([*BINCFI, *argv, "--store", str(tmp_path / "s")])
    assert status == 0, text
    assert "libm.so.6   analyzing " in text and "libm.so.6   translating " in text and "[###" in text, text
    silence = max(b - a for a, b in zip(times, times[1:]))
    assert silence < 2.0, (silence, times)  # it aims at 0.5 s: room for a loaded machine
    assert store.lookup(tmp_path / "s", lib) is not None


def _prewarm_in_the_middle(root: Path) -> tuple[subprocess.Popen, list[int]]:
    """A prewarm of libc in a process group of its own, once its rewrite has a file open in the
    store; and the rewrite's process."""
    argv = [*BINCFI, "prewarm", str(system_lib("libc.so.6")), "--no-default-manifest", "--no-discover", "--store", str(root)]
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    deadline = time.monotonic() + 60
    while not _unfinished(root):
        assert time.monotonic() < deadline and proc.poll() is None, proc.communicate()
        time.sleep(0.05)
    return proc, [int(p) for p in Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()]


def _running(pid: int) -> bool:
    """Not ended. An ended process whose parent is gone stays as a zombie where process 1 does
    not reap it: in a distribution root, pytest itself is process 1 (scripts/roots.py)."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]
        # A zombie can briefly appear as dead (X) while the kernel reaps it.
        return state not in {"Z", "X"}
    except (FileNotFoundError, ProcessLookupError):
        return False


def test_reaping_a_worker_keeps_it_stopped(monkeypatch):
    states = iter(["R", "Z", "X"])
    monkeypatch.setattr(Path, "read_text", lambda self: f"123 (worker) {next(states)}")
    assert _running(123)
    assert not _running(123)
    assert not _running(123)


def _unfinished(root: Path) -> list[str]:
    return [f for _, _, files in os.walk(root) for f in files if f.startswith(".")]


@pytest.mark.parametrize("how", ["ctrl-c", "hangup", "parent killed"])
def test_a_stopped_prewarm_leaves_nothing(how, tmp_path):
    """Ctrl+C and a closed terminal signal the whole process group; `timeout` or kill only the
    parent. Either way the rewrites end and their unfinished files go."""
    proc, rewrites = _prewarm_in_the_middle(tmp_path)
    assert rewrites
    if how == "parent killed":
        proc.kill()
    else:
        os.killpg(proc.pid, signal.SIGINT if how == "ctrl-c" else signal.SIGHUP)
    out, err = proc.communicate(timeout=30)
    if how == "ctrl-c":
        assert proc.returncode == 130 and "stopped: 0 of 1 modules rewritten" in err and "Traceback" not in err, err
    deadline = time.monotonic() + 10
    while any(map(_running, rewrites)) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not [p for p in rewrites if _running(p)]
    assert not _unfinished(tmp_path)


def test_jobs_follow_the_memory_estimates(monkeypatch, tmp_path):
    """Little free memory does not mean one job: modules of 100 share 1000 however many they
    are. Memory another program takes meanwhile is seen before the next start."""
    monkeypatch.setattr(os, "cpu_count", lambda: 16)
    monkeypatch.setattr(deploy, "available_memory", lambda: 1 << 20)
    assert deploy.default_jobs() == 8

    free = tmp_path / "free"  # read by the scheduler, written by the first rewrite
    free.write_text("1000")
    second = tmp_path / "second"  # the second rewrite started

    def fake_put(root, path, options):
        start = time.monotonic()
        if path.name == "m1":
            second.touch()
        if path.name == "m0":  # another program takes it all, once two are running
            while not second.exists() and time.monotonic() < start + 10:
                time.sleep(0.01)
            (tmp_path / "none").write_text("0")
            os.replace(tmp_path / "none", free)  # the scheduler never reads half a file
        time.sleep(0.4)
        return path, 0.0, f"{start} {time.monotonic()}"

    monkeypatch.setattr(deploy, "available_memory", lambda: int(free.read_text()))
    monkeypatch.setattr(deploy, "resident", lambda pid: 100)
    monkeypatch.setattr(deploy, "rewrite_memory", lambda p: 100)
    monkeypatch.setattr(deploy, "_put", fake_put)

    def beside(names: list[str], jobs: int) -> dict[str, int]:
        """How many rewrites were running when each one started, itself included."""
        spans = {}
        work = [[deploy.PrewarmEntry(n, tmp_path / n, "rewritten")] for n in names]
        deploy._put_parallel(tmp_path, work, {}, jobs, lambda g, r: spans.setdefault(g[0].name, tuple(map(float, r[2].split()))))
        return {n: sum(a <= spans[n][0] < b for a, b in spans.values()) for n in names}

    assert max(beside([f"x{k}" for k in range(6)], 8).values()) == 6
    got = beside(["m0", "m1", "m2", "m3"], 2)
    assert max(got["m0"], got["m1"]) == 2 and got["m2"] == got["m3"] == 1, got


def _most_at_once(tmp_path, names: list[str], jobs: int) -> int:
    spans = []
    work = [[deploy.PrewarmEntry(n, tmp_path / n, "rewritten")] for n in names]
    deploy._put_parallel(tmp_path, work, {}, jobs, lambda g, r: spans.append(tuple(map(float, r[2].split()))))
    return max(sum(a <= start < b for a, b in spans) for start, _ in spans)


def test_the_parents_memory_is_not_a_rewrites(monkeypatch, tmp_path):
    """A forked rewrite has all of its parent's pages from the start, which are not memory it has
    taken: counted as such, nothing seemed to be still to come for any module smaller than
    the parent, and all of them started (PR #24 review). Real processes, 100 MB each to come."""
    ballast = bytearray(b"x") * (150 << 20)

    def fake_put(root, path, options):
        start = time.monotonic()
        time.sleep(0.8)
        return path, 0.0, f"{start} {time.monotonic()}"

    monkeypatch.setattr(deploy, "available_memory", lambda: 300 << 20)
    monkeypatch.setattr(deploy, "rewrite_memory", lambda p: 100 << 20)
    monkeypatch.setattr(deploy, "_put", fake_put)
    monkeypatch.setattr(deploy, "TICK", 0.05)
    assert _most_at_once(tmp_path, ["a", "b", "c", "d"], 4) == 2  # 85% of 300
    assert len(ballast) > 0


def test_waiting_modules_cost_nothing(monkeypatch, tmp_path):
    """While hundreds of modules wait for memory, the scheduler looks at it a few times a second,
    not once for each of them at every message of a rewrite (PR #24 review: a full core)."""
    looks = []

    def fake_put(root, path, options):
        end = time.monotonic() + (1.5 if path.name.startswith("big") else 0)
        while time.monotonic() < end:
            options["stage"]("analyzing", 0.5)
            time.sleep(0.01)
        return path, 0.0, ""

    monkeypatch.setattr(deploy, "STAGE_EVERY", 0.02)
    monkeypatch.setattr(deploy, "available_memory", lambda: looks.append(0) or 500)
    monkeypatch.setattr(deploy, "resident", lambda pid: 0)
    monkeypatch.setattr(deploy, "rewrite_memory", lambda p: 100 if p.name.startswith("big") else 50)
    monkeypatch.setattr(deploy, "_put", fake_put)
    at_big = []

    def finish(group, result):
        if group[0].name.startswith("big"):
            at_big.append(len(looks))

    names = ["big1", "big2", "big3", "big4", *(f"s{i}" for i in range(100))]
    deploy._put_parallel(tmp_path, [[deploy.PrewarmEntry(n, tmp_path / n, "rewritten")] for n in names], {}, 8, finish)
    assert len(at_big) == 4 and at_big[0] <= 12, at_big


def test_a_rewrite_reports_its_stages(tmp_path):
    lib = system_lib("libm.so.6")
    seen: list[tuple[str, float]] = []
    store.put(tmp_path, lib, stage=lambda name, share: seen.append((name, share)))
    assert list(dict.fromkeys(n for n, _ in seen)) == list(progress.STAGES)
    analysis = [s for n, s in seen if n == "analyzing"]
    assert analysis == sorted(analysis) and len(analysis) > 100 and analysis[-1] <= 1.0
    text = next(s.size for s in ElfImage.from_path(lib).sections if s.name == ".text")
    assert deploy.rewrite_weight(lib) > text > 0
