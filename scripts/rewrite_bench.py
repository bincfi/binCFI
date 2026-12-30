#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Time and memory of rewriting, the working tree against an earlier revision.

    uv run scripts/rewrite_bench.py --base origin/main                    # the default modules
    uv run scripts/rewrite_bench.py --base HEAD --runs 5 /usr/bin/ls FILE...
    uv run scripts/rewrite_bench.py --base HEAD --analyze-only FILE...     # the analysis alone

Each run is a process of its own that rewrites one module into a temporary directory; the two
revisions take turns, so a change of the machine's speed reaches both. Per module it reports
the median seconds of every stage (`RewriteResult.seconds`: analyze, emit, assemble, write); the
total, which is the time of the whole `rewrite()` call and so more than their sum (the layout, the
loader's runtime and the JIT plan lie between the stages: "other"); and the peak memory of the
process with those of its children (`as`).

Wall time varies by a few percent between identical runs (the "noise" column is the base
against itself: half the spread of its runs), so a difference below that says nothing. What the
specialised analyses do is also counted, and those counts are the same in every run: the calls
looked into for a jump table's base (docs/cases.md JT-21), the instructions read for them. A
module where the counts are zero cannot have become slower because of them.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from compare_analysis import REPO, export

from bincfi.progress import Progress

LIBS = "/usr/lib/x86_64-linux-gnu/"
DEFAULT = [
    "/usr/bin/ls", "/lib64/ld-linux-x86-64.so.2", LIBS + "libXi.so.6", LIBS + "libwayland-client.so.0", LIBS + "libc.so.6",
    LIBS + "libstdc++.so.6", "/usr/bin/python3.12", "/usr/bin/perl", LIBS + "libdav1d.so.7",
]
STAGES = ("analyze", "emit", "assemble", "write", "other")

# Runs under either revision: uses only what both have.
CHILD = """
import json, sys, time
from dataclasses import asdict
from pathlib import Path
path, out, analyze_only = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
if analyze_only:
    from bincfi.analysis.module import analyze
    from bincfi.elf import ElfImage
    t = time.monotonic()
    a = analyze(ElfImage(Path(path).read_bytes(), path))
    total = time.monotonic() - t
    seconds = {"analyze": total}
else:
    from bincfi.rewrite.rewriter import rewrite
    t = time.monotonic()
    r = rewrite(path, out)
    total = time.monotonic() - t
    a, seconds = r.analysis, dict(r.seconds)
    seconds["other"] = total - sum(seconds.values())
seconds["total"] = total
counts = getattr(a, "counts", None)
print(json.dumps({"seconds": seconds, "counts": counts and asdict(counts), "instructions": len(a.dis)}))
"""


def run(src: Path, path: str, analyze_only: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="bincfi-bench-") as tmp:
        script = Path(tmp) / "child.py"
        script.write_text(CHILD)
        out = Path(tmp) / "result.json"
        with out.open("w") as f:
            env = dict(os.environ, PYTHONPATH=str(src))
            cmd = [sys.executable, str(script), os.path.realpath(path), f"{tmp}/copy", "1" if analyze_only else "0"]
            proc = subprocess.Popen(cmd, stdout=f, env=env)
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        if proc.returncode:
            raise SystemExit(f"{path}: the rewrite failed under {src} (exit {proc.returncode})")
        result = json.loads(out.read_text())
    result["memory"] = usage.ru_maxrss / 1024
    return result


def median(runs: list[dict], stage: str) -> float:
    return statistics.median(r["seconds"].get(stage, 0.0) for r in runs)


def change(old: float, new: float) -> str:
    return f"{100 * (new - old) / old:+.1f}%" if old else "-"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="HEAD", help="revision to compare against (default HEAD)")
    ap.add_argument("--runs", type=int, default=3, help="runs of each module under each revision (default 3)")
    ap.add_argument("--analyze-only", action="store_true", help="measure the analysis alone")
    ap.add_argument("--json", type=Path, help="write every run's numbers to this file")
    ap.add_argument("files", nargs="*", default=DEFAULT)
    args = ap.parse_args()
    files = [f for f in args.files if os.path.exists(f)]
    for f in set(args.files) - set(files):
        print(f"not installed: {f}", file=sys.stderr)

    display = Progress()
    stages = {"base": (0.0, 0.5), "working tree": (0.5, 0.5)}
    results: dict[str, dict[str, list[dict]]] = {}
    with tempfile.TemporaryDirectory(prefix="bincfi-base-") as tmp:
        trees = {"base": export(args.base, Path(tmp)), "working tree": REPO / "src"}
        display.plan([(os.path.getsize(f), False) for f in files for _ in range(args.runs)])
        stop = threading.Event()
        ticker = threading.Thread(target=lambda: [display.tick() for _ in iter(lambda: stop.wait(0.5), True)], daemon=True)
        ticker.start()
        try:
            for f in files:
                results[f] = {name: [] for name in trees}
                for i in range(args.runs):
                    display.begin((f, i), os.path.basename(f), os.path.getsize(f), stages=stages)
                    for name in (list(trees) if i % 2 == 0 else list(trees)[::-1]):
                        display.stage((f, i), name, 0.0)
                        results[f][name].append(run(trees[name], f, args.analyze_only))
                    display.end((f, i))
        finally:
            stop.set()
            ticker.join()
            display.close()
    if args.json:
        args.json.write_text(json.dumps(results, indent=1))

    shown = ("analyze",) if args.analyze_only else (*STAGES, "total")
    print(f"{'module':26} {'':7}" + "".join(f"{s:>10}" for s in shown) + f"{'peak MB':>10}{'noise':>8}")
    sums = {name: dict.fromkeys(shown, 0.0) for name in trees}
    slower = []
    for f, runs in results.items():
        old, new = runs["base"], runs["working tree"]
        for name, rs in runs.items():
            for s in shown:
                sums[name][s] += median(rs, s)
        totals = [r["seconds"]["total"] for r in old]
        noise = (max(totals) - min(totals)) / 2 / median(old, "total")
        mem = [statistics.median(r["memory"] for r in rs) for rs in (old, new)]
        print(f"{os.path.basename(f)[:26]:26} {'base':7}" + "".join(f"{median(old, s):10.2f}" for s in shown) + f"{mem[0]:10.0f}{100 * noise:7.1f}%")
        print(f"{'':26} {'change':7}" + "".join(f"{change(median(old, s), median(new, s)):>10}" for s in shown) + f"{change(*mem):>10}")
        growth = median(new, "total") / median(old, "total") - 1
        if growth > max(0.05, noise):
            slower.append(f"{os.path.basename(f)} {100 * growth:+.1f}%")
    print(f"{'all':26} {'base':7}" + "".join(f"{sums['base'][s]:10.2f}" for s in shown))
    print(f"{'':26} {'change':7}" + "".join(f"{change(sums['base'][s], sums['working tree'][s]):>10}" for s in shown))
    print("\nWork of the specialised analyses (the same in every run):")
    for f, runs in results.items():
        r = runs["working tree"][0]
        if r["counts"]:
            used = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in r["counts"].items() if v)
            print(f"  {os.path.basename(f):24} {r['instructions']:>8} instructions: {used or 'none'}")
    if slower:
        print("\nMore than 5% slower, above the noise: " + ", ".join(slower))
    return 1 if slower else 0


if __name__ == "__main__":
    sys.exit(main())
