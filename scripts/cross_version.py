#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Run rewritten copies made by two binCFI revisions together (docs/abi.md).

    uv run scripts/cross_version.py --base origin/main [--sections throw,threads,...]

Makes, with the base revision (`git archive` of its src/, as compare_analysis.py does) and
with the working tree, a loader and a store holding tests/e2e/shadow_stack.cc's program and
the libraries it loads (libc, libm, libgcc_s, libstdc++). Then runs sections of the program
(C++ exceptions across modules, threads, contexts, fibers, signals, longjmp) in deny mode
under each loader with each store, and, when both revisions write the same header format,
with stores mixing the two revisions' copies (old libraries with a new program and the
reverse), as a store is after an upgrade.

Each run must end as the program does natively, or be refused by the loader with its
message (docs/abi.md: "store copy ignored", "denied", "cannot run this program"). Anything
else (a CFI violation, a signal, other output) means an interface changed without the bump
its field needed. With the working tree's loader, a store whose copies its rule accepts
(abi.refusal) must run as natively. Exit status 1 on any such failure.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "tests" / "e2e" / "shadow_stack.cc"
SECTIONS = "throw,throw2,threads,swapcontext,setcontext,fibers,signals,longjmp,siglongjmp,cancel"
SYSTEM_LOADER = "/lib64/ld-linux-x86-64.so.2"
REFUSED = (b"binCFI: denied", b"store copy ignored", b"cannot run this program")


def export(rev: str, into: Path) -> Path:
    archive = subprocess.run(["git", "-C", str(REPO), "archive", rev, "src"], check=True, capture_output=True).stdout
    into.mkdir(parents=True)
    subprocess.run(["tar", "-x", "-C", str(into)], input=archive, check=True)
    return into / "src"


def bincfi(src: Path, *args: str) -> None:
    env = dict(os.environ, PYTHONPATH=str(src))
    r = subprocess.run(
        [sys.executable, "-c", "import sys; from bincfi.cli import main; sys.exit(main())", *args], env=env, capture_output=True, text=True
    )
    if r.returncode != 0:
        raise SystemExit(f"bincfi {' '.join(args)} ({src}) failed:\n{r.stdout}{r.stderr}")


def build(src: Path, d: Path, program: Path) -> tuple[Path, Path]:
    """A loader and a store made by the binCFI in `src`."""
    d.mkdir(parents=True)
    bincfi(src, "rewrite", SYSTEM_LOADER, "-o", str(d / "ld.so"))
    bincfi(src, "prewarm", str(program), "--store", str(d / "store"), "--no-default-manifest", "--no-discover", "-j", "4", "-q")
    return d / "ld.so", d / "store"


def copies(store: Path) -> dict[str, Path]:
    """Store copies by their path under the store (format directory included): f<N>/<2 hex>/<rest>
    only, not what sits beside them (overrides, M6's meta/, failed/ and tmp/)."""
    out = {}
    for p in store.rglob("*"):
        rel = p.relative_to(store)
        if p.is_file() and len(rel.parts) == 3 and re.fullmatch(r"f\d+", rel.parts[0]):
            out[str(rel)] = p
    return out


def mixed(d: Path, libs_from: Path, program_from: Path, program_rel: str) -> Path:
    out = d
    shutil.copytree(libs_from, out)
    shutil.copy(copies(program_from)[program_rel], out / program_rel)
    return out


def accepted(store: Path) -> bool:
    """Whether the working tree's loader accepts every copy in `store` (abi.refusal)."""
    sys.path.insert(0, str(REPO / "src"))
    from bincfi import abi, store as st
    from bincfi.rewrite.sites import RewrittenModule

    files = [p for p in copies(store).values() if p.parent.parent.name == st.FORMAT_DIR]
    if not files:
        return False
    for p in files:
        m = RewrittenModule.from_path(p)
        if abi.refusal(m.abi, m.format):
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="origin/main", help="the other revision (default origin/main)")
    ap.add_argument("--sections", default=SECTIONS, help=f"shadow_stack.cc sections to run (default {SECTIONS})")
    args = ap.parse_args()
    sections = args.sections.split(",")
    with tempfile.TemporaryDirectory(prefix="bincfi-xver-") as tmp:
        t = Path(tmp)
        program = t / "shadow_stack"
        subprocess.run(["g++", "-O1", "-fno-omit-frame-pointer", "-pthread", "-w", "-o", program, SOURCE], check=True)
        native = {s: subprocess.run([program, s], capture_output=True, timeout=120) for s in sections}
        base_src = export(args.base, t / "base")
        print(f"building with {args.base} and with the working tree ...", flush=True)
        base_loader, base_store = build(base_src, t / "b", program)
        head_loader, head_store = build(REPO / "src", t / "h", program)

        sys.path.insert(0, str(REPO / "src"))
        from bincfi.elf import ElfImage

        bid = ElfImage.from_path(program).build_id

        def program_copy(store: Path) -> str:  # the program's copy, by its build-id
            return next(k for k in copies(store) if k.endswith(f"/{bid[:2]}/{bid[2:]}"))

        stores = {"head": head_store, "base": base_store}
        fmt_dirs = {n: {Path(k).parts[0] for k in copies(s)} for n, s in stores.items()}
        if fmt_dirs["head"] == fmt_dirs["base"]:
            stores["base libraries + head program"] = mixed(t / "m1", base_store, head_store, program_copy(head_store))
            stores["head libraries + base program"] = mixed(t / "m2", head_store, base_store, program_copy(base_store))
        else:
            print(f"header formats differ ({fmt_dirs['base']} and {fmt_dirs['head']}): no mixed stores;"
                  " each loader must refuse the other's copies", flush=True)
        failures = 0
        for lname, loader in (("head", head_loader), ("base", base_loader)):
            for sname, store in stores.items():
                strict = (lname == sname) or (lname == "head" and accepted(store))
                env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
                env.update(BINCFI_STORE=str(store), BINCFI_UNINSTRUMENTED="deny", BINCFI_LOG="stderr")
                results = []
                for s in sections:
                    r = subprocess.run([loader, program, s], env=env, capture_output=True, timeout=180)
                    n = native[s]
                    if (r.returncode, r.stdout) == (n.returncode, n.stdout):
                        results.append("same")
                    elif r.returncode == 127 and any(m in r.stderr for m in REFUSED):
                        results.append("refused")
                    else:
                        results.append(f"BROKEN ({r.returncode}: {r.stderr.decode(errors='replace').strip()[:160]})")
                bad = [f"{s}: {x}" for s, x in zip(sections, results) if x.startswith("BROKEN") or (strict and x != "same")]
                failures += len(bad)
                summary = ", ".join(f"{x} {results.count(x)}" for x in ("same", "refused") if results.count(x))
                print(f"{lname} loader, {sname} store: {summary or 'none'}" + ("" if not bad else " -- FAILED"), flush=True)
                for b in bad:
                    print(f"  {b}")
        print("OK" if not failures else f"{failures} failed runs")
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
