# SPDX-License-Identifier: BSD-2-Clause
"""`bincfi jit enable|disable|status [PROGRAM] [ENGINE...]` (cli.py registers it)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from bincfi.jit import optin
from bincfi.jit.catalog import ENGINE_BY_NAME, ENGINES, engine_word
from bincfi.progress import Progress


def add_parser(sub) -> None:
    from bincfi.cli import add_system_option, store_root

    p = sub.add_parser(
        "jit",
        help=f"let a program's JIT engines ({', '.join(e.name for e in ENGINES)}) make JIT code, or stop it",
    )
    p.add_argument("action", choices=("enable", "disable", "status"))
    p.add_argument("program", nargs="?", help="a dynamically linked program (path, or name in PATH)")
    p.add_argument("engines", nargs="*", help="engines (default for enable: those the program loads; for disable: all)")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.set_defaults(func=lambda args: cmd_jit(args, store_root(args)))


def _status(root: Path, program: str | None) -> int:
    from bincfi import store
    from bincfi.cli import program_path
    from bincfi.elf import UnsupportedBinary

    records = optin.records(root)
    if program is not None:
        path = os.path.realpath(program_path(program))
        records = {path: records[path]} if path in records else {}
    for prog, engines in records.items():
        copy = None
        try:
            copy = store.lookup(root, prog)
        except (OSError, UnsupportedBinary, ValueError):
            pass
        if copy is None:
            state = "no store copy yet"
        else:
            want = engine_word(engines)
            state = "store copy enabled" if optin.copy_word(copy) & want == want else "store copy out of date"
        print(f"{prog}: {', '.join(engines)} ({state})")
    if not records:
        print(f"{program}: no JIT engine enabled" if program else "no program has JIT engines enabled")
    return 0


def _recorded(root: Path, engines: list[str]) -> list[Path]:
    """The originals of the store's copies that are modules of `engines` a program loads with
    dlopen (Engine.plugin: PostgreSQL's extensions and llvmjit.so), and what those load
    (libLLVM, of the version this llvmjit.so uses; another one in the store stays)."""
    from bincfi import store
    from bincfi.deploy import dependencies
    from bincfi.elf import ElfImage, UnsupportedBinary

    plugin = [f for e in engines if e in ENGINE_BY_NAME and (f := ENGINE_BY_NAME[e].plugin) is not None]
    if not plugin:
        return []
    metas = sorted((root / store.META_DIR).glob("*.json"))
    out: list[Path] = []
    for p in sorted({p for m in metas for p in store.read_meta(root, m.name[: -len(".json")]).get("paths", [])}):
        try:
            if any(f(ElfImage.from_path(p)) for f in plugin):
                out += [Path(p), *(d for _, d in dependencies(Path(p)) if d is not None)]
        except (OSError, UnsupportedBinary, ValueError):
            continue
    return out


def _redo_engine_copies(root: Path, program: Path, engines: list[str]) -> list[str]:
    """Rewrite the store copies of the program's engine modules (by name) that are not engine
    copies and that another binCFI made: made before binCFI supported their engine, they have
    none of its entries (a libnode copy made before V8 was an engine leaves `node` stopping at
    start-up). A copy this binCFI made stays: the module failed the engine's checks."""
    from bincfi import abi, store
    from bincfi.deploy import dependencies
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.jit.catalog import listed
    from bincfi.jit.emit import HEADER_JIT
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    redone = []
    paths = [program, *(p for _, p in dependencies(program) if p is not None), *_recorded(root, engines)]
    for path in dict.fromkeys(paths):
        try:
            if (copy := store.lookup(root, path)) is None:
                continue
            m = RewrittenModule.from_path(copy)
            if m.header_u32(HEADER_JIT) == 0 and m.made != abi.made_by() and listed(ElfImage.from_path(path)) is not None:
                with Progress().one(path) as stage:
                    store.put(root, path, stage=stage)
                redone.append(str(path))
        except (OSError, UnsupportedBinary, ValueError, SiteError):
            continue
    return redone


def cmd_jit(args: argparse.Namespace, root: Path) -> int:
    from bincfi import store
    from bincfi.cli import program_path, system_store_ready
    from bincfi.elf import ElfImage, UnsupportedBinary

    if args.action == "status":
        return _status(root, args.program)
    if args.program is None:
        print("bincfi: name the program", file=sys.stderr)
        return 2
    program = program_path(args.program)
    if not system_store_ready(root, [program]):
        return 2
    try:
        image = ElfImage.from_path(program)
        if image.interp is None:
            raise ValueError(f"{program} is not a dynamically linked program")
        bid = store.build_id_of(program)
        engines = optin.read(root, program)
        if args.action == "enable":
            names = args.engines or optin.engines_loaded(program)
            if not names:
                raise ValueError(
                    f"{program} loads no JIT engine binCFI supports; name one ({', '.join(e.name for e in ENGINES if not e.own_program)}) "
                    "if it is loaded with dlopen"
                )
            optin.check(program, names)
            engines = sorted(set(engines) | set(names))
        else:
            engines = sorted(set(engines) - set(args.engines)) if args.engines else []
        path = optin.write(root, program, engines)
        redone = _redo_engine_copies(root, program, engines) if args.action == "enable" else []
        patched = optin.apply(root, bid)
    except (OSError, UnsupportedBinary, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    if engines:
        print(f"{os.path.realpath(program)}: JIT engines {', '.join(engines)} enabled ({path})")
        print("  in its processes, those engines' modules may make JIT code; binCFI does not check JIT code (docs/usage.md)")
    else:
        print(f"{os.path.realpath(program)}: no JIT engine enabled")
    for r in redone:
        print(f"store copy of {r}: made again (an older binCFI made it before its engine was supported)")
    print(f"store copy: {patched} updated" if patched else "store copy: none yet (bincfi prewarm applies it)")
    print("  a copy made elsewhere with `bincfi rewrite -o` gets it when it is made again")
    return 0
