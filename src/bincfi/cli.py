# SPDX-License-Identifier: BSD-2-Clause
"""Command-line entry point. Subcommands are added milestone by milestone."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from bincfi import __version__, system
from bincfi.deploy import LOADER, SYSTEM_LOADER, PrewarmStopped
from bincfi.progress import Progress, duration


def cmd_analyze(args: argparse.Namespace) -> int:
    from bincfi.analysis.module import analyze
    from bincfi.analysis.report import summary, to_json
    from bincfi.elf import ElfImage, UnsupportedBinary

    try:
        image = ElfImage.from_path(args.elf)
    except (OSError, UnsupportedBinary) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    with Progress().one(args.elf, stages={"analyzing": (0.0, 1.0)}) as stage:
        result = analyze(image, report=lambda share: stage("analyzing", share))
    if args.output:
        args.output.write_text(json.dumps(to_json(result), indent=1) + "\n")
    if args.json:
        json.dump(to_json(result), sys.stdout, indent=1)
        print()
    else:
        print(summary(result))
    return 0


def cmd_rewrite(args: argparse.Namespace) -> int:
    from bincfi import deploy
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.jit import optin
    from bincfi.elf.writer import ElfWriteError
    from bincfi.rewrite.assemble import AssemblyError
    from bincfi.rewrite.emit import RewriteError
    from bincfi.rewrite.rewriter import rewrite

    try:
        image = ElfImage.from_path(args.elf)
        # An executable gets the binCFI loader as its interpreter (it then runs as ./prog):
        # a copy needs binCFI's runtime, its original code is not executable.
        interp = deploy.interpreter_for(image, args.loader)
        manifest = _manifest(args) if args.prewarm else []
        display = Progress(quiet=args.quiet)
        if not args.quiet and (notice := deploy.large_notice(Path(args.elf), once=False)):
            display.print(notice)
        with display.one(args.elf) as stage:
            result = rewrite(
                args.elf,
                args.output,
                keep_asm=args.keep_asm,
                interp=interp,
                relax=set(args.relax or ()),
                debug_options=args.debug_options,
                stage=stage,
            )
    except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ElfWriteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    root = store_root(args)
    # A program opted in to JIT engines (`bincfi jit enable`, a record keyed by its path)
    # carries the opt-in in every copy made of it, this one as the store's (jit/optin.py).
    word = optin.word(root, image.build_id) if interp is not None and image.build_id else 0
    if word:
        out = Path(args.output)
        out.write_bytes(optin.with_word(bytearray(out.read_bytes()), word, str(out)))
    if not args.quiet:
        print(result.summary())
        if word:
            print(f"  JIT engines enabled (bincfi jit status {args.elf})")
        if interp is not None:
            print(f"  interpreter: {interp}")
    if interp is not None and not Path(interp).exists():
        print(f"bincfi: note: {interp} is not installed yet: run `{deploy.install_command(Path(interp))}`", file=sys.stderr)
    elif interp is not None and (note := deploy.loader_note(Path(interp))):
        print(f"bincfi: {note}", file=sys.stderr)
    if Path(args.elf).stat().st_mode & 0o6000:
        print(
            "bincfi: note: the original is setuid/setgid, the copy is not: an administrator grants that"
            " (chown, chmod u+s); a set-id copy ignores the user's store, so its libraries load uninstrumented",
            file=sys.stderr,
        )
    if args.prewarm:
        start = time.monotonic()
        left_out: dict[str, str] = {}
        try:
            entries = deploy.prewarm(
                [args.elf], root, manifest=manifest, jobs=args.jobs, exclude=[args.elf],
                discover=not args.no_discover, skip=args.exclude or (), children=args.children, left_out=left_out,
                display=display, loader=args.loader,
            )
        finally:
            display.close()
        failed = [e for e in entries if not e.ok and not e.found]
        for e in (e for e in entries if not e.ok):
            why = "" if not e.found else f" (found by discovery: {args.elf} fails if it loads it)"
            print(f"bincfi: {e.status}: {e.path or e.name} {e.error}".rstrip() + why, file=sys.stderr)
        if not args.quiet:
            done = sum(e.status == "rewritten" for e in entries)
            took = duration(time.monotonic() - start)
            print(f"  store: {len(entries)} modules ({done} rewritten) in {took}, {root}")
            if left_out:
                print(f"  {_children_note(left_out)}")
        return 1 if failed else 0
    if interp is None:
        return 0
    # Modules the program needs that the store does not have would load uninstrumented, and
    # the copy fails at its first transfer through one (or stops in deny mode): say so now
    # rather than at run time.
    try:
        missing = [e for e in deploy.audit(Path(args.elf), root)[1:] if e.status != "instrumented"]
    except (OSError, UnsupportedBinary, ValueError) as exc:
        print(f"bincfi: note: could not check that the store has the modules it needs: {exc}", file=sys.stderr)
        return 0
    if missing:
        names = ", ".join(e.name for e in missing[:6]) + (", ..." if len(missing) > 6 else "")
        print(
            f"bincfi: note: not in the store {root}: {names}; the copy runs only among rewritten"
            f" modules (rewrite with --prewarm, or run `bincfi prewarm {args.elf}`)",
            file=sys.stderr,
        )
    return 0


def _children_note(left_out: dict[str, str]) -> str:
    """The programs discovery found and did not take, and what that means."""
    names = sorted({Path(p).name for p in left_out})
    shown = ", ".join(names[:5]) + (", ..." if len(names) > 5 else "")
    n = len(left_out)
    return (f"note: {n} program{'s' if n > 1 else ''} it may start left out ({shown}): a program without a copy runs"
            " unprotected; --children takes them too")


def _manifest(args: argparse.Namespace) -> list[Path]:
    """The default dlopen manifest unless --no-default-manifest, plus each --manifest."""
    from bincfi import deploy

    manifest = [] if args.no_default_manifest else deploy.default_manifest()
    for m in args.manifest or ():
        manifest += deploy.read_manifest(m)
    return manifest


def store_root(args: argparse.Namespace) -> Path:
    from bincfi import store

    return system.resolve(args.store) if args.store is not None else store.default_root()


def add_system_option(p: argparse.ArgumentParser) -> None:
    p.add_argument("--system", dest="store", action="store_const", const=Path(system.NAME),
                   help="the system store, shared by every user (as --store system; writing it needs root)")


def system_store_ready(root: Path, files=()) -> bool:
    """Before a command writes `root`: for the shared system store, make its directories and
    refuse `files` someone other than root can change, unread. False if it said why not."""
    if not system.is_shared(root):
        return True
    try:
        system.prepare()
        os.umask(0o022)
        for f in files:
            system.require_shareable(f)
    except (OSError, system.SystemStoreError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return False
    return True


def cmd_run(args: argparse.Namespace) -> int:
    import shutil

    from bincfi import deploy

    loader = args.loader
    prog = args.program if "/" in args.program else shutil.which(args.program)
    if prog is None:
        print(f"bincfi: {args.program}: not found", file=sys.stderr)
        return 127
    env = dict(os.environ)
    if args.store is not None:
        env["BINCFI_STORE"] = system.NAME if system.is_name(args.store) else str(args.store.resolve())
    # Started as execvp would: argv[0] as typed, a script through its interpreter (DEP-5).
    try:
        file, argv = deploy.launch(prog, args.args, loader, store_root(args), argv0=args.program)
    except OSError as exc:
        import errno

        name = exc.filename if exc.filename and exc.filename.isprintable() else repr(exc.filename)  # "/bin/sh\r"
        what = f"{name}: " if exc.filename and exc.filename != prog else ""
        print(f"bincfi: {args.program}: {what}{exc.strerror}", file=sys.stderr)
        return 127 if exc.errno == errno.ENOENT else 126
    if not loader.exists():
        print(f"bincfi: {loader} is not installed: run `{deploy.install_command(loader)}`, or pass --loader", file=sys.stderr)
        return 2
    os.execve(file, argv, env)
    return 127  # not reached


def cmd_store(args: argparse.Namespace) -> int:
    from bincfi import deploy, store
    from bincfi.elf import UnsupportedBinary
    from bincfi.rewrite.assemble import AssemblyError
    from bincfi.rewrite.emit import RewriteError

    root = store_root(args)
    if args.action in ("put", "forget", "gc", "refresh") and not system_store_ready(
            root, args.files if args.action == "put" else ()):
        return 2
    if args.action in STORE_MAINTENANCE:
        return STORE_MAINTENANCE[args.action](args, root)
    if not args.files:
        print(f"bincfi: store {args.action}: name at least one file", file=sys.stderr)
        return 2
    status = 0
    for f in args.files:
        try:
            if args.action == "put":
                hit = store.lookup(root, f) if not args.force else None
                old = store.outdated(hit) if hit else ""  # interfaces older than this binCFI's (abi.py)
                if hit and not old:
                    path = hit
                else:
                    display = Progress()
                    if notice := deploy.large_notice(f):
                        display.print(notice)
                    with display.one(f) as stage:
                        path = store.put(root, f, loader=args.loader, stage=stage)
                print(f"{f}: {'already in the store' if hit and not old else 'rewritten'}: {path}" + (f" (was: {old})" if old else ""))
            else:  # path
                hit = store.lookup(root, f)
                print(f"{f}: {hit if hit else 'not in the store'}")
                status |= hit is None
        except (OSError, UnsupportedBinary, RewriteError, AssemblyError, ValueError) as exc:
            print(f"bincfi: {f}: {exc}", file=sys.stderr)
            status = 2
    return status


def _store_ls(args: argparse.Namespace, root: Path) -> int:
    """Every copy of this format: build-id, size, what it was made from, whether it is current."""
    from bincfi import store

    n = 0
    for bid, copy in store.copies(root):
        n += 1
        meta = store.read_meta(root, bid)
        old = store.outdated(copy)
        paths = ", ".join(meta.get("paths", [])) or "(made before meta was kept)"
        print(f"{bid}  {copy.stat().st_size >> 10:>8} KiB  {paths}" + (f"  [outdated: {old}]" if old else ""))
    failed = sorted((root / store.FAILED_DIR).iterdir()) if (root / store.FAILED_DIR).is_dir() else []
    for f in failed:
        why = store.failure(root, f.name)
        if why is not None:
            print(f"{f.name}  failed: {why}")
    print(f"{n} copies in {root / store.FORMAT_DIR}", file=sys.stderr)
    for uid, t in system.trees() if system.is_shared(root) and os.geteuid() == 0 else []:
        print(f"{sum(1 for _ in store.copies(t))} copies in {t} ({system.user_name(uid) or 'nobody'})", file=sys.stderr)
    return 0


def _store_verify(args: argparse.Namespace, root: Path) -> int:
    """Each copy (all, or those of the files named) against its meta: the header checks the
    loader makes, and the sha256 recorded when it was made (a copy changed since then)."""
    from bincfi import store

    wanted = None
    if args.files:
        wanted = set()
        for f in args.files:
            bid = store.read_build_id(f) if Path(f).exists() else str(f)
            wanted.add(bid)
    listed = [(b, c) for b, c in store.copies(root) if wanted is None or b in wanted]
    bad = 0
    display = Progress()
    with display.ticking():
        for n, (bid, copy) in enumerate(listed, 1):
            display.finding("verifying copies", f"{n}/{len(listed)}", copy.name[:12])
            why = ""
            try:
                store.verify_copy(copy, bid)
                want = store.read_meta(root, bid).get("copy", {}).get("sha256")
                if want and store.sha256_file(copy) != want:
                    why = "changed since it was made (sha256 differs from meta)"
            except (store.CopyError, OSError) as exc:
                why = str(exc)
            if why:
                display.print(f"{copy}: {why}", file=sys.stdout)
                bad += 1
    display.close()
    print(f"{len(listed)} copies verified, {bad} bad" + ("" if not bad else ": `bincfi store forget BUILD-ID` removes one"),
          file=sys.stderr)
    return 1 if bad else 0


def _store_gc(args: argparse.Namespace, root: Path) -> int:
    from bincfi import store

    if store.service_running(system.STORE if system.is_shared(root) else root):
        print(f"bincfi: store gc: bincfid serves {root}; stop it first (bincfi daemon stop)", file=sys.stderr)
        return 2
    display = Progress()
    with display.ticking():
        gone = store.gc(root, dry_run=args.dry_run, progress=display.finding)
        if system.is_shared(root):
            gone += system.gc(dry_run=args.dry_run)
    display.close()
    for path, why in gone:
        print(f"{'would remove' if args.dry_run else 'removed'} {path}: {why}")
    print(f"{len(gone)} {'to remove' if args.dry_run else 'removed'}", file=sys.stderr)
    return 0


def _store_refresh(args: argparse.Namespace, root: Path) -> int:
    """Rewrite the new files at the paths meta recorded (after an upgrade replaced them), so
    the programs that used the old ones find their copies; in parallel, as prewarm. With
    -n, only list them. Alongside a running bincfid too: the module locks keep them apart."""
    from bincfi import deploy, store

    display = Progress()
    with display.ticking():
        todo = store.refresh_candidates(root, progress=display.finding)
    display.clear()
    for path, old, new in todo:
        print(f"{'to rewrite' if args.dry_run else 'rewriting'} {path} (build-id {old[:12]} -> {new[:12]})")
    if args.dry_run or not todo:
        display.close()
        print(f"{len(todo)} {'to rewrite' if args.dry_run else 'rewritten'}", file=sys.stderr)
        return 0
    failed = []

    def finish(group, result) -> None:
        dst, seconds, error = result
        e = group[0]
        if dst is None:
            failed.append(f"{e.path}: {error}")

    work = [[deploy.PrewarmEntry(os.path.basename(path), Path(path), "rewritten")] for path, _, _ in todo]
    try:
        deploy._put_parallel(root, work, {"loader": args.loader}, deploy.default_jobs(), finish, display=display)
    finally:
        display.close()
    for line in failed:
        print(f"bincfi: {line}", file=sys.stderr)
    print(f"{len(todo) - len(failed)} rewritten, {len(failed)} failed", file=sys.stderr)
    return 1 if failed else 0


def _store_forget(args: argparse.Namespace, root: Path) -> int:
    """Remove the copy, meta and failure entry of each module named (a file, or a build-id):
    the next use rewrites it again (a failure that bincfid remembers is tried again)."""
    from bincfi import store

    if not args.files:
        print("bincfi: store forget: name a file or a build-id", file=sys.stderr)
        return 2
    status = 0
    for f in args.files:
        bid = store.read_build_id(f) if Path(f).exists() else str(f)
        try:
            gone = store.forget(root, bid) if bid else []
            for _, t in system.trees() if bid and system.is_shared(root) else []:
                gone += store.forget(t, bid)
        except ValueError:
            gone = []
        if not bid:
            print(f"bincfi: {f}: no build-id", file=sys.stderr)
            status = 2
        elif not gone:
            print(f"{f}: nothing in the store")
        for p in gone:
            print(f"{f}: removed {p}")
    return status


STORE_MAINTENANCE = {"ls": _store_ls, "verify": _store_verify, "gc": _store_gc, "forget": _store_forget, "refresh": _store_refresh}


def cmd_sites(args: argparse.Namespace) -> int:
    from collections import Counter

    from bincfi.rewrite.sites import RELAXABLE, RewrittenModule, SiteError, describe

    try:
        module = RewrittenModule.from_path(args.file)
    except (OSError, SiteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    counts = Counter(s.kind.value for s in module.sites)
    print(
        f"{args.file}: {len(module.sites)} indirect branch sites ("
        + ", ".join(f"{k} {n}" for k, n in sorted(counts.items()))
        + f"), {module.relaxed_count} relaxed"
    )
    from bincfi import abi

    why = abi.refusal(module.abi, module.format)
    print(f"  header format {module.format}, interfaces {abi.describe(module.abi)}; made by {module.made or 'an older binCFI'}"
          + (f"; this binCFI's loader: {why}" if why else ""))
    for s in module.sites:
        if (args.all or s.kind in RELAXABLE) and (args.site is None or s.site == args.site):
            print("  " + describe(s))
    return 0


def cmd_override(args: argparse.Namespace) -> int:
    from bincfi import store
    from bincfi.elf import ElfImage, UnsupportedBinary
    from bincfi.rewrite.sites import RELAXABLE, RewrittenModule, SiteError

    root = store_root(args)
    if args.action != "list" and not system_store_ready(root, [args.original]):
        return 2
    try:
        bid = store.build_id_of(args.original)
        entries = store.read_overrides(root, bid)
        if args.action == "list":
            for site, reason in sorted(entries.items()):
                print(f"{site:#x} {reason}".rstrip())
            if not entries:
                print(f"{args.original}: no overrides")
            return 0
        if not args.sites:
            print("bincfi: name at least one site (original address, e.g. 0x5828f)", file=sys.stderr)
            return 2
        if args.action == "add":
            for site in args.sites:
                entries[site] = args.reason or ""
        else:
            missing = [s for s in args.sites if s not in entries]
            if missing:
                print(f"bincfi: not overridden: {', '.join(hex(s) for s in missing)}", file=sys.stderr)
                return 2
            for site in args.sites:
                del entries[site]
        # Check the sites before recording anything: against the store copy if there is
        # one, otherwise against a fresh analysis of the original.
        copy = store.path_for(root, bid)
        if copy.is_file():
            RewrittenModule.from_path(copy).with_relaxed(set(entries))
        elif args.action == "add":
            from bincfi.analysis.module import analyze

            branches = analyze(ElfImage.from_path(args.original)).branches
            for site in args.sites:
                if branches.get(site) not in RELAXABLE:
                    raise SiteError(f"{site:#x} is not an indirect jump of {args.original}")
        path = store.write_overrides(root, bid, entries)
        patched = store.relax(root, bid)
    except (OSError, UnsupportedBinary, SiteError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    print(f"overrides: {path} ({len(entries)} relaxed)")
    print(f"store copy: {patched} updated" if patched else "store copy: none yet (bincfi store put applies the overrides)")
    return 0


def cmd_install_loader(args: argparse.Namespace) -> int:
    from bincfi import deploy

    try:
        with Progress().one(args.source) as stage:
            dest = deploy.install_loader(args.dest, args.source, stage=stage)
        print(f"installed {dest} (from {args.source})")
        if args.apt_hook:
            bincfi = Path(sys.prefix) / "bin" / "bincfi"
            hook = deploy.install_apt_hook(bincfi, args.apt_hook_file or deploy.APT_HOOK)
            print(f"apt hook: {hook} (after each dpkg run: {bincfi} install-loader)")
    except OSError as exc:
        hint = " (needs root: sudo bincfi install-loader)" if isinstance(exc, PermissionError) and args.dest == LOADER else ""
        print(f"bincfi: {exc}{hint}", file=sys.stderr)
        return 2
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from bincfi import deploy
    from bincfi.elf import UnsupportedBinary

    root = store_root(args)
    program = program_path(args.program)
    if not program.exists():
        print(f"bincfi: {args.program}: no such file, nor a program in PATH", file=sys.stderr)
        return 2
    runs = deploy.script_programs(program)
    if runs:
        print(f"{program}: a script, run by {' and '.join(map(str, runs))}")
    try:
        entries = [e for prog in runs or [program] for e in deploy.audit(prog, root)]
    except (OSError, UnsupportedBinary, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    width = max(len(e.name) for e in entries)
    for e in entries:
        note = f"  ({e.note})" if e.note else ""
        print(f"{e.name:<{width}}  {e.status:<12}  {e.path or ''}{note}")
    loader_ok = args.loader.exists()
    print(f"loader {args.loader}: {'installed' if loader_ok else 'not installed'}; store {root}")
    if loader_ok and (note := deploy.loader_note(args.loader)):
        print(note)
    missing = [e for e in entries if e.status != "instrumented"]
    if missing:
        print(f"{len(missing)} of {len(entries)} modules would run uninstrumented (bincfi prewarm {args.program})")
    from bincfi.jit import optin

    engines = optin.read(root, program)  # the record is keyed by the program's real path
    if engines:
        print(f"JIT engines enabled: {', '.join(engines)} (bincfi jit status {args.program})")
    for note in optin.notes(runs or [program], root):
        print(note)
    return 1 if missing or not loader_ok else 0


def cmd_prewarm(args: argparse.Namespace) -> int:
    from bincfi import deploy, discover

    root = store_root(args)
    if not system_store_ready(root):
        return 2
    try:
        manifest = _manifest(args)
    except (OSError, ValueError) as exc:
        print(f"bincfi: {exc}", file=sys.stderr)
        return 2
    programs = [program_path(p) for p in args.programs]
    extra: list[tuple[Path, str]] = []
    if args.trace:  # PROGRAMS is one command line: run it, prewarm what its processes loaded
        programs = [program_path(args.programs[0])]
        print(f"  tracing     {' '.join(args.programs)} (it runs now, unprotected)", flush=True)
        try:
            rc, seen = discover.trace(list(args.programs))
        except (OSError, RuntimeError) as exc:
            print(f"bincfi: --trace: {exc}", file=sys.stderr)
            return 2
        print(f"  traced      {' '.join(args.programs)}: exit status {rc}, {len(seen)} programs and libraries", flush=True)
        extra = [(p, f"traced: {args.programs[0]}") for p in seen]

    display = Progress(quiet=args.quiet)
    # On a terminal the bar says what is going on, and only what went wrong stays on the screen;
    # a file or a pipe gets every module.
    brief = args.quiet or (display.live and sys.stdout.isatty() and not (args.verbose or args.dry_run))
    start = time.monotonic()
    left_out: dict[str, str] = {}

    def show(e) -> None:
        if brief and e.ok:
            return
        where = e.path or e.name
        detail = f"  ({e.seconds:.1f} s)" if e.status == "rewritten" else (f"  {e.error}" if e.error and not e.found else "")
        if e.status == "to rewrite" and (cost := deploy.rewrite_cost(e.path)):
            detail = f"  ({cost})"
        why = f"  [{e.found}]" if e.found else ""
        old = f"  [was: {e.outdated}]" if e.outdated else ""
        display.print(f"  {e.status:<11s} {where}{detail}{why}{old}", file=sys.stdout)

    for prog in programs:
        if runs := deploy.script_programs(prog):
            print(f"  script      {prog}: run by {' and '.join(map(str, runs))}")
    try:
        entries = deploy.prewarm(
            programs,
            root,
            manifest=manifest,
            jobs=args.jobs,
            force=args.force,
            progress=show,
            discover=not args.no_discover,
            extra=extra,
            skip=args.exclude or (),
            dry_run=args.dry_run,
            refresh=args.refresh,
            children=args.children,
            left_out=left_out,
            display=display,
            loader=args.loader,
        )
    finally:
        display.close()
    if args.dry_run:
        for p, why in sorted(left_out.items()):
            print(f"  left out    {p}  [{why}]")
    statuses = ("to rewrite", "rewritten", "cached", "failed", "no build-id", "not found")
    counts = {s: sum(1 for e in entries if e.status == s) for s in statuses}
    found = [e for e in entries if e.found]
    print(
        f"{len(entries)} modules: "
        + ", ".join(f"{n} {s}" for s, n in counts.items() if n)
        + (f" ({len(found)} found by discovery)" if found else "")
        + f" in {duration(time.monotonic() - start)}; store {root}"
    )
    if bad := [e for e in found if not e.ok]:
        print(f"note: {len(bad)} modules discovery found could not be rewritten (listed above): the programs"
              " fail only if they load them")
    if left_out and not args.quiet:
        print(_children_note(left_out))
    if note := deploy.loader_note(args.loader):
        print(note)
    from bincfi.jit import optin

    for note in optin.notes([r for p in programs for r in deploy.script_programs(p) or [p]], root):
        print(note)
    return 0 if all(e.ok or e.found for e in entries) else 1


def program_path(text: str) -> Path:
    """A program named on the command line: a path, or a name looked up in PATH."""
    import shutil

    if "/" not in text and not Path(text).exists():
        found = shutil.which(text)
        if found:
            return Path(found)
    return Path(text)


def _add_manifest_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--manifest",
        action="append",
        metavar="FILE|NAME",
        help="more modules loaded with dlopen: a file with one path or glob per line, or a built-in "
        "manifest (perl, python3, binutils, gconv); repeatable",
    )
    p.add_argument(
        "--no-default-manifest",
        action="store_true",
        help="leave out what glibc loads with dlopen (NSS modules from /etc/nsswitch.conf, libgcc_s)",
    )
    p.add_argument("-j", "--jobs", type=int, help="rewrites at once (default: by cores and memory, at most 8)")
    p.add_argument(
        "--no-discover",
        action="store_true",
        help="take only the programs, their dependencies and the manifests: not what discovery finds they may"
        " load (library names, name patterns, paths and plugin directories in their strings, private"
        " library directories, built-in manifests of the software they load)",
    )
    p.add_argument("--exclude", action="append", metavar="GLOB", help="leave out modules whose path or name matches; repeatable")
    p.add_argument(
        "--children",
        action="store_true",
        help="also take the programs discovery finds they may start, and what those need (without a store copy a child"
        " runs unprotected, in every mode)",
    )


def _hex(text: str) -> int:
    try:
        return int(text, 16)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a hexadecimal address: {text!r}") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bincfi", description=__doc__)
    parser.add_argument("--version", action="version", version=f"bincfi {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("analyze", help="disassemble a module and report its indirect targets and branches")
    p.add_argument("elf", type=Path, help="x86-64 ELF executable or shared library")
    p.add_argument("-o", "--output", type=Path, help="write the full analysis as JSON to this file")
    p.add_argument("--json", action="store_true", help="print the full JSON instead of a summary")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("rewrite", help="write a CFI-instrumented copy of a module (the original is not modified)")
    p.add_argument("elf", type=Path, help="x86-64 ELF executable")
    p.add_argument("-o", "--output", type=Path, required=True, help="path of the rewritten copy")
    p.add_argument("--keep-asm", type=Path, metavar="DIR", help="keep the generated assembly and object in DIR")
    p.add_argument(
        "--loader", type=Path, default=LOADER, help=f"interpreter for a rewritten executable (default {LOADER})"
    )
    p.add_argument(
        "--prewarm",
        action="store_true",
        help="also rewrite into the store every module the program loads (as `bincfi prewarm`), so the copy runs"
        " protected as it is",
    )
    _add_manifest_options(p)
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.add_argument(
        "--relax",
        type=_hex,
        action="append",
        metavar="SITE",
        help="let this indirect jump (original address) reach both target classes; repeatable",
    )
    p.add_argument(
        "--debug-options",
        action="store_true",
        help="internal: the runtime in the copy (ld.so, a static program) honours BINCFI_DEBUG_SS=1:"
        " it reports shadow stack switches it does not follow (tests)",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")
    p.set_defaults(func=cmd_rewrite)

    p = sub.add_parser("run", help="run a program under the binCFI loader (modules come from the store)")
    p.add_argument("--loader", type=Path, default=LOADER, help=f"the instrumented loader (default {LOADER})")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.add_argument("program")
    p.add_argument("args", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser(
        "store",
        help="put rewritten modules in the store, look them up, list, verify, clean or forget them",
        description="put FILE...: rewrite into the store; path FILE...: the store copy; ls: every copy and failure; "
        "verify [FILE|BUILD-ID...]: header checks and the sha256 meta recorded; gc [-n]: other formats, copies whose "
        "originals are gone, stale entries (not while bincfid runs); forget FILE|BUILD-ID...: remove a copy, its meta "
        "and its failure entry; refresh [-n]: rewrite the files now at the paths of the store's originals (after an "
        "upgrade replaced them)",
    )
    p.add_argument("action", choices=("put", "path", "ls", "verify", "gc", "forget", "refresh"))
    p.add_argument("files", nargs="*", type=Path)
    p.add_argument("-n", "--dry-run", action="store_true", help="gc, refresh: only say what it would do")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.add_argument("--force", action="store_true", help="rewrite even if the store has a copy")
    p.add_argument("--loader", type=Path, default=LOADER, help=f"interpreter for copies of executables (default {LOADER})")
    p.set_defaults(func=cmd_store)

    p = sub.add_parser("sites", help="list the indirect branch sites of a rewritten module and their policy")
    p.add_argument("file", type=Path, help="a rewritten module (store copy or bincfi rewrite output)")
    p.add_argument("--all", action="store_true", help="also list indirect calls and PLT jumps")
    p.add_argument("--site", type=_hex, help="only this site (original address)")
    p.set_defaults(func=cmd_sites)

    p = sub.add_parser("override", help="relax indirect jumps of a module in the store (both target classes)")
    p.add_argument("action", choices=("add", "remove", "list"))
    p.add_argument("original", type=Path, help="the original module")
    p.add_argument("sites", nargs="*", type=_hex, help="original addresses of indirect jumps")
    p.add_argument("--reason", help="why (kept in the overrides file)")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.set_defaults(func=cmd_override)

    p = sub.add_parser("install-loader", help=f"rewrite the system loader into {LOADER} (needs root)")
    p.add_argument("--dest", type=Path, default=LOADER, help="output path (a private path needs no root)")
    p.add_argument("--source", type=Path, default=SYSTEM_LOADER)
    # accepted and ignored: apt hooks written by earlier versions pass it, and the loader is
    # now always rewritten (a staleness check kept loaders whose runtime had changed)
    p.add_argument("--if-stale", action="store_true", help=argparse.SUPPRESS)
    p.add_argument(
        "--apt-hook",
        action="store_true",
        help="also install an apt hook that runs `install-loader` after each dpkg run (bincfi must be root's)",
    )
    p.add_argument("--apt-hook-file", type=Path, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_install_loader)

    p = sub.add_parser("audit", help="list a program's modules and whether the store has them")
    p.add_argument("program", help="a program (path, or name in PATH) or #! script")
    p.add_argument("--loader", type=Path, default=LOADER, help=f"the instrumented loader to check (default {LOADER})")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser(
        "prewarm", help="rewrite into the store every library the programs load: dependencies, manifests and"
        " what discovery predicts (with --children, also the programs they may start)"
    )
    p.add_argument(
        "programs", nargs="+", metavar="PROGRAM", help="programs (paths, or names in PATH) or #! scripts (with --trace: one command line)"
    )
    _add_manifest_options(p)
    p.add_argument(
        "--trace",
        action="store_true",
        help="run PROGRAM... as one command line, unprotected, and prewarm every program and library its processes"
        " load (an LD_AUDIT library; put -- before the command if it has options)",
    )
    p.add_argument("-n", "--dry-run", action="store_true", help="list what would be rewritten, and why; rewrite nothing")
    p.add_argument("--force", action="store_true", help="rewrite modules the store already has")
    p.add_argument(
        "--refresh",
        action="store_true",
        help="also rewrite copies another binCFI made (to get its fixes; copies with older interfaces are always rewritten)",
    )
    p.add_argument("--loader", type=Path, default=LOADER, help=f"interpreter for copies of executables (default {LOADER})")
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    add_system_option(p)
    p.add_argument("-q", "--quiet", action="store_true", help="no progress; list only modules that are not in the store")
    p.add_argument("-v", "--verbose", action="store_true", help="list every module, on a terminal too")
    p.set_defaults(func=cmd_prewarm)

    from bincfi.jit import cli as jit_cli

    jit_cli.add_parser(sub)  # bincfi jit enable|disable|status (jit/cli.py)

    from bincfi.daemon import cli as daemon_cli

    daemon_cli.add_parser(sub)  # bincfi daemon run|start|stop|status|log|enable|disable (daemon/cli.py)

    from bincfi import docker_cli

    docker_cli.add_parser(sub)
    return parser


# The commands of the form ACTION [FILE...], and their options that take a value.
_ACTION_COMMANDS = ("jit", "override", "store")
_VALUE_OPTIONS = ("--loader", "--reason", "--store")


def _options_first(argv: list[str]) -> list[str]:
    """`argv` with the options of an ACTION [FILE...] command moved before the action.

    argparse of Python 3.12.0-3.12.6 (Ubuntu 24.04's is 3.12.3) and 3.13.0 takes the optional
    files of `store put --store DIR FILE` as absent when an option follows the action, and then
    refuses FILE as unrecognized (issue #38). Options first parse in every version.
    """
    if argv[:1] not in ([c] for c in _ACTION_COMMANDS):
        return argv
    options, positionals, rest = [], [], iter(argv[1:])
    for arg in rest:
        if arg == "--":
            positionals += [arg, *rest]
        elif not arg.startswith("-") or arg == "-":
            positionals.append(arg)
        else:
            options.append(arg)
            # argparse accepts abbreviations too (--sto DIR)
            if arg.startswith("--") and any(o.startswith(arg) for o in _VALUE_OPTIONS):
                value = next(rest, None)
                if value is None:
                    return argv  # argparse says what is missing
                options.append(value)
    return [argv[0], *options, *positionals]


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else list(argv)
    argv = _options_first(argv)
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 1
    if getattr(args, "children", False) and args.no_discover:
        parser.error("--children takes what discovery finds: it does not go with --no-discover")
    try:
        return args.func(args)
    except PrewarmStopped as stop:
        print(f"bincfi: stopped: {stop.done} of {stop.total} modules rewritten; they stay in the store, and the same"
              " command goes on from there", file=sys.stderr)
        return 130
    except KeyboardInterrupt:
        print("bincfi: stopped", file=sys.stderr)
        return 130
    except BrokenPipeError:  # output piped into `head` and the like
        import os

        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == "__main__":
    sys.exit(main())
