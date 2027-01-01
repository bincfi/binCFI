# SPDX-License-Identifier: BSD-2-Clause
"""Deployment: the system-wide instrumented loader, checking a program against the store,
and filling the store ahead of time (docs/design.md, "Deployment").
"""

from __future__ import annotations

import bisect
import ctypes
import glob
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from bincfi import abi, store, system
from bincfi import discover as discover_mod
from bincfi.elf import ElfImage, UnsupportedBinary
from bincfi.progress import SILENT, TICK, WEIGHT_BASE, Progress

LOADER = Path("/lib64/ld-bincfi64.so.2")  # the instrumented loader, installed by root
SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")


def interpreter_for(image: ElfImage, loader: str | os.PathLike = LOADER) -> str | None:
    """The interpreter a rewritten copy of `image` gets: the binCFI loader for a dynamically
    linked executable, so that the copy runs on its own (`./prog.cfi`: the kernel starts the
    binCFI loader, which finds the store as it does under `bincfi run`); None for a module
    that keeps its own (shared libraries, ld.so, static executables)."""
    if image.kind in ("exec", "pie") and image.interp is not None:
        return str(loader)
    return None


def launch(
    program: str | os.PathLike, args: list[str], loader: Path, root: Path, argv0: str | None = None
) -> tuple[Path, list[str]]:
    """How `bincfi run` starts `program`: (file to execute, argv): the binCFI loader, which
    swaps in store copies as it opens the program and its libraries. `program` is started as
    execvp would start it (`exec_plan`): a `#!` script through its interpreter, a file that is
    neither ELF nor a script through /bin/sh (docs/cases.md DEP-5). The ELF program gets
    `argv0` (default: `program`) as its argv[0], through the loader's `--argv0` when it is not
    the path the loader opens. A static program is re-executed by glibc's loader by its path;
    the binCFI loader's execve runs its store copy instead, or applies the mode (docs/cases.md
    LDR-4). `root` is kept for callers."""
    file, argv = exec_plan(os.fspath(program), args, argv0)
    head = [str(loader)] if argv[0] == file else [str(loader), "--argv0", argv[0]]
    return loader, [*head, file, *argv[1:]]


# -- starting a program as execve and execvp would (docs/cases.md DEP-5) -------------------

SCRIPT_HEAD = 256  # BINPRM_BUF_SIZE: the bytes the kernel reads of a file to find `#!`
SCRIPT_DEPTH = 4  # interpreters that are scripts themselves, before the kernel's ELOOP
SHELL = "/bin/sh"  # what execvp runs a file with that is neither ELF nor `#!` (_PATH_BSHELL)
ELF_MAGIC = b"\x7fELF"


def shebang(head: bytes) -> tuple[str, str | None] | None:
    """The interpreter and its optional argument named by `head`, a file's first bytes, parsed
    as Linux parses them (fs/binfmt_script.c): None if it does not start with `#!`. The line
    ends at the first newline within 256 bytes. Spaces and tabs around it are dropped; the
    interpreter is its first word (up to a space, tab or NUL), and the rest, from the next
    non-blank character, is ONE argument (nothing is split or unquoted; a NUL ends it). A
    carriage return is kept, as by the kernel, so a CRLF script names "/bin/sh\\r". Raises
    ValueError (the kernel's ENOEXEC) for a line with no interpreter, or one whose name runs
    past the 256 bytes."""
    if head[:2] != b"#!":
        return None
    buf = head[:SCRIPT_HEAD].ljust(SCRIPT_HEAD, b"\0")
    last = SCRIPT_HEAD - 1  # the kernel's buf_end: an inclusive bound, as in its loops below

    def non_blank(i: int, j: int) -> int | None:
        return next((k for k in range(i, j + 1) if buf[k] not in b" \t"), None)

    def terminator(i: int, j: int) -> int | None:
        return next((k for k in range(i, j + 1) if buf[k] in b" \t\0"), None)

    end = buf.find(b"\n", 0, SCRIPT_HEAD)
    if end < 0:
        start = non_blank(2, last)
        if start is None or terminator(start, last) is None:
            raise ValueError("no interpreter, or its name does not fit in the first 256 bytes")
        end = last
    while buf[end - 1] in b" \t":
        end -= 1
    name = non_blank(2, end)
    if name is None or name == end:
        raise ValueError("no interpreter")
    sep = terminator(name, end)
    arg = None
    if sep is not None and sep < end and buf[sep] != 0:
        start = non_blank(sep, end)
        arg = buf[start:end].split(b"\0", 1)[0]
    interp = buf[name : sep if sep is not None and sep < end else end].split(b"\0", 1)[0]
    return os.fsdecode(interp), (os.fsdecode(arg) if arg is not None else None)


def _openable_path(path: str) -> str:
    """`path` as the loader must be given it: with a slash, since ld.so looks a bare name up
    in the library path, and not starting with `-`, which it would take for an option."""
    return path if "/" in path and not path.startswith("-") else "./" + path


def exec_plan(program: str, args: list[str], argv0: str | None = None) -> tuple[str, list[str]]:
    """(the ELF file, its argv) that execvp(program, [argv0 or program, *args]) ends up
    running, `program` being a path (a name from PATH is resolved by the caller, as execvp
    does). A `#!` script runs its interpreter with argv [interpreter, (argument), script,
    args...], argv[0] dropped, as the kernel does; an interpreter that is a script itself is
    followed the same way, up to `SCRIPT_DEPTH` levels. A file the kernel cannot execute
    (ENOEXEC: neither ELF nor `#!`, or an interpreter that is neither) runs as [/bin/sh,
    program, args...], as execvp does. Scripts, interpreters and files for the shell must be
    executable, as the kernel requires (EACCES comes before ENOEXEC, so a data file is never
    run); an ELF program named directly need not be (the loader opens it).
    Raises OSError with the kernel's errno: ENOENT for a missing program or interpreter
    ("bad interpreter"), EACCES, ELOOP. The file returned contains a slash (`_openable_path`)."""
    import errno

    argv = [program if argv0 is None else argv0, *args]
    file = program
    for depth in range(SCRIPT_DEPTH + 1):
        try:
            with open(file, "rb") as f:
                head = f.read(SCRIPT_HEAD)
        except OSError as exc:
            if depth == 0:
                raise
            raise OSError(exc.errno, f"bad interpreter: {exc.strerror}", file) from None
        if depth and not os.access(file, os.X_OK):
            raise OSError(errno.EACCES, "bad interpreter: Permission denied", file)
        if head[:4] == ELF_MAGIC:
            return _openable_path(file), argv
        # execve checks permission before the format: a file without execute permission fails
        # with EACCES, so execvp never reaches its shell fallback (a data file is not run).
        if not os.access(file, os.X_OK):
            raise OSError(errno.EACCES, "Permission denied", file)
        try:
            line = shebang(head)
        except ValueError:
            line = None
        if line is None:  # ENOEXEC: execvp runs the program with the shell
            if file == SHELL:
                raise OSError(errno.ENOEXEC, "Exec format error", file)
            return exec_plan(SHELL, [program, *args])
        name, arg = line
        argv = [name, *([arg] if arg is not None else []), file, *argv[1:]]
        file = name
    raise OSError(errno.ELOOP, "too many levels of #! interpreters", program)


def _env_command(words: list[str]) -> str | None:
    """The program `env WORDS` runs (GNU coreutils' env): after its options and NAME=VALUE
    assignments; `-S` splits its string into words (`#!/usr/bin/env -S python3 -u`)."""
    words = " ".join(words).split()
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            return words[i + 1] if i + 1 < len(words) else None
        if w in ("-u", "--unset", "-C", "--chdir"):
            i += 2
            continue
        if w.startswith("-") or "=" in w:
            i += 1
            continue
        return w
    return None


def script_programs(program: str | os.PathLike) -> list[Path]:
    """The ELF programs that running `program` starts if it is a script: the interpreter it
    ends at (`exec_plan`) and, when that is `env`, the command env runs, looked up in PATH
    (and its own interpreters if it is a script too). [] for an ELF program, a file that is
    not there, or one that cannot be run."""
    import shutil

    path = os.fspath(program)
    try:
        with open(path, "rb") as f:
            if f.read(4) == ELF_MAGIC:
                return []
        file, argv = exec_plan(path, [])
    except OSError:
        return []
    out = [Path(file)]
    if Path(file).name == "env":
        name = _env_command(argv[1 : argv.index(path)] if path in argv else argv[1:])
        found = shutil.which(name) if name else None
        if found:
            out += script_programs(found) or [Path(found)]
    return out


def install_loader(dest: Path = LOADER, source: Path = SYSTEM_LOADER, **rewrite_options) -> Path:
    """Rewrite `source` and put it at `dest` atomically (a temporary file in the same
    directory, renamed). Writing to /lib64 needs root."""
    from bincfi.rewrite.rewriter import rewrite

    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{dest.name}.", dir=dest.parent)
    os.close(fd)
    try:
        rewrite(source, tmp, **rewrite_options)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dest


APT_HOOK = Path("/etc/apt/apt.conf.d/80bincfi-loader")
_SAFE_PATH = re.compile(r"[A-Za-z0-9_./+-]+")


def apt_hook_text(bincfi: Path) -> str:
    """An apt configuration file that runs `bincfi install-loader` after every dpkg run
    (DPkg::Post-Invoke): the loader is rewritten from the system ld.so each time (about 2 s),
    so it follows both glibc upgrades and the installed binCFI. No staleness check: one that
    compared the ld.so build-id and the header format kept loaders whose runtime had changed."""
    if not bincfi.is_absolute() or not _SAFE_PATH.fullmatch(str(bincfi)):
        raise ValueError(f"{bincfi}: the apt hook needs an absolute path of plain characters")
    return (
        f"// binCFI: rewrite {LOADER} from the system ld.so after every dpkg run\n"
        "// (written by `bincfi install-loader --apt-hook`; delete this file to stop it)\n"
        f'DPkg::Post-Invoke {{ "if [ -x {bincfi} ]; then {bincfi} install-loader || true; fi"; }};\n'
    )


def untrusted_paths(*roots: Path, limit: int = 5) -> list[str]:
    """Paths under `roots` (recursively) or above them that are not owned by root or are
    writable by group or others. Code that apt runs as root must not be changeable by a user:
    a user-owned virtualenv or source tree in the hook would hand that user root."""
    bad: list[str] = []

    def check(p: Path) -> None:
        if str(p) in bad:
            return
        try:
            st = p.lstat()
        except OSError:
            return
        sticky_dir = (st.st_mode & 0o1000) and p.is_dir()
        if st.st_uid != 0 or (st.st_mode & 0o022 and not sticky_dir and not p.is_symlink()):
            bad.append(str(p))

    for root in roots:
        root = Path(os.path.abspath(root))
        for parent in [root, *root.parents]:
            check(parent)
        for dirpath, dirnames, filenames in os.walk(root):
            for name in dirnames + filenames:
                check(Path(dirpath) / name)
                if len(bad) >= limit:
                    return bad
    return bad[:limit]


def install_apt_hook(bincfi: Path, hook: Path = APT_HOOK) -> Path:
    """Write the apt hook (needs root) after checking that the installation it would run as
    root is root's: `bincfi` itself, its Python environment and the bincfi package."""
    import sys

    import bincfi as pkg

    bad = untrusted_paths(Path(sys.prefix), Path(pkg.__file__).parent, bincfi)
    if bad:
        raise PermissionError(
            "apt would run this bincfi as root, but these are not root's (or are writable by others): "
            + ", ".join(bad)
            + ". Install bincfi where only root can change it (for example a virtualenv under /opt made by root)"
        )
    hook.write_text(apt_hook_text(bincfi))
    os.chmod(hook, 0o644)
    return hook


class TraceError(OSError):
    """The system's loader could not list the modules a program needs."""


# A module in the loader's trace: `NAME => PATH (0x...)`, or `PATH (0x...)` for one loaded by
# its path (LD_PRELOAD, /etc/ld.so.preload, a needed name with a slash). The vDSO has no path.
TRACED = re.compile(r"(?:(.+) => )?(.*/.*) \(0x[0-9a-f]+\)")
TRACED_MISSING = re.compile(r"(.+) => not found")


def dependencies(program: Path, loader: Path = SYSTEM_LOADER) -> list[tuple[str, Path | None]]:
    """The modules the loader would load for `program`, as (name, resolved path or None if not
    found), from the loader's trace mode, as ldd does (it maps them without running any of
    their code; unlike `ld.so --list` it reports a missing library instead of failing). The
    loader is run directly, never the program's own interpreter. LD_LIBRARY_PATH, LD_PRELOAD
    and /etc/ld.so.preload count, as they will when the program runs (docs/cases.md DEP-14).
    The vDSO and the loader itself are left out. A static program needs none. TraceError if the
    loader fails: an empty answer would read as "needs nothing"."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    env["LD_TRACE_LOADED_OBJECTS"] = "1"
    # By its whole path: the loader searches the library path for a name without a slash (DEP-13).
    path = Path(program).absolute()
    out = subprocess.run([str(loader), str(path)], capture_output=True, text=True, timeout=60, env=env)
    if out.returncode:
        if _is_static(path):  # the loader crashes on one that is not PIE (glibc 2.32 and later, RHEL 8's)
            return []
        why = out.stderr.strip().splitlines()
        raise TraceError(f"{loader} could not list what {path} needs: {why[-1] if why else f'exit status {out.returncode}'}")
    itself = os.path.realpath(loader)
    deps: list[tuple[str, Path | None]] = []
    for line in map(str.strip, out.stdout.splitlines()):
        if m := TRACED_MISSING.fullmatch(line):
            deps.append((m[1], None))
        elif (m := TRACED.fullmatch(line)) and os.path.realpath(m[2]) != itself:
            deps.append((m[1] or os.path.basename(m[2]), Path(m[2]).absolute()))
    return deps


def _is_static(path: Path) -> bool:
    try:
        image = ElfImage.from_path(path)
    except (OSError, UnsupportedBinary, ValueError):
        return False
    return image.interp is None and not image.dynamic_tags


@dataclass
class AuditEntry:
    name: str
    path: Path | None
    status: str  # "instrumented", "outdated" (the loader refuses the copy), "missing" (not in the store), ...
    store_path: Path | None = None
    note: str = ""  # an instrumented copy whose interfaces are older than this binCFI's (still runs)


def copy_refused(copy: Path) -> str:
    """Why this binCFI's loader would refuse a rewritten file (abi.py refusal), or ""."""
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    try:
        m = RewrittenModule.from_path(copy)
    except (OSError, ValueError, SiteError, UnsupportedBinary) as exc:
        return f"unreadable ({exc})"
    return abi.refusal(m.abi, m.format) or ""


def install_command(loader: Path) -> str:
    if loader == LOADER:
        return "sudo bincfi install-loader"
    return shlex.join(["bincfi", "install-loader", "--dest", str(loader)])


def loader_note(loader: Path = LOADER) -> str:
    """A note when the installed loader was made by another binCFI (abi.py made_by): it may
    not serve the interfaces this binCFI's copies use."""
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    if not loader.exists():
        return f"note: the binCFI loader {loader} is not installed ({install_command(loader)})"
    try:
        made = RewrittenModule.from_path(loader).made
    except (OSError, ValueError, SiteError, UnsupportedBinary):
        made = None
    if made != abi.made_by():
        return f"note: the binCFI loader {loader} was made by {made or 'another binCFI'}, not this one: {install_command(loader)}"
    return ""


def audit(program: Path, root: Path) -> list[AuditEntry]:
    """The program and the modules it needs, each with its store status."""
    entries = []
    for name, path in [(program.name, program), *dependencies(program)]:
        if path is None:
            entries.append(AuditEntry(name, None, "not found"))
            continue
        bid = ElfImage.from_path(path).build_id
        if not bid:
            entries.append(AuditEntry(name, path, "no build-id"))
            continue
        hit = store.lookup(root, path)
        if hit is None:
            entries.append(AuditEntry(name, path, "missing"))
            continue
        old, refused = store.outdated(hit), copy_refused(hit)
        if refused:
            entries.append(AuditEntry(name, path, "outdated", hit, refused))
        else:
            entries.append(AuditEntry(name, path, "instrumented", hit, f"{old}: bincfi prewarm" if old else ""))
    return entries


# -- prewarm -------------------------------------------------------------------------------

# Where this system keeps libraries that are loaded by name (Ubuntu x86-64, multiarch).
LIBRARY_DIRS = (Path("/lib/x86_64-linux-gnu"), Path("/usr/lib/x86_64-linux-gnu"), Path("/lib64"), Path("/usr/lib64"))
NSSWITCH = Path("/etc/nsswitch.conf")
# NSS services implemented inside libc since glibc 2.34: their modules are stubs there.
BUILTIN_NSS = frozenset({"files", "dns"})
# Estimated peak memory of one rewrite (python3.12, 776k instructions: 0.8 GB).
REWRITE_MEMORY = 1536 << 20
# Peak memory of a rewrite, by module (rewrite_memory): measured 2026-12-25 and 27, bytes in
# executable sections -> peak RSS: gconv's UTF-16.so 8 KB -> 36 MB, libstdc++ 1.3 MB -> 0.41 GB,
# libc 1.6 MB -> 0.48 GB, python3.12 3.0 MB -> 0.91 GB, libcrypto 3.4 MB -> 0.96 GB, gdb 5.8 MB
# -> 1.7 GB, libjvm 15 MB -> 4.5 GB, node 18 24 MB -> 7.1 GB, node 24 44 MB -> 12.4 GB; libicudata
# (no code, a 31 MB file) -> 0.18 GB; libLLVM 57 MB -> 16.2 GB, 4 GB of it swapped.
REWRITE_BASE = 48 << 20
REWRITE_PER_FILE_BYTE = 5
REWRITE_PER_CODE_BYTE = 300
# From this much code on, a rewrite is announced (rewrite_cost); from the second, it takes
# several minutes (libjvm 2, node 20 with 28 MB 4, libLLVM 8 to 13).
LARGE_CODE = 10_000_000
VERY_LARGE_CODE = 20_000_000
# The share of the available memory that rewrites may take together.
REWRITE_BUDGET = 0.85
STAGE_EVERY = 0.25  # seconds between two reports of a rewrite within one stage
PR_SET_PDEATHSIG = 1


def find_library(name: str, dirs: Iterable[Path] = LIBRARY_DIRS) -> Path | None:
    for d in dirs:
        if (d / name).is_file():
            return d / name
    return None


def default_manifest(nsswitch: Path = NSSWITCH, dirs: Iterable[Path] = LIBRARY_DIRS) -> list[Path]:
    """Modules glibc loads with dlopen on this system, which no dependency list shows: the
    NSS modules /etc/nsswitch.conf names (other than stubs of services built into libc), and
    libgcc_s, which libc loads for pthread_cancel, pthread_exit and backtrace."""
    names = {"libgcc_s.so.1"}
    try:
        text = nsswitch.read_text()
    except OSError:
        text = ""
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        if ":" not in line:
            continue
        sources = re.sub(r"\[[^\]]*\]", " ", line.split(":", 1)[1])  # drop [NOTFOUND=return]
        names.update(f"libnss_{s}.so.2" for s in sources.split())
    dirs = list(dirs)
    return sorted({p for n in names if (p := find_library(n, dirs)) is not None and not _nss_stub(p)})


def _nss_stub(path: Path) -> bool:
    """A files or dns module from glibc 2.34 or later, which has them inside libc: a stub
    that defines no `_nss_SERVICE_` function, never loaded. Before 2.34 they are real
    modules that every user lookup loads (docs/cases.md DEP-3)."""
    service = path.name.removeprefix("libnss_").removesuffix(".so.2")
    if service not in BUILTIN_NSS:
        return False
    try:
        symbols = ElfImage.from_path(path).dynamic_symbols
    except Exception:  # unreadable: kept, so that rewriting it reports the problem
        return False
    return not any(s.defined and s.name.startswith(f"_nss_{service}_") for s in symbols)


def builtin_manifests() -> dict[str, str]:
    """Manifests shipped with binCFI (src/bincfi/manifests/NAME.txt): name -> text."""
    import importlib.resources

    d = importlib.resources.files("bincfi") / "manifests"
    return {f.name.removesuffix(".txt"): f.read_text() for f in d.iterdir() if f.name.endswith(".txt")}


def read_manifest(spec: str | Path) -> list[Path]:
    """A dlopen manifest, from a file or by the name of a built-in one (`perl`, `python3`,
    `binutils`, `gconv`): one module per line, a path or a glob pattern (`**` recurses); `#` starts a
    comment. In a file of your own, a line that matches nothing is an error; in a built-in
    manifest it only means the software is not installed. A built-in name is that manifest even
    where a file has the name: /usr/bin has a `python3` and a `perl` (DEP-13; `./perl` is the file)."""
    if (builtin := builtin_manifests().get(str(spec))) is not None:
        text, strict = builtin, False
    elif Path(spec).is_file():
        text, strict = Path(spec).read_text(), True
    else:
        names = ", ".join(sorted(builtin_manifests()))
        raise ValueError(f"{spec}: no such manifest file or built-in manifest ({names})")
    out: list[Path] = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        matches = sorted(glob.glob(line, recursive=True)) if glob.has_magic(line) else [line]
        if not matches and strict:
            raise ValueError(f"{spec}:{n}: {line}: matches nothing")
        out += [Path(m) for m in matches if Path(m).is_file()]
    return out


def manifest_triggers() -> dict[str, list[str]]:
    """Built-in manifest name -> the module names (globs) that make it apply on its own under
    discovery: its `# applies to:` line (perl's manifest applies when libperl is loaded)."""
    out = {}
    for name, text in builtin_manifests().items():
        for line in text.splitlines():
            if line.startswith("# applies to:"):
                out[name] = line.split(":", 1)[1].split()
    return out


def auto_manifests(names: Iterable[str]) -> dict[str, str]:
    """The built-in manifests that apply to a set of modules (by file name): manifest name ->
    the module that made it apply."""
    import fnmatch

    names = sorted(set(names))
    out = {}
    for manifest, patterns in manifest_triggers().items():
        hit = next((n for n in names if any(fnmatch.fnmatchcase(n, pat) for pat in patterns)), None)
        if hit is not None:
            out[manifest] = hit
    return out


def default_jobs() -> int:
    """Rewrites to run at once: half the cores, at most 8. Memory is `_put_parallel`'s
    business: it starts a rewrite only when its own estimate fits (most modules need under
    128 MB, so a flat share per job left one job on a busy machine)."""
    return max(1, min((os.cpu_count() or 1) // 2, 8))


@dataclass
class PrewarmEntry:
    name: str
    path: Path | None
    status: str  # "rewritten", "cached", "failed", "no build-id", "not found"
    store_path: Path | None = None
    seconds: float = 0.0
    error: str = ""
    found: str = ""  # why discovery took it (DEP-7); empty for what the programs and manifests need
    outdated: str = ""  # why a copy the store had is made again (store.outdated)

    @property
    def ok(self) -> bool:
        return self.status in ("rewritten", "cached", "to rewrite")


def prewarm_modules(
    programs: Iterable[Path],
    manifest: Iterable[Path] = (),
    discover: bool = False,
    found: dict[str, str] | None = None,
    extra: Iterable[tuple[Path, str]] = (),
    skip: Iterable[str] = (),
    display: Progress = SILENT,
    memory: discover_mod.Memory | None = None,
    children: bool = False,
    left_out: dict[str, str] | None = None,
    untraced: dict[str, str] | None = None,
    refused: dict[str, str] | None = None,
) -> list[tuple[str, Path | None]]:
    """The programs, the modules each needs (`ld.so --list`), the manifest's modules and
    theirs: (name, path or None if not found), without repeats. A `#!` script stands for the
    programs it runs (`script_programs`: its interpreter; for `env`, the command).

    With `discover`, also what the set may load with dlopen, by the sources
    in bincfi/discover.py, applied again to what they bring in until nothing new turns up,
    and the built-in manifests whose software is in the set (`auto_manifests`). The programs it
    may start with exec are taken with `children`; otherwise `left_out` is filled with them
    (path -> why), and what only they would bring in stays out (DEP-11). `extra`:
    (path, why) to add the same way (`bincfi prewarm --trace`). `found` is filled with
    realpath (or `?name`) -> why, for each module only discovery brought in (docs/cases.md
    DEP-7). `skip`: globs matched against a module's name, path and realpath: such a module
    is left out, and so is what only it would bring in. `memory`: what discovery read in
    modules before (discover.Memory). `untraced` is filled with realpath -> error for each module
    whose needs the loader could not list; without it, that raises TraceError. `refused`, for
    the shared system store: filled with realpath -> why for each module someone other than root
    can change (system.why_not_shared); it is not even read.

    A needed name that the search path does not resolve is satisfied by a module of the set
    whose soname it is (DEP-4): the loader takes an already loaded object with that soname, so
    a plugin may need its sibling by soname alone (RHEL 8's python3 hawkey/test/_hawkey_test.so
    needs `_hawkey.so`, which `import hawkey` has loaded)."""
    import fnmatch

    out: dict[str, tuple[str, Path | None]] = {}
    why_of: dict[str, str] = {}
    skip = list(skip)

    def skipped(name: str, path: Path | None, key: str) -> bool:
        return any(fnmatch.fnmatchcase(t, pat) for pat in skip for t in (name, str(path), key))

    def refuse(path: Path) -> bool:
        if refused is None:
            return False
        if (key := os.path.realpath(path)) not in out and key not in refused and (why := system.why_not_shared(key)):
            refused[key] = why
        return key in refused

    def add(top: Path, why: str | None = None) -> list[Path]:
        """`top` and what it needs; returns the paths new to the set."""
        new = []
        if top.exists() and refuse(top):
            return new
        if skip and skipped(top.name, top, os.path.realpath(top)):
            return new
        needs = []
        if top.exists():
            try:
                needs = dependencies(top)
            except TraceError as exc:
                if untraced is None:
                    raise
                untraced[os.path.realpath(top)] = str(exc)
        for name, path in [(top.name, top if top.exists() else None), *needs]:
            key = os.path.realpath(path) if path is not None else f"?{name}"
            if key in out or (skip and skipped(name, path, key)) or (path is not None and refuse(path)):
                continue
            out[key] = (name, path)
            if why is not None:
                why_of[key] = why if path is not None and key == os.path.realpath(top) else f"needed by {top.name} ({why})"
            if path is not None:
                new.append(path)
        return new

    programs = [run for p in programs for run in script_programs(p) or [Path(p)]]  # a script: its interpreters (DEP-5)
    named = {os.path.realpath(p) for p in programs if Path(p).exists()}
    for top in [*programs, *manifest]:
        display.finding("Finding libraries", f"{len(out)} found", os.path.basename(top))
        add(Path(top))
    pending = [p for p in (Path(x) for x, _ in extra) if p.exists()]
    for path, why in extra:
        add(Path(path), why)
    memory = memory or discover_mod.Memory()
    programs_left: dict[str, tuple[str, str]] = {}  # that the set may start: realpath -> (path, why)
    if discover:
        disc = discover_mod
        pending += [p for _, p in out.values() if p is not None]
        scanned: set[str] = set()
        applied: set[str] = set()
        while pending:
            while pending and len(out) < disc.MAX_MODULES:
                path = pending.pop()
                real = os.path.realpath(path)
                if real in scanned:
                    continue
                scanned.add(real)
                what = "Finding libraries and programs" if children else "Finding libraries"
                display.finding(what, f"{len(out)} found", f"scanning {os.path.basename(real)}")
                for cand, why in disc.module_candidates(path, real in named, memory):
                    if refuse(cand):
                        continue
                    if not children and (key := os.path.realpath(cand)) not in out and disc.is_program(key):
                        if not (skip and skipped(cand.name, cand, key)):
                            programs_left.setdefault(key, (str(cand), why))
                        continue
                    pending += add(cand, why)
            if len(out) >= disc.MAX_MODULES:
                why_of["?"] = f"discovery stopped at {disc.MAX_MODULES} modules"
                break
            names = [name for name, p in out.values() if p is not None]
            for m, hit in auto_manifests(names).items():
                if m not in applied:
                    applied.add(m)
                    for p in read_manifest(m):
                        pending += add(p, f"manifest {m} ({hit} is loaded)")
    if any(path is None for _, path in out.values()):
        sonames = {memory.facts(os.path.realpath(path)).soname for _, path in out.values() if path is not None}
        out = {k: v for k, v in out.items() if v[1] is not None or v[0] not in sonames}
    if left_out is not None:
        left_out.update(v for k, v in programs_left.items() if k not in out)
    if found is not None:
        found.update((k, w) for k, w in why_of.items() if k in out or k == "?")
    return list(out.values())


def _put(root: Path, path: Path, options: dict) -> tuple[Path | None, float, str]:
    t0 = time.monotonic()
    try:
        return store.put(root, path, **options), time.monotonic() - t0, ""
    except Exception as exc:  # reported per module; one failure must not stop the rest
        return None, time.monotonic() - t0, str(exc) or type(exc).__name__


def code_size(path: Path) -> int:
    """Bytes of code the rewriter reads: what its time and memory grow with. Not the executable
    segment, which may hold the read-only data too (lld: libLLVM, 57 MB of code in 118 MB)."""
    st = os.stat(path)
    return _code_size(str(path), st.st_mtime_ns, st.st_size)


@lru_cache(maxsize=None)
def _code_size(path: str, mtime: int, size: int) -> int:
    return sum(r.size for r in ElfImage.from_path(path).code_ranges)


def rewrite_memory(path: Path) -> int:
    """Estimated peak memory of rewriting `path`: a base, a share per byte of the file and one
    per byte of code (the measurements at REWRITE_BASE, with a margin of 5 to 15%)."""
    try:
        return rewrite_memory_for(path.stat().st_size, code_size(path))
    except Exception:
        return REWRITE_MEMORY


def rewrite_memory_for(file_size: int, code: int) -> int:
    """rewrite_memory from the sizes (bincfid knows a module by a descriptor, not a path)."""
    return REWRITE_BASE + REWRITE_PER_FILE_BYTE * file_size + REWRITE_PER_CODE_BYTE * code


def rewrite_weight(path: Path) -> int:
    """How long rewriting `path` takes, in bytes of code, for the progress bar."""
    try:
        return WEIGHT_BASE + code_size(path)
    except Exception:
        return WEIGHT_BASE


def rewrite_cost(path: Path) -> str:
    """What rewriting a large module takes, or "" for one that is done in a minute or so."""
    try:
        size = code_size(path)
    except Exception:
        return ""
    if size < LARGE_CODE:
        return ""
    minutes = "several minutes" if size >= VERY_LARGE_CODE else "a minute or two"
    return f"about {round(rewrite_memory(path) / 1e9)} GB of memory and {minutes}"


def large_notice(path: Path, name: str = "", found: str = "", once: bool = True) -> str:
    """Said before a large module is rewritten, or "" (DEP-12). `found`: why discovery took it;
    only such a module can be left out, the others are what the program itself needs. `once`:
    the copy goes to the store."""
    if not (cost := rewrite_cost(path)):
        return ""
    name = name or path.name
    kind = "program" if discover_mod.is_program(str(path)) else "library"
    why = f" ({found.split(' (')[0]})" if found else ""
    text = f"Large {kind}: {name}{why} takes {cost}{', once' if once else ''}."
    if found:
        text += f" To leave it out: --exclude '*/{name.split('.so')[0]}*' (programs that load it then fail)"
    return text


def available_memory() -> int:
    try:
        meminfo = Path("/proc/meminfo").read_text()
        return int(re.search(r"^MemAvailable:\s+(\d+) kB", meminfo, re.M).group(1)) << 10
    except (OSError, AttributeError):
        return REWRITE_MEMORY


def resident(pid: int) -> int:
    """The memory process `pid` has now, pages it shares with others included, or 0 if it is gone."""
    try:
        return int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return 0


class PrewarmStopped(KeyboardInterrupt):
    """Ctrl+C while rewriting: `done` of `total` modules are in the store and stay there."""

    def __init__(self, done: int, total: int):
        super().__init__()
        self.done, self.total = done, total


STOP_SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


def _put_child(conn, root: Path, path: Path, options: dict, parent: int) -> None:
    """A rewrite in its own process: the first one the kernel's OOM killer takes (it can be
    redone; the user's other processes cannot), and its memory goes back when it exits. It
    sends ("stage", name, share) while it works and ("done", result) at the end.

    Ctrl+C reaches the whole foreground process group: only the parent acts on it, and stops
    the rewrites with SIGTERM. SIGTERM unwinds as an exception, so that the unfinished file in
    the store and the assembler's directory are removed; so do SIGHUP (the terminal was closed)
    and the parent's death (a parent killed by `timeout` left libLLVM's rewrite running)."""

    def stopped(signum, frame):
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)
        raise SystemExit(1)

    sent = [0.0, ""]

    def stage(name: str, share: float) -> None:
        now = time.monotonic()
        if name != sent[1] or now - sent[0] >= STAGE_EVERY:
            sent[:] = now, name
            conn.send(("stage", name, share))

    try:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, stopped)
        signal.signal(signal.SIGHUP, stopped)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)
        ctypes.CDLL(None).prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
        if os.getppid() != parent:
            raise SystemExit(1)
        try:
            Path("/proc/self/oom_score_adj").write_text("1000")
        except OSError:
            pass
        conn.send(("done", _put(root, path, {**options, "stage": stage})))
        conn.close()
    except BaseException:  # stopped: no result, and no time spent on freeing gigabytes of objects
        os._exit(1)


@dataclass
class _Running:
    process: object
    reader: object
    estimate: int  # peak memory
    inherited: int  # this process's memory at the fork: the child's too, until it writes to it
    group: list[PrewarmEntry]
    started: float
    open: bool = True
    result: tuple[Path | None, float, str] | None = None

    def to_come(self) -> int:
        """The memory it may still take from what is available now. Not `estimate - resident`:
        a new child has all of this process's pages, and those were gone before. (statm's
        "shared" leaves such pages out; smaps_rollup is exact, but walks every page: 13 ms for
        2 GB. A page the child has copied counts as still to come: too much, never too little.)"""
        return max(0, self.estimate - max(0, resident(self.process.pid) - self.inherited))

    def receive(self, stage: Callable[[str, float], None]) -> None:
        """Take what the process has sent."""
        try:
            while self.open and self.reader.poll():
                kind, *rest = self.reader.recv()
                if kind == "done":
                    self.result = rest[0]
                else:
                    stage(*rest)
        except (EOFError, OSError):
            self.open = False


def _put_parallel(
    root: Path,
    work: list[list[PrewarmEntry]],
    options: dict,
    jobs: int,
    finish: Callable[[list[PrewarmEntry], tuple[Path | None, float, str]], None],
    budget: int | None = None,
    display: Progress = SILENT,
) -> None:
    """Rewrite each group's module in a forked process of its own, at most `jobs` at once and
    within a memory budget: a module starts when its estimated peak (rewrite_memory) fits
    beside those running, largest first. One larger than the whole budget runs alone, after all
    the others: they are in the store within a minute or so, and stopping then loses only the
    large one (DEP-12). The budget is REWRITE_BUDGET of the memory available (`budget`: a
    fixed one), read again when a rewrite ends and every TICK, since other programs' use changes
    during a run. A process killed (the OOM killer) fails its module only. Ctrl+C stops them all
    and raises PrewarmStopped."""
    import multiprocessing
    from multiprocessing.connection import wait

    ctx = multiprocessing.get_context("fork")
    whole = budget if budget is not None else available_memory() * REWRITE_BUDGET
    sized = sorted(((rewrite_memory(g[0].path), g) for g in work), key=lambda t: -t[0])
    together = [(estimate, g) for estimate, g in sized if estimate <= whole]  # largest first
    alone = [(estimate, g) for estimate, g in reversed(sized) if estimate > whole]  # largest last
    display.plan([(rewrite_weight(g[0].path), q is alone) for q in (together, alone) for _, g in q])
    running: dict[int, _Running] = {}  # by the process's sentinel
    done = 0

    def room() -> float:
        """The memory for more rewrites beside those running."""
        if budget is not None:
            return budget - sum(r.estimate for r in running.values())
        return available_memory() * REWRITE_BUDGET - sum(r.to_come() for r in running.values())

    def start_what_fits() -> None:
        if not running:  # one runs whatever the memory
            queue = together or alone
            start(*queue.pop(0), by_itself=queue is alone)
        if len(running) >= jobs or not together:
            return
        left = room()  # read once: hundreds may be waiting
        while together and len(running) < jobs:
            i = bisect.bisect_left(together, -left, key=lambda t: -t[0])  # the largest that fits
            if i == len(together):
                return
            left -= together[i][0]
            start(*together.pop(i))

    def start(estimate: int, group: list[PrewarmEntry], by_itself: bool = False) -> None:
        path = group[0].path
        if not display.quiet and (notice := large_notice(path, group[0].name, group[0].found)):
            display.print(notice)
        reader, writer = ctx.Pipe(duplex=False)
        inherited = resident(os.getpid())
        proc = ctx.Process(target=_put_child, args=(writer, root, path, options, os.getpid()), daemon=True)
        signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)  # until the child handles them
        try:
            proc.start()
            running[proc.sentinel] = _Running(proc, reader, estimate, inherited, group, time.monotonic())
        finally:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)
        writer.close()
        display.begin(proc.sentinel, path.name, rewrite_weight(path), by_itself)

    try:
        look = 0.0  # when to look for room again: not at every message
        while together or alone or running:
            if (together or alone) and time.monotonic() >= look:
                start_what_fits()
                look = time.monotonic() + TICK
            ready = wait([*running, *(r.reader for r in running.values() if r.open)], timeout=TICK)
            for sentinel, r in list(running.items()):
                r.receive(lambda name, share: display.stage(sentinel, name, share))
                if sentinel not in ready:
                    continue
                r.process.join()
                r.receive(lambda name, share: None)  # sent between the two looks
                if r.result is None:
                    code = r.process.exitcode
                    why = (f"killed by signal {-code}" + (" (out of memory?)" if code == -9 else "")
                           if code is not None and code < 0 else f"rewrite process exited with status {code}")
                    r.result = None, time.monotonic() - r.started, why
                r.reader.close()
                del running[sentinel]
                look = 0.0
                display.end(sentinel)
                done += r.result[0] is not None
                finish(r.group, r.result)
            display.tick()
    except KeyboardInterrupt:
        raise PrewarmStopped(done, len(work)) from None
    finally:
        _stop([r.process for r in running.values()])


def _stop(processes: list, patience: float = 5.0) -> None:
    """End rewrites: SIGTERM, so that they remove their unfinished files; SIGKILL for one
    that does not end."""
    for p in processes:
        p.terminate()
    end = time.monotonic() + patience
    for p in processes:
        p.join(max(0.0, end - time.monotonic()))
        if p.is_alive():
            p.kill()
            p.join()


def prewarm(
    programs: Iterable[Path],
    root: Path,
    manifest: Iterable[Path] = (),
    jobs: int | None = None,
    force: bool = False,
    progress: Callable[[PrewarmEntry], None] | None = None,
    exclude: Iterable[Path] = (),
    discover: bool = False,
    extra: Iterable[tuple[Path, str]] = (),
    skip: Iterable[str] = (),
    dry_run: bool = False,
    refresh: bool = False,
    display: Progress = SILENT,
    children: bool = False,
    left_out: dict[str, str] | None = None,
    **rewrite_options,
) -> list[PrewarmEntry]:
    """Rewrite into the store every module the programs and the manifest need that it does
    not have yet (all of them with `force`), `jobs` at a time in separate processes, largest
    first, as memory allows, and those too large for it last (`_put_parallel`). Modules with the
    same build-id are rewritten once. `exclude`: files to leave out (a program `bincfi rewrite`
    has just written a copy of). `discover`, `extra`, `skip`, `children` and `left_out`: as in
    `prewarm_modules`; an entry discovery brought in says why in `found`. `dry_run`: decide,
    rewrite nothing (status "to rewrite"). `progress` is called with each entry when it is
    settled; `display` shows what is being done (progress.py). `rewrite_options` go to
    `store.put` (`loader`)."""

    entries: list[PrewarmEntry] = []
    pending: dict[str, list[PrewarmEntry]] = {}
    excluded = {os.path.realpath(p) for p in exclude}
    found: dict[str, str] = {}
    untraced: dict[str, str] = {}
    refused: dict[str, str] | None = {} if system.is_shared(root) else None
    memory = discover_mod.Memory(store.discovery_path(root) if discover else None)
    try:
        with display.ticking():
            modules = prewarm_modules(
                programs, manifest, discover=discover, found=found, extra=extra, skip=skip, display=display, memory=memory,
                children=children, left_out=left_out, untraced=untraced, refused=refused,
            )
    finally:  # stopped half-way too: what was read stays read
        if root.is_dir() or not dry_run:
            memory.save()
    for n, (name, path) in enumerate(modules):
        display.finding("Checking the store", f"{n} of {len(modules)}", name)
        real = os.path.realpath(path) if path is not None else f"?{name}"
        why = found.get(real, "")
        if path is not None and real in excluded:
            continue
        if path is None:
            entries.append(PrewarmEntry(name, None, "not found", found=why))
            continue
        try:
            bid = memory.facts(real).build_id if discover else None  # else, or if it has none: say why
            bid = bid or ElfImage.from_path(path).build_id
        except Exception as exc:
            entries.append(PrewarmEntry(name, path, "failed", error=str(exc), found=why))
            continue
        if not bid:
            entries.append(PrewarmEntry(name, path, "no build-id", found=why))
            continue
        hit = None if force else store.lookup_id(root, bid)
        old = store.outdated(hit, refresh) if hit is not None else ""
        if hit is not None and not old:
            entries.append(PrewarmEntry(name, path, "cached", hit, found=why))
            continue
        entry = PrewarmEntry(name, path, "to rewrite" if dry_run else "rewritten", found=why, outdated=old)
        entries.append(entry)
        pending.setdefault(bid, []).append(entry)
    if "?" in found:  # discovery's limit: reported once, as a module it could not take
        entries.append(PrewarmEntry("(discovery)", None, "not found", error=found["?"], found=found["?"]))
    # What such a module needs may be missing from the store: said, beside its own entry (DEP-13).
    failed = {os.path.realpath(e.path) for e in entries if e.path is not None and e.status == "failed"}
    for real, error in untraced.items():
        if real not in failed:
            entries.append(PrewarmEntry(os.path.basename(real), Path(real), "failed", error=error, found=found.get(real, "")))
    for real, why in (refused or {}).items():
        entries.append(PrewarmEntry(os.path.basename(real), Path(real), "failed", error=f"not for the shared store: {why}"))
    for e in entries:
        if progress and (e.status != "rewritten" or dry_run):
            progress(e)
    if dry_run:
        return entries

    def finish(group: list[PrewarmEntry], result: tuple[Path | None, float, str]) -> None:
        dst, seconds, error = result
        for e in group:
            e.store_path, e.seconds, e.error = dst, seconds, error
            if dst is None:
                e.status = "failed"
            if progress:
                progress(e)

    if pending:
        _put_parallel(root, list(pending.values()), rewrite_options, jobs or default_jobs(), finish, display=display)
    return entries

