# SPDX-License-Identifier: BSD-2-Clause
"""Proactive prewarm: the modules a program may load with dlopen or start with exec that its
dependency list does not name (docs/cases.md DEP-7; docs/usage.md, "What prewarm finds").

A library missing from the store stops its process when it loads (deny) or faults at its first
call (warn), so prewarm errs on the side of rewriting too much: a wrong guess costs rewriting
time, a missed library costs a failure at run time. A missing program costs only its own
protection: started without a store copy it runs as it is, in every mode (docs/syscalls.md
§3). So the programs found are taken only on request (`--children`; docs/cases.md DEP-11).
`deploy.prewarm_modules(discover=True)` applies these sources to every module of the prewarm
set, and to every module they bring in, until nothing new turns up:

- strings in a module's read-only data:
  - a library name (`libthread_db.so.1` in gdb), looked up as dlopen looks it up: the module's
    RUNPATH, its own directory, the system's library directories;
  - a name pattern (`libnss_%s.so%s` in libc), as a glob in the same directories;
  - an absolute path (`/usr/bin/xz` in libapt-pkg, `/usr/bin/../lib/bfd-plugins` in libbfd): an
    ELF program or library, a script (its interpreters), or a plugin directory;
  - a path relative to the module's install prefix (`lib/x86_64-linux-gnu/wireshark/extcap` in
    libwsutil, under /usr);
- for a program prewarm is given: programs next to it that its strings name by a bare word
  ("dumpcap" in tshark), if it can start programs at all (`STARTS`), and its private library directories (RUNPATH entries outside the
  system's), as plugin directories (a library's RUNPATH only resolves the names it holds:
  libLLVM's is LLVM's whole library directory);
- a plugin directory: the ELF programs and libraries in it, one level down; never a directory
  of the system's libraries or programs, or one with thousands of entries;
- built-in manifests whose software is in the set (`deploy.auto_manifests`);
- with `bincfi prewarm --trace`, what a run of a command loaded and started (`trace`).

What is read in each module is remembered in the store (`Memory`), so the next program scans
only the modules that are new to it.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from bincfi.elf import ElfImage
from bincfi.elf.constants import DF_1_PIE

PRINTABLE = bytes(range(0x20, 0x7F))
SO_NAME = re.compile(r"[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.so(?:\.[0-9]+)*")
PATH_CHARS = re.compile(r"[A-Za-z0-9_./+-]+")
PRINTF = re.compile(r"%[-+ #0-9.]*(?:hh|h|ll|l|z)?[sdiux]")
# Allocated sections that hold no strings a program uses as names.
SKIP_SECTIONS = re.compile(
    r"\.(interp|note.*|eh_frame.*|gcc_except_table.*|init_array|fini_array|preinit_array|dynamic|got.*|"
    r"tdata.*|data\.rel\.ro\.local)$"
)
# Directories that are not plugin directories: the system's libraries and programs, and trees
# that are not software. Compared after realpath (merged /usr).
SYSTEM_DIRS = (
    "/", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr", "/usr/bin", "/usr/sbin",
    "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libx32", "/usr/libexec", "/usr/local", "/usr/local/bin",
    "/usr/local/sbin", "/usr/local/lib", "/usr/local/lib64", "/usr/local/libexec", "/usr/share", "/usr/include",
    "/usr/src", "/opt", "/etc", "/var", "/srv", "/mnt", "/media", "/boot", "/snap", "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu", "/usr/local/lib/x86_64-linux-gnu", "/tmp", "/var/tmp", "/home", "/root",
)
NOT_UNDER = ("/usr/lib/debug", "/proc", "/sys", "/dev", "/run")
MAX_DIR = 2000  # a directory with more entries is not a plugin directory
MAX_GLOB = 512  # matches taken from one name pattern
MAX_MODULES = 5000  # the whole discovered set: beyond it, discovery stops (and says so)


@lru_cache(maxsize=1)
def ldconfig_dirs() -> tuple[str, ...]:
    """The directories /etc/ld.so.conf names (with its includes): ld.so.cache's search list."""
    out: list[str] = []

    def read(path: str, depth: int) -> None:
        if depth > 8:
            return
        try:
            text = Path(path).read_text()
        except (OSError, UnicodeDecodeError):
            return
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line.startswith("include"):
                pattern = line[len("include"):].strip()
                if pattern and not pattern.startswith("/"):
                    pattern = os.path.join(os.path.dirname(path), pattern)
                for f in sorted(glob.glob(pattern)) if pattern else ():
                    read(f, depth + 1)
            elif line.startswith("/"):
                out.append(line)

    read("/etc/ld.so.conf", 0)
    return tuple(out)


@lru_cache(maxsize=1)
def library_dirs() -> tuple[str, ...]:
    """Where dlopen looks for a bare name after the caller's RUNPATH: ld.so.cache's directories,
    then the default ones."""
    from bincfi.deploy import LIBRARY_DIRS

    return _unique([*ldconfig_dirs(), *map(str, LIBRARY_DIRS), "/usr/lib", "/lib"])


@lru_cache(maxsize=1)
def system_dirs() -> frozenset[str]:
    return frozenset(os.path.realpath(d) for d in (*SYSTEM_DIRS, *library_dirs()))


@lru_cache(maxsize=1)
def _loaders() -> frozenset[str]:
    from bincfi.deploy import SYSTEM_LOADER

    return frozenset(os.path.realpath(p) for p in (SYSTEM_LOADER, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"))


def _unique(dirs) -> tuple[str, ...]:
    seen: set[str] = set()
    out = []
    for d in dirs:
        r = os.path.realpath(d)
        if r not in seen and os.path.isdir(r):
            seen.add(r)
            out.append(d)
    return tuple(out)


def loadable(path: str) -> bool:
    """An x86-64 ELF program or shared library: not an object file, a core dump, a separate
    debug file or the system's ld.so (the loader, which `bincfi install-loader` makes)."""
    try:
        with open(path, "rb") as f:
            h = f.read(64)
    except OSError:
        return False
    if len(h) < 64 or h[:4] != b"\x7fELF" or h[4] != 2 or h[5] != 1 or path.endswith(".debug"):
        return False
    e_type, e_machine = struct.unpack_from("<HH", h, 16)
    phnum = struct.unpack_from("<H", h, 56)[0]
    return e_type in (2, 3) and e_machine == 62 and phnum > 0 and os.path.realpath(path) not in _loaders()


def plugin_dir(d: str) -> list[str]:
    """The ELF programs and libraries in directory `d`, one level down, if it can be a plugin
    directory: not one of the system's library or program directories (their contents are
    loaded by name, and every program would take them all), nor /tmp or /home, not under /proc,
    /sys, /dev, /run or /usr/lib/debug, and not one with more than `MAX_DIR` entries."""
    real = os.path.realpath(d)
    if real in system_dirs() or any(real == u or real.startswith(u + "/") for u in NOT_UNDER):
        return []
    try:
        names = os.listdir(real)
    except OSError:
        return []
    if len(names) > MAX_DIR:
        return []
    out = []
    for n in sorted(names):
        p = os.path.join(real, n)
        if os.path.isfile(p) and loadable(p):
            out.append(p)
    return out


def strings(image: ElfImage) -> set[str]:
    """The NUL-terminated printable strings in the module's allocated, non-executable data
    sections (or, without section headers, its non-executable segments)."""
    blobs = []
    for s in image.sections:
        if s.allocated and not s.executable and s.type == "SHT_PROGBITS" and not SKIP_SECTIONS.match(s.name):
            blobs.append(image.data[s.offset : s.offset + s.size])
    if not image.sections:
        for seg in image.load_segments:
            if not seg.executable:
                blobs.append(image.data[seg.offset : seg.offset + seg.filesz])
    out: set[str] = set()
    for b in blobs:  # only strings that can name a module: with a slash or ".so" (most are neither)
        for piece in b.split(b"\0"):
            if b"/" in piece or b".so" in piece:
                # A C string: the printable run before its NUL (or before a newline there).
                # Not a regular expression: a search for `[ -~]{4,}$` is quadratic in the length
                # of a run, and Go programs hold megabytes of text without a NUL.
                piece = piece.removesuffix(b"\n")
                tail = piece[len(piece.rstrip(PRINTABLE)) :]
                if len(tail) >= 4:
                    out.add(tail.decode().strip())
    return out


def _expand_runpath(dirs: Iterable[str], origin: str) -> list[str]:
    out = []
    for d in dirs:
        d = d.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
        for lib in ("lib64", "lib/x86_64-linux-gnu"):
            e = d.replace("${LIB}", lib).replace("$LIB", lib)
            if "$" not in e and e.startswith("/"):
                out.append(e)
    return out


def _prefixes(here: str) -> list[str]:
    """Install prefixes a module's relative names may hang from: its directory's ancestors,
    down to the top-level directory (/usr), not / itself."""
    out, d = [], here
    while d not in ("/", ""):
        out.append(d)
        d = os.path.dirname(d)
    return out


def _at(p: str) -> list[str]:
    """What an existing path names: a plugin directory's modules, a module, or a script's
    interpreters."""
    from bincfi.deploy import script_programs

    if any(p == u or p.startswith(u + "/") for u in NOT_UNDER):  # /proc/self/exe names whoever reads it
        return []
    if os.path.isdir(p):
        return plugin_dir(p)
    if os.path.isfile(p):
        if loadable(p):
            return [p]
        if os.access(p, os.X_OK):
            return [str(x) for x in script_programs(p) if loadable(str(x))]
    return []


def resolve(s: str, dirs: tuple[str, ...], prefixes: list[str]) -> list[str]:
    """The modules string `s` of a module names (the module's library search directories
    `dirs`, its install prefixes `prefixes`), or []."""
    if len(s) > 1024:
        return []
    if "%" in s:  # a name pattern: printf conversions become globs
        g = PRINTF.sub("*", s)
        if ".so" not in g or not PATH_CHARS.fullmatch(g.replace("*", "")) or g.count("*") > 3:
            return []
        # It must name something: OpenSSL's "lib%s.so" would take every library there is.
        own = re.sub(r"^lib|\.so[.0-9*]*$|[*.0-9]", "", os.path.basename(g))
        if len(own) < 3:
            return []
        if g.startswith("/"):
            patterns = [g]
        elif "/" in g:
            return []
        else:
            patterns = [os.path.join(d, g) for d in dirs]
        return [p for pat in patterns for p in sorted(glob.glob(pat))[:MAX_GLOB] if os.path.isfile(p) and loadable(p)]
    if not PATH_CHARS.fullmatch(s):
        return []
    if s.startswith("/"):
        return _at(os.path.normpath(s))
    if "/" in s:
        if s.startswith(("./", "../")) or s.endswith("/"):
            return []
        for pre in prefixes:
            p = os.path.normpath(os.path.join(pre, s))
            if os.path.exists(p):
                return _at(p)
        return []
    if SO_NAME.fullmatch(s):
        for d in dirs:
            p = os.path.join(d, s)
            if os.path.isfile(p):
                return [p] if loadable(p) else []
    return []


WORD = re.compile(rb"[a-z][a-z0-9_.+-]{1,40}")  # a program's name, as a string of its own


# Functions that start a program, or a library's equivalent (libpipeline: man; GLib, Qt,
# libuv, APR). A program that imports none of them starts nothing itself, and its strings are
# not program names: ls holds "ex", "su", "sg" and "ln" as LS_COLORS codes.
STARTS = re.compile(
    r"(exec[lv]p?e?|execveat|execvpe|fexecve|posix_spawnp?|system|popen|pipeline_\w+|pipecmd_\w+|"
    r"g_spawn_(?!close_pid|check)\w+|g_subprocess_\w+|g_app_info_launch\w*|_ZN8QProcess\w+|uv_spawn|apr_proc_create)"
)


def starts_programs(image: ElfImage) -> bool:
    """Whether the program can start another itself. A static one imports nothing: it may."""
    symbols = image.dynamic_symbols
    return not symbols or any(not s.defined and STARTS.fullmatch(s.name) for s in symbols)


def is_program(path: str | os.PathLike, image: ElfImage | None = None) -> bool:
    """Whether the file is started with exec rather than loaded with dlopen. In doubt a library,
    which must not be missed: libc.so.6 and libcap.so.2 have an interpreter (they print a
    banner), and libcap's PAM plugin, pam_cap.so, has one and no soname."""
    try:
        image = image or ElfImage.from_path(path)
        if image.elf_type == "ET_EXEC" or image.flags_1 & DF_1_PIE:
            return True
        return image.interp is not None and image.soname is None and ".so" not in os.path.basename(path)
    except Exception:  # not a module we can read
        return False


def words(image: ElfImage) -> set[str]:
    """The strings of a program that could be the bare name of another program."""
    out = set()
    for s in image.sections:
        if s.allocated and not s.executable and s.type == "SHT_PROGBITS" and not SKIP_SECTIONS.match(s.name):
            out.update(p.decode() for p in image.data[s.offset : s.offset + s.size].split(b"\0") if WORD.fullmatch(p))
    return out


# -- what a module's contents say, remembered between runs (docs/cases.md DEP-10) -------------


@dataclass(frozen=True)
class Facts:
    """What discovery reads in a module. It depends on the file's contents only: what the
    names resolve to is looked up on disk in every run, so a plugin installed later is found."""

    strings: tuple[str, ...] = ()  # those that may name a module (`strings`)
    words: tuple[str, ...] = ()  # of a program that can start others: those that may name one (`words`)
    runpath: tuple[str, ...] = ()
    program: bool = False  # `is_program`
    soname: str | None = None
    build_id: str | None = None

    @classmethod
    def read(cls, path: str) -> Facts:
        try:
            image = ElfImage.from_path(path)
            program = is_program(path, image)
            return cls(
                strings=tuple(sorted(strings(image))),
                words=tuple(sorted(words(image))) if program and starts_programs(image) else (),
                runpath=tuple(image.runpath),
                program=program,
                soname=image.soname,
                build_id=image.build_id,
            )
        except Exception:  # not a module we can read: nothing found in it
            return cls()


class Memory:
    """The facts of every module scanned so far, in one file of the store: reading them takes
    most of discovery's time, and one program's set is mostly the next one's (`ls` and `as`
    share 765 of 783 modules).

    An entry is good for the file it was read from: same path, inode, size, modification and
    change time (an upgrade is a new inode; package managers set the modification time, never
    the change time). The file is a cache: one that is missing, damaged or of another version is
    ignored and made again. `path` None: remember within this process only."""

    VERSION = 2  # of the facts and the way they are read (`strings`, `words`): bump when either changes

    def __init__(self, path: Path | None = None):
        self.path = path
        self.scanned = 0  # modules read in this process
        self._entries: dict[str, list] = self._load()
        self._new = False

    def _load(self) -> dict[str, list]:
        try:
            data = json.loads(self.path.read_text()) if self.path is not None else {}
            known = data["modules"] if data and data["version"] == self.VERSION else {}
            return known if isinstance(known, dict) else {}
        except (OSError, ValueError, KeyError, TypeError):
            return {}

    @staticmethod
    def _identity(real: str) -> list[int]:
        st = os.stat(real)
        return [st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]

    def facts(self, real: str) -> Facts:
        """The facts of the module at the real path `real`."""
        try:
            identity = self._identity(real)
        except OSError:
            return Facts()
        try:
            known, strs, wrds, runpath, *rest = self._entries[real]
            if known == identity:
                return Facts(tuple(strs), tuple(wrds), tuple(runpath), *rest)
        except (KeyError, ValueError, TypeError):  # unknown, or not an entry
            pass
        f = Facts.read(real)
        self.scanned += 1
        self._entries[real] = [identity, f.strings, f.words, f.runpath, f.program, f.soname, f.build_id]
        self._new = True
        return f

    def save(self) -> None:
        """Write what is new, with what other runs have written meanwhile, without entries of
        files that are gone. A store that cannot be written only costs the next run its time."""
        if self.path is None or not self._new:
            return
        from bincfi.store import atomic

        merged = {k: v for k, v in {**self._load(), **self._entries}.items() if os.path.exists(k)}
        text = json.dumps({"version": self.VERSION, "modules": merged}, separators=(",", ":"))
        try:
            atomic(self.path, lambda tmp: Path(tmp).write_text(text), mode=0o644)
            self._new = False
        except OSError:
            pass


def siblings(names: Iterable[str], here: str) -> list[tuple[str, str]]:
    """Programs in the program's own directory that its strings name by a bare word ("dumpcap"
    in tshark, which runs it from there; "git-upload-pack" in git): (path, word). Taken for
    the programs prewarm is given only, since every program's strings name a few others by
    chance, and following them on would take most of /usr/bin."""
    paths = [(os.path.join(here, word), word) for word in names]
    return sorted((p, word) for p, word in paths if os.path.isfile(p) and loadable(p))


def module_candidates(path: str | os.PathLike, named: bool = False, memory: Memory | None = None) -> list[tuple[Path, str]]:
    """What one module may load or start, by its strings (and, for a program prewarm was
    given, `named`, its private library directories and the programs next to it it names:
    `siblings`): (path, why), without the module itself."""
    real, shown = os.path.realpath(path), os.path.basename(path)
    facts = (memory or Memory()).facts(real)
    here = os.path.dirname(real)
    private = [d for d in _expand_runpath(facts.runpath, here) if os.path.isdir(d)]
    dirs = _unique([*private, here, *library_dirs()])
    prefixes = _prefixes(here)
    out: dict[str, tuple[str, str]] = {}

    def add(paths: list[str], why: str) -> None:
        for p in paths:
            out.setdefault(os.path.realpath(p), (p, why))

    for s in facts.strings:
        add(resolve(s, dirs, prefixes), f'"{s}" in {shown}')
    if named:  # a program's private library directory holds its plugins; a library's (libLLVM's
        # $ORIGIN/../lib, holding libclang-cpp) is only where it finds the libraries it names
        for d in private:
            add(plugin_dir(d), f"RUNPATH {d} of {shown}")
        for p, word in siblings(facts.words, here):
            add([p], f'"{word}" in {shown}, next to it')
    out.pop(real, None)
    return [(Path(p), why) for p, why in out.values()]


# -- tracing a run (bincfi prewarm --trace) --------------------------------------------------

AUDIT_C = r"""
/* SPDX-License-Identifier: BSD-2-Clause */
/* bincfi prewarm --trace: an LD_AUDIT library that appends the path of every object a process
   loads (its program, through /proc/self/exe) to $BINCFI_TRACE_LOG, one per line. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void note(const char *path) {
    const char *log = getenv("BINCFI_TRACE_LOG");
    size_t n = strlen(path);
    char buf[4098];
    if (!log || !*log || n == 0 || n > 4096) return;
    int fd = open(log, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    memcpy(buf, path, n);
    buf[n] = '\n';
    if (write(fd, buf, n + 1) < 0) { /* nothing to do */ }
    close(fd);
}

unsigned int la_version(unsigned int version) { (void)version; return LAV_CURRENT; }

unsigned int la_objopen(struct link_map *map, Lmid_t lmid, uintptr_t *cookie) {
    (void)lmid; (void)cookie;
    if (map->l_name && map->l_name[0] == '/') {
        note(map->l_name);
    } else if (!map->l_name || !map->l_name[0]) {
        char exe[4097];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
        if (n > 0) { exe[n] = 0; note(exe); }
    }
    return 0;
}
"""


def _audit_library() -> str:
    """The tracing library, compiled once per source into the user's cache."""
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "bincfi" / "trace"
    lib = base / f"audit-{hashlib.sha256(AUDIT_C.encode()).hexdigest()[:16]}.so"
    if not lib.exists():
        base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base) as d:
            src, out = Path(d) / "audit.c", Path(d) / "audit.so"
            src.write_text(AUDIT_C)
            r = subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", out, src], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"compiling the tracing library failed: {r.stderr.strip()}")
            os.replace(out, lib)
    return str(lib)


def trace(argv: list[str], timeout: float | None = None) -> tuple[int, list[Path]]:
    """Run `argv` unprotected, its processes recording every program and library they load
    (LD_AUDIT; children inherit it, set-id programs ignore it, static ones load nothing):
    (its exit status, the modules seen, in order, without repeats)."""
    lib = _audit_library()
    with tempfile.TemporaryDirectory(prefix="bincfi-trace-") as d:
        log = os.path.join(d, "log")
        env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
        env["LD_AUDIT"] = lib + (":" + os.environ["LD_AUDIT"] if os.environ.get("LD_AUDIT") else "")
        env["BINCFI_TRACE_LOG"] = log
        rc = subprocess.run(argv, env=env, timeout=timeout, check=False).returncode
        try:
            lines = Path(log).read_text(errors="surrogateescape").splitlines()
        except OSError:
            lines = []
    seen: dict[str, Path] = {}
    for line in lines:
        r = os.path.realpath(line)
        if r not in seen and r != os.path.realpath(lib) and loadable(line):
            seen[r] = Path(line)
    return rc, list(seen.values())
