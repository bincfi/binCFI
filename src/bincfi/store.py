# SPDX-License-Identifier: BSD-2-Clause
"""The store of rewritten modules (docs/design.md, "Deployment").

Layout, shared with the instrumented ld.so (runtime/ldso/rt.c, swap_in):

    <root>/f<FORMAT>/<first two hex digits of the build-id>/<remaining hex digits>
    <root>/overrides/<build-id>
    <root>/jit/<the program's absolute path, symbolic links resolved>   (jit/optin.py)
    <root>/discovery.json   (what prewarm read in each module: a cache, discover.Memory)
    <root>/meta/<build-id>.json   (what `put` knew of the original and the copy: META_DIR)
    <root>/failed/<build-id>      (bincfid's failure cache: FAILED_DIR)
    <root>/tmp/lock/<build-id>    (held by whoever is rewriting the module: module_lock)
    <root>/tmp/service.lock       (held by a running bincfid: service_running)
    <root>/bincfid.log            (bincfid's log, JSON lines)

FORMAT is the binCFI header format the loader understands (abi.FORMAT; FORMAT_DIR names its
directory, rt.c gets the number as a -D flag: never write it as a literal). Which copies of that
format a loader runs is the interface vector's business (docs/abi.md). The loader looks a
module up by the build-id of the file it opened and uses the store copy only if it is a regular
file owned by the user (or root), not writable by group or others, and carries the same
build-id in its binCFI header. Everything else here is keyed by build-id alone, so a new format
leaves it valid: meta says which format a copy had.

Every writer goes through `put` (prewarm, `store put`, bincfid): it holds the module's lock
while it rewrites, so two writers never rewrite one module at once, and it verifies the copy
before renaming it into place (`verify_copy`). A lost race (a lock file removed by `gc`) costs
duplicate work, never a partial or wrong file.

An overrides file lists indirect jumps of one original (by build-id and original address)
that must check both tables whatever the analysis labelled them, one per line:
`0x<site> <reason>`. It is the record of those decisions: `put` applies it whenever it
rewrites the module, and `relax` patches the store copy that exists. The loader never reads
it.

A jit record opts one program in to JIT engines (`bincfi jit enable`): jit/optin.py, which
`put` asks for the program copy's opt-in word.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from bincfi import abi, system
from bincfi.elf import ElfImage

FORMAT_DIR = f"f{abi.FORMAT}"  # copies of another header format are never looked up (abi.py)
OVERRIDES_DIR = "overrides"
DISCOVERY = "discovery.json"
META_DIR = "meta"
FAILED_DIR = "failed"
TMP_DIR = "tmp"
LOCK_DIR = "tmp/lock"
SERVICE_LOCK = "tmp/service.lock"
LOG = "bincfid.log"


def default_root() -> Path:
    """The store root, chosen the way the loader chooses it (the system store: its shared tree)."""
    if os.environ.get("BINCFI_STORE"):
        return system.resolve(os.environ["BINCFI_STORE"])
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg and xdg.startswith("/"):
        return Path(xdg) / "bincfi" / "store"
    return Path.home() / ".cache" / "bincfi" / "store"


def path_for(root: str | os.PathLike, build_id: str) -> Path:
    if len(build_id) < 4 or any(c not in "0123456789abcdef" for c in build_id):
        raise ValueError(f"not a build-id: {build_id!r}")
    return Path(root) / FORMAT_DIR / build_id[:2] / build_id[2:]


def discovery_path(root: str | os.PathLike) -> Path:
    return Path(root) / DISCOVERY


def lookup(root: str | os.PathLike, original: str | os.PathLike) -> Path | None:
    """The store copy of `original`, if there is one."""
    bid = ElfImage.from_path(original).build_id
    return lookup_id(root, bid) if bid else None


def lookup_id(root: str | os.PathLike, build_id: str) -> Path | None:
    """The store copy of the module with this build-id, if there is one."""
    p = path_for(root, build_id)
    return p if p.is_file() else None


def build_id_of(original: str | os.PathLike) -> str:
    bid = ElfImage.from_path(original).build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    return bid


def atomic(dst: Path, produce, mode: int = 0o755, check=None, sync: bool = False) -> None:
    """Write `dst` through a temporary file in its directory: `produce(tmp_path)` fills it,
    `check(tmp_path)` may refuse it (raise), then it is renamed over `dst`. Readers see the old
    file or the new one, never a partial one, and a process that has the old file mapped keeps
    it. `sync`: the file and the rename reach the disk before this returns (a copy: a crash
    must not leave an empty file where the loader looks)."""
    dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.name}.", dir=dst.parent)  # gc finds the module by this name
    os.close(fd)
    try:
        produce(tmp)
        os.chmod(tmp, mode)
        if check is not None:
            check(tmp)
        if sync:
            _fsync(tmp)
        os.replace(tmp, dst)
        if sync:
            _fsync(dst.parent)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _fsync(path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_fd(fd: int) -> bytes:
    """Every byte at `fd`, from its current offset: `store.put` reads the shared-store file it
    validated on this same descriptor, never by a name it would resolve a second time (LDR-31)."""
    parts = []
    while chunk := os.read(fd, 1 << 20):
        parts.append(chunk)
    return b"".join(parts)


def put(
    root: str | os.PathLike,
    original: str | os.PathLike,
    loader: str | os.PathLike | None = None,
    data: bytes | None = None,
    mode: int | None = None,
    locked: bool = False,
    **rewrite_options,
) -> Path:
    """Rewrite `original` into the store (atomically) and return the store path. The
    store's overrides for it are applied.

    The copy of a dynamically linked executable gets the binCFI loader (`loader`, default
    the system-wide path) as its interpreter, like `bincfi rewrite` output, so it also runs
    on its own. Under `bincfi run` the loader is already running: ld.so only records the
    name as its own.

    `data`: the original's bytes, already read (bincfid reads them through the descriptor of
    the requesting process: docs/design.md, M6, "no snapshot"); `original` is then only its
    name. Every use of the original (build-id, interpreter, the rewrite, meta) reads these
    same bytes.

    The module's lock is held from before the rewrite to the rename (`module_lock`; `locked`:
    the caller holds it already, as a bincfid job does from its start). A copy another writer
    published while this one waited for the lock is taken as it is if it is current. The new
    copy is verified before it is renamed into place (`verify_copy`), and `meta` records it."""
    from bincfi.jit import optin

    t0 = time.monotonic()
    if system.is_shared(root):  # a copy every user runs: only of a file nobody but root can change
        if data is not None:
            raise ValueError("the shared system store takes files, not bytes")
        fd = system.open_shareable(original)  # the check and the read are one open (LDR-31)
        try:
            st = os.fstat(fd)
            if mode is None:
                mode = st.st_mode
            data = _read_fd(fd)
        finally:
            os.close(fd)
    if data is None:
        data = Path(original).read_bytes()
        if mode is None:
            mode = Path(original).stat().st_mode
    image = ElfImage(data, original)
    bid = image.build_id
    if not bid:
        raise ValueError(f"{original}: no build-id; the loader cannot find it in the store")
    dst = path_for(root, bid)
    before = _identity(dst)
    with module_lock(root, bid) if not locked else _held():
        after = _identity(dst)
        if after is not None and after != before and not outdated(dst):
            record_meta(root, bid, original, data)  # another writer made it meanwhile
            return dst
        relaxed = set(rewrite_options.pop("relax", ())) | set(read_overrides(root, bid))
        word = optin.word(root, bid)

        def produce(tmp):
            write_copy(tmp, original, data, mode, relaxed, word, loader, image=image, **rewrite_options)

        atomic(dst, produce, check=lambda tmp: verify_copy(tmp, bid), sync=True)
        forget_failure(root, bid)
        record_meta(root, bid, original, data, copy=dst, seconds=time.monotonic() - t0)
    return dst


def write_copy(out, original, data: bytes, mode: int, relax: set[int], word: int, loader=None, image=None,
               **rewrite_options) -> None:
    """Rewrite `data`, the bytes of `original`, into the file `out`: what `put` publishes, with
    the store's overrides (`relax`) and the program's JIT opt-in (`word`) applied. It touches no
    store: the system bincfid runs it as the requesting user (daemon/system.py)."""
    from bincfi.deploy import LOADER, interpreter_for
    from bincfi.jit import optin
    from bincfi.rewrite.rewriter import rewrite

    interp = interpreter_for(image or ElfImage(data, original), loader if loader is not None else LOADER)
    rewrite(original, out, relax=relax, interp=interp, data=data, mode=mode, **rewrite_options)
    if word:  # the program's JIT opt-in (jit/optin.py)
        with open(out, "r+b") as f:
            text = bytearray(f.read())
            f.seek(0)
            f.write(optin.with_word(text, word, str(original)))


def _identity(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_dev, st.st_ino, st.st_mtime_ns


class CopyError(ValueError):
    """A file that is not a copy the loader would run for this build-id."""


def verify_copy(copy: str | os.PathLike, build_id: str) -> None:
    """Raise CopyError unless `copy` is a rewritten module this binCFI's loader runs as the
    copy of `build_id`: a binCFI header of this format, the original's build-id in it, and an
    interface vector the loader serves (rt.c `read_elf`, `store_open`)."""
    from bincfi.elf import UnsupportedBinary
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    try:
        m = RewrittenModule.from_path(copy)
    except (OSError, ValueError, SiteError, UnsupportedBinary) as exc:
        raise CopyError(f"{copy}: not a rewritten module ({exc})") from None
    if why := abi.refusal(m.abi, m.format):
        raise CopyError(f"{copy}: {why}")
    if m.build_id != build_id:
        raise CopyError(f"{copy}: build-id {m.build_id or 'none'}, expected {build_id}")


# -- the module lock and the service's -------------------------------------------------------


def lock_path(root: str | os.PathLike, build_id: str) -> Path:
    path_for(root, build_id)  # validates the build-id
    return Path(root) / LOCK_DIR / build_id


@contextmanager
def _held():
    yield True


@contextmanager
def module_lock(root: str | os.PathLike, build_id: str, wait: bool = True, waiting=None):
    """Hold the lock of one module while rewriting it: `flock` on `tmp/lock/<build-id>`, which
    the loader also tests (a job of bincfid still working: runtime/ldso/waitc.c). Yields
    whether it is held (always with `wait`). `waiting()` is called once if another process
    holds it and this one waits."""
    p = lock_path(root, build_id)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o644)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = True
        except BlockingIOError:
            held = False
            if wait:
                if waiting is not None:
                    waiting()
                fcntl.flock(fd, fcntl.LOCK_EX)
                held = True
        yield held
    finally:
        os.close(fd)


def take_module_lock(root: str | os.PathLike, build_id: str) -> int | None:
    """The module's lock taken without waiting, as a descriptor that holds it, or None if
    another process holds it (or the lock file cannot be made). bincfid takes it before it forks
    a job, and the job inherits it: a flock belongs to the open file, so it is held without a
    gap from before the job exists to its end, whenever the service dies."""
    try:
        p = lock_path(root, build_id)
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o644)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        return None


def locked(path: Path) -> bool:
    """Whether some process holds the lock file `path`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def service_running(root: str | os.PathLike) -> bool:
    """Whether a bincfid serves this store (it holds `tmp/service.lock` while it runs)."""
    return locked(Path(root) / SERVICE_LOCK)


# -- meta: what `put` knew of the original and the copy ----------------------------------------


def meta_path(root: str | os.PathLike, build_id: str) -> Path:
    path_for(root, build_id)
    return Path(root) / META_DIR / f"{build_id}.json"


def read_meta(root: str | os.PathLike, build_id: str) -> dict:
    try:
        meta = json.loads(meta_path(root, build_id).read_text())
        return meta if isinstance(meta, dict) else {}
    except (OSError, ValueError):
        return {}


def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def record_meta(
    root: str | os.PathLike, build_id: str, original, data: bytes, copy: Path | None = None, seconds: float | None = None
) -> None:
    """Add `original` (a path) to the module's meta, and the copy's facts when it was just made:
    `store ls` shows them, `store verify` checks the copy's sha256 and `store refresh` finds
    upgraded originals by these paths. Best effort: meta is never needed to run a copy."""
    meta = read_meta(root, build_id)
    paths = [p for p in meta.get("paths", []) if isinstance(p, str)]
    name = os.path.abspath(os.fspath(original))
    if name not in paths:
        paths.append(name)
    meta.update(build_id=build_id, paths=paths, sha256=hashlib.sha256(data).hexdigest(), size=len(data))
    if copy is not None:
        meta["copy"] = {
            "format": abi.FORMAT,
            "made_by": abi.made_by(),
            "sha256": sha256_file(copy),
            "time": int(time.time()),
            "seconds": round(seconds, 2) if seconds is not None else None,
        }
    text = json.dumps(meta, indent=1) + "\n"
    try:
        atomic(meta_path(root, build_id), lambda tmp: Path(tmp).write_text(text), mode=0o644)
    except OSError:
        pass


# -- bincfid's failure cache ---------------------------------------------------------------------


def failure_path(root: str | os.PathLike, build_id: str) -> Path:
    path_for(root, build_id)
    return Path(root) / FAILED_DIR / build_id


def record_failure(root: str | os.PathLike, build_id: str, reason: str, original: str = "", sha256: str = "") -> None:
    """Remember that this binCFI cannot rewrite the module: bincfid answers the next request
    at once. Only a rewrite error belongs here, never a killed or timed-out job."""
    text = json.dumps({"made_by": abi.made_by(), "reason": reason, "path": original, "sha256": sha256,
                       "time": int(time.time())}) + "\n"
    atomic(failure_path(root, build_id), lambda tmp: Path(tmp).write_text(text), mode=0o644)


def failure(root: str | os.PathLike, build_id: str) -> str | None:
    """Why this binCFI could not rewrite the module, or None: an entry another binCFI wrote is
    ignored (it may be fixed now)."""
    try:
        entry = json.loads(failure_path(root, build_id).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(entry, dict) or entry.get("made_by") != abi.made_by():
        return None
    return str(entry.get("reason") or "rewrite failed")


def forget_failure(root: str | os.PathLike, build_id: str) -> None:
    failure_path(root, build_id).unlink(missing_ok=True)


def forget(root: str | os.PathLike, build_id: str) -> list[Path]:
    """Remove the module's copy, its meta and its failure entry; the paths removed."""
    gone = []
    for p in (path_for(root, build_id), meta_path(root, build_id), failure_path(root, build_id)):
        try:
            p.unlink()
            gone.append(p)
        except FileNotFoundError:
            pass
    return gone


def outdated(copy: str | os.PathLike, refresh: bool = False) -> str:
    """Why the store copy `copy` should be made again, or "" if it is current: an interface
    it uses is not at this binCFI's version (abi.py; the loader may still run it), or, with
    `refresh`, another binCFI made it (fixes reach a copy only when it is made again)."""
    from bincfi.elf import UnsupportedBinary
    from bincfi.rewrite.sites import RewrittenModule, SiteError

    try:
        m = RewrittenModule.from_path(copy)
    except (OSError, ValueError, SiteError, UnsupportedBinary) as exc:
        return f"unreadable ({exc})"
    old = abi.outdated(m.abi, m.format)
    if old:
        return "interfaces " + ", ".join(old)
    if refresh and m.made != abi.made_by():
        return f"made by {m.made or 'another binCFI'}"
    return ""


# -- overrides ---------------------------------------------------------------------------


def overrides_path(root: str | os.PathLike, build_id: str) -> Path:
    path_for(root, build_id)  # validates the build-id
    return Path(root) / OVERRIDES_DIR / build_id


def read_overrides(root: str | os.PathLike, build_id: str) -> dict[int, str]:
    """Relaxed sites of one original: original address -> reason."""
    p = overrides_path(root, build_id)
    if not p.is_file():
        return {}
    out = {}
    for n, line in enumerate(p.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        site, _, reason = line.partition(" ")
        try:
            out[int(site, 16)] = reason.strip()
        except ValueError:
            raise ValueError(f"{p}:{n}: expected `0x<site> <reason>`, got {line!r}") from None
    return out


def write_overrides(root: str | os.PathLike, build_id: str, entries: dict[int, str]) -> Path:
    p = overrides_path(root, build_id)
    if not entries:
        p.unlink(missing_ok=True)
        return p
    text = "".join(f"{site:#x} {reason}".rstrip() + "\n" for site, reason in sorted(entries.items()))
    atomic(p, lambda tmp: Path(tmp).write_text(text), mode=0o644)
    return p


def relax(root: str | os.PathLike, build_id: str) -> Path | None:
    """Make the store copy of `build_id` (if there is one) match its overrides file, by
    retargeting site calls (rewrite/sites.py) in a new file renamed over the old one.
    Returns the store path, or None if there is no store copy."""
    from bincfi.rewrite.sites import RewrittenModule

    dst = path_for(root, build_id)
    with module_lock(root, build_id):  # a writer of the copy, as `put` (bincfid, prewarm)
        if not dst.is_file():
            return None
        module = RewrittenModule.from_path(dst)
        data = module.with_relaxed(set(read_overrides(root, build_id)))
        atomic(dst, lambda tmp: Path(tmp).write_bytes(data))
    return dst


# -- listing and cleaning ----------------------------------------------------------------------


def copies(root: str | os.PathLike):
    """(build-id, path) of every copy of this format in the store."""
    base = Path(root) / FORMAT_DIR
    if not base.is_dir():
        return
    for sub in sorted(base.iterdir()):
        if len(sub.name) != 2 or not sub.is_dir():
            continue
        for f in sorted(sub.iterdir()):
            if not f.name.startswith(".") and f.is_file():
                yield sub.name + f.name, f


def read_build_id(path: str | os.PathLike) -> str | None:
    """The GNU build-id of an ELF file, from its program headers' notes, or None; cheap (a few
    reads), for scanning many files (`gc`, `refresh`)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return elf_facts(fd)[0]
    except OSError:
        return None
    finally:
        os.close(fd)


def elf_facts(fd: int) -> tuple[str | None, int]:
    """(build-id or None, bytes of code) of the x86-64 ELF file open at `fd`, by `pread` only
    (the descriptor bincfid receives shares its offset with the requesting ld.so). Code: the
    executable sections, else the executable segments, as ElfImage.code_ranges (what the
    rewriter's time and memory grow with: deploy.rewrite_memory_for). (None, 0) for a file
    that is not a 64-bit little-endian ELF."""
    return _elf_facts(lambda n, off: os.pread(fd, n, off))


def elf_facts_of(data: bytes) -> tuple[str | None, int]:
    """elf_facts of a file's bytes."""
    return _elf_facts(lambda n, off: data[off : off + n])


def _elf_facts(pread) -> tuple[str | None, int]:
    import struct

    eh = pread(64, 0)
    if len(eh) < 64 or eh[:4] != b"\x7fELF" or eh[4] != 2 or eh[5] != 1:
        return None, 0
    phoff, shoff = struct.unpack_from("<QQ", eh, 32)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", eh, 54)
    bid, code = None, 0
    ph = pread(56 * phnum, phoff) if phentsize == 56 and 0 < phnum <= 64 else b""
    for i in range(len(ph) // 56):
        ptype, flags, off, _, _, filesz = struct.unpack_from("<IIQQQQ", ph, i * 56)
        if ptype == 1 and flags & 1:  # PT_LOAD, PF_X
            code += filesz
        if ptype != 4 or filesz > 4096 or bid is not None:  # PT_NOTE
            continue
        notes = pread(filesz, off)
        q = 0
        while q + 12 <= len(notes):
            namesz, descsz, ntype = struct.unpack_from("<III", notes, q)
            name = q + 12
            desc = name + ((namesz + 3) & ~3)
            if desc + descsz > len(notes):
                break
            if ntype == 3 and notes[name : name + namesz] == b"GNU\0":
                bid = notes[desc : desc + descsz].hex()
                break
            q = desc + ((descsz + 3) & ~3)
    if shentsize == 64 and 0 < shnum <= 1 << 16 and shoff:
        sh = pread(64 * shnum, shoff)
        secs = 0
        for i in range(len(sh) // 64):
            _, stype, sflags, _, _, size = struct.unpack_from("<IIQQQQ", sh, i * 64)
            if stype != 8 and sflags & 0x6 == 0x6:  # not NOBITS; SHF_ALLOC | SHF_EXECINSTR
                secs += size
        if secs:
            code = secs
    return bid, code


def gc(root: str | os.PathLike, dry_run: bool = False, progress=None) -> list[tuple[Path, str]]:
    """What `bincfi store gc` removes, with why; removed unless `dry_run`. Only while no bincfid
    serves the store (the caller checks `service_running`). Removed:
      - directories of other header formats (no loader of this binCFI reads them);
      - a copy whose originals are all gone: meta lists its paths, and none of them has its
        build-id any more (a copy without meta is kept: nothing says where it came from);
      - meta of a module whose copy and originals are gone;
      - failure entries another binCFI wrote;
      - temporary files and lock files no process holds."""
    import shutil

    root = Path(root)
    out: list[tuple[Path, str]] = []
    tell = progress or (lambda what, count, now="": None)

    def drop(p: Path, why: str) -> None:
        out.append((p, why))
        if dry_run:
            return
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)

    for d in sorted(root.glob("f[0-9]*")):
        if d.is_dir() and d.name != FORMAT_DIR and d.name[1:].isdigit():
            drop(d, f"header format {d.name[1:]}, this binCFI reads {abi.FORMAT}")
    holds = {}

    def original_present(bid: str, meta: dict) -> bool:
        for p in meta.get("paths", []):
            if p not in holds:
                holds[p] = read_build_id(p)
            if holds[p] == bid:
                return True
        return False

    listed = list(copies(root))
    for n, (bid, copy) in enumerate(listed, 1):
        tell("checking copies", f"{n}/{len(listed)}", copy.name[:12])
        meta = read_meta(root, bid)
        if meta.get("paths") and not original_present(bid, meta) and not locked(lock_path(root, bid)):
            drop(copy, "its originals are gone: " + ", ".join(meta["paths"]))
            drop(meta_path(root, bid), "meta of a removed copy")
    for m in sorted((root / META_DIR).glob("*.json")) if (root / META_DIR).is_dir() else []:
        bid = m.name[: -len(".json")]
        try:
            copy = path_for(root, bid)
        except ValueError:
            drop(m, "not a build-id")
            continue
        if any(p == m for p, _ in out) or copy.exists():
            continue
        if not original_present(bid, read_meta(root, bid)):
            drop(m, "its copy and its originals are gone")
    for f in sorted((root / FAILED_DIR).iterdir()) if (root / FAILED_DIR).is_dir() else []:
        if failure(root, f.name) is None:
            drop(f, "written by another binCFI")
    for t in abandoned(root):
        drop(t, "an unfinished copy no process is writing")
    for lk in sorted((root / LOCK_DIR).iterdir()) if (root / LOCK_DIR).is_dir() else []:
        if not locked(lk):
            drop(lk, "a lock file no process holds")
    return out


def abandoned(root: str | os.PathLike) -> list[Path]:
    """Temporary files of copies whose writer is gone: its module's lock is free (every writer
    of a copy holds it from before its temporary file exists until the rename). bincfid removes
    these when it starts; lock files stay (one a process has opened but not yet locked would
    then be another file than the one the next writer locks)."""
    root = Path(root)
    base = root / FORMAT_DIR
    out = []
    for t in sorted(base.glob("*/.*")) if base.is_dir() else []:
        bid = t.parent.name + t.name[1:].split(".", 1)[0]
        try:
            held = locked(lock_path(root, bid))
        except ValueError:
            held = False
        if not held:
            out.append(t)
    return out


def refresh_candidates(root: str | os.PathLike, progress=None) -> list[tuple[str, str, str]]:
    """What `bincfi store refresh` remakes: (path, old build-id, new build-id) for each path
    meta recorded whose file now has another build-id (an upgrade replaced it) of which the
    store has no current copy and no failure entry. Each new build-id once."""
    root = Path(root)
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    metas = sorted((root / META_DIR).glob("*.json")) if (root / META_DIR).is_dir() else []
    tell = progress or (lambda what, count, now="": None)
    for n, m in enumerate(metas, 1):
        old = m.name[: -len(".json")]
        for path in read_meta(root, old).get("paths", []):
            tell("checking recorded originals", f"{n}/{len(metas)}", os.path.basename(path))
            new = read_build_id(path)
            if not new or new == old or new in seen:
                continue
            seen.add(new)
            copy = lookup_id(root, new)
            if (copy is None or outdated(copy)) and failure(root, new) is None:
                out.append((path, old, new))
    return out
