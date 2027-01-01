# SPDX-License-Identifier: BSD-2-Clause
"""The system store: one root-owned store for every user (docs/design.md, "The system service").

    /var/lib/bincfi/store/root/     the shared tree: what the admin prewarmed. Everyone reads it.
    /var/lib/bincfi/store/uid/N/    what bincfid made at run time for uid N. Only N reads it.
    /var/lib/bincfi/jobs/           scratch of running rewrites
    /run/bincfi/bincfid.sock        root's bincfid

Each tree is a store of its own, with store.py's layout, so store.py's functions take a tree as
their `root`. The loader searches the shared tree, then its own uid's (rt.c store_open).

Copies are found by build-id, which is only bytes in a file: anyone can make a library that
carries glibc's. So a copy may be shared only if nobody but root could have made its original:
  - every writer of the shared tree goes through store.put, which refuses an original that
    someone else can change (`why_not_shared`);
  - bincfid never writes the shared tree, not even for root (user decision, 2026-12-31): a root
    server may load a plugin from a directory someone else can write, and bincfid would be its
    confused deputy. Root's run-time copies go to uid/0.
"""

from __future__ import annotations

import errno
import os
import pwd
import shutil
import stat
import struct
from pathlib import Path

NAME = "system"  # BINCFI_STORE=system, --store system
BASE = Path("/var/lib/bincfi")
STORE = BASE / "store"
SHARED = STORE / "root"
USERS = STORE / "uid"
JOBS = BASE / "jobs"
SOCKET = "/run/bincfi/bincfid.sock"
ACCOUNT = "bincfi"  # rewrites what root's processes ask for (daemon/system.py)
OWNER = "owner"  # in a uid's tree: the user's name when it was made

# uids that do not name one user for good: systemd gives those of DynamicUser= to one service
# after another, and 65534 stands for every process of a user namespace that has no uid here.
DYNAMIC_UIDS = range(61184, 65520)
OVERFLOW_UID = 65534

ACL_XATTR = "system.posix_acl_access"
_ACL_USER_OBJ, _ACL_USER, _ACL_GROUP_OBJ, _ACL_MASK, _ACL_OTHER = 1, 2, 4, 16, 32
_ACL_NO_ID = 0xFFFFFFFF


class SystemStoreError(ValueError):
    pass


def cflags() -> list[str]:
    """The paths the loader's runtime is compiled with (rewrite/ldso.py)."""
    return [f'-DSYSTEM_STORE="{STORE}"', f'-DSYSTEM_SOCKET="{SOCKET}"']


def is_name(store: str | os.PathLike) -> bool:
    """Whether a store setting means the system store (rt.c store_kind)."""
    return os.fspath(store) in (NAME, str(STORE))


def resolve(store: str | os.PathLike) -> Path:
    """A store setting as the tree the commands work on: the shared one for the system store."""
    return SHARED if is_name(store) else Path(store)


def is_shared(root: str | os.PathLike) -> bool:
    return os.path.abspath(root) == str(SHARED)


def why_not_shared(path: str | os.PathLike) -> str:
    """Why someone other than root could change the file `path`, or "": the file (links
    followed) and every directory above it must be root's and not writable by others. A sticky
    directory (/tmp) does not pass: a user can mount a FUSE file system there, and it says
    whatever it likes of its files' owner. An ACL that lets someone write shows in the group
    bits of the mode (its mask)."""
    real = Path(os.path.realpath(path))
    for p in (real, *real.parents):
        try:
            st = os.lstat(p)
        except OSError as exc:
            return f"{p}: {exc.strerror}"
        if st.st_uid != 0:
            return f"{p} belongs to {user_name(st.st_uid) or st.st_uid}, not root"
        if st.st_mode & 0o022:
            return f"{p} is writable by {'others' if st.st_mode & 0o002 else 'its group'}"
    if not stat.S_ISREG(os.lstat(real).st_mode):
        return f"{real} is not a regular file"
    return ""


def require_shareable(path: str | os.PathLike) -> None:
    """Raise unless a copy of `path` may go to the shared tree. Advisory, path-based, and racy:
    `store.put` is the one that decides, on an open descriptor (`open_shareable`). Used only to
    refuse early, with a clear message, and to leave others' files out of a prewarm set."""
    if why := why_not_shared(path):
        raise SystemStoreError(f"not for the shared system store: {why}, so someone other than root can change this file "
                               "(a process that loads it gets its copy from bincfid, for its own user)")


def why_not_shared_fd(fd: int) -> str:
    """Why the file open at `fd` is not nobody-but-root's, or "". Every check is on the
    descriptor and on the real path of the inode it pins (`/proc/self/fd`), never on a name
    resolved a second time: the open fixes one inode, `fstat` says whose it is, and the caller
    reads the copy from this same descriptor, so a symlink flip or a rename cannot swap the file
    between the check and the read (LDR-31). The file and every directory above its real path
    must be root's and not writable by others; a FUSE file that lies about its owner needs a
    mount somewhere in that path, which a non-root user cannot place inside a chain of root-owned
    directories (a sticky directory, where they could, is writable by others and so refused)."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        return "it is not a regular file"
    if st.st_uid != 0:
        return f"it belongs to {user_name(st.st_uid) or st.st_uid}, not root"
    if st.st_mode & 0o022:
        return f"it is writable by {'others' if st.st_mode & 0o002 else 'its group'}"
    try:
        real = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        return f"its path cannot be read: {exc.strerror}"
    if not real.startswith("/") or real.endswith(" (deleted)"):
        return f"{real} is not an ordinary file in a fixed place"
    for p in Path(real).parents:
        try:
            dst = os.lstat(p)
        except OSError as exc:
            return f"{p}: {exc.strerror}"
        if not stat.S_ISDIR(dst.st_mode):
            return f"{p} is not a directory"
        if dst.st_uid != 0:
            return f"{p} belongs to {user_name(dst.st_uid) or dst.st_uid}, not root"
        if dst.st_mode & 0o022:
            return f"{p} is writable by {'others' if dst.st_mode & 0o002 else 'its group'}"
    return ""


def open_shareable(path: str | os.PathLike) -> int:
    """Open `path` read-only and return the descriptor, or raise: a copy may go to the shared
    tree only if nobody but root can change the file (`why_not_shared_fd`), and this is the open
    `store.put` reads the copy from, so the check and the read are one (LDR-31). `O_NONBLOCK` so
    a symlink to a FIFO or a device does not hang the open; such a file is then refused as not
    regular. The caller closes the descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        if why := why_not_shared_fd(fd):
            raise SystemStoreError(f"not for the shared system store: {why}, so someone other than root can change this "
                                   "file (a process that loads it gets its copy from bincfid, for its own user)")
    except BaseException:
        os.close(fd)
        raise
    return fd


def user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return ""


def why_no_tree(uid: int) -> str:
    """Why uid has no tree of its own, or ""."""
    if uid in DYNAMIC_UIDS:
        return f"uid {uid} is one systemd reuses (DynamicUser=): only prewarmed copies"
    if uid == OVERFLOW_UID:
        return f"uid {uid} stands for many users: only prewarmed copies"
    return ""


def tree(uid: int) -> Path:
    return USERS / str(uid)


def trees() -> list[tuple[int, Path]]:
    try:
        return sorted((int(p.name), p) for p in USERS.iterdir() if p.name.isdigit() and p.is_dir() and not p.is_symlink())
    except FileNotFoundError:
        return []


def _acl(uid: int) -> bytes:
    """The access ACL of a uid's tree: root everything, `uid` read and search, nobody else."""
    entries = [(_ACL_USER_OBJ, 7, _ACL_NO_ID), (_ACL_USER, 5, uid), (_ACL_GROUP_OBJ, 0, _ACL_NO_ID),
               (_ACL_MASK, 5, _ACL_NO_ID), (_ACL_OTHER, 0, _ACL_NO_ID)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


def _directory(p: Path, mode: int) -> None:
    try:
        os.mkdir(p, mode)
    except FileExistsError:
        pass
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise SystemStoreError(f"{p} is not a directory of root's")
    if stat.S_IMODE(st.st_mode) != mode:
        os.chmod(p, mode)


def prepare() -> None:
    """Make the system store's directories, or raise. Lock files of the shared tree are root's
    alone: a user who can open one can hold it (flock needs no write permission) and stop every
    prewarm."""
    if os.geteuid() != 0:
        raise SystemStoreError("the system store is root's: use sudo")
    if why := next((f"{p} can be changed by someone other than root" for p in BASE.parents
                    if os.lstat(p).st_uid != 0 or os.lstat(p).st_mode & 0o022), ""):
        raise SystemStoreError(why)
    for p, mode in ((BASE, 0o755), (STORE, 0o755), (SHARED, 0o755), (SHARED / "tmp", 0o700), (STORE / "tmp", 0o700),
                    (USERS, 0o711), (JOBS, 0o711)):
        _directory(p, mode)


def ensure_tree(uid: int) -> Path:
    """uid's tree, made or checked. The one of a uid that now belongs to another name is
    emptied first."""
    t = tree(uid)
    name = user_name(uid)
    mark = t / OWNER
    try:
        if mark.read_text().strip() == name:
            return t
        shutil.rmtree(t)
    except FileNotFoundError:
        if t.exists():
            shutil.rmtree(t)
    os.mkdir(t, 0o700)
    if uid != 0:
        try:
            os.setxattr(t, ACL_XATTR, _acl(uid))
        except OSError as exc:
            os.rmdir(t)
            if exc.errno == errno.EOPNOTSUPP:
                raise SystemStoreError(f"{USERS}: this file system has no POSIX ACLs, which give a user its own copies") from None
            raise
    mark.write_text(name + "\n")
    return t


def acls_work() -> bool:
    """Whether the system store's file system has ACLs."""
    p = JOBS / f".acl-{os.getpid()}"
    os.mkdir(p, 0o700)
    try:
        os.setxattr(p, ACL_XATTR, _acl(1))
        return True
    except OSError:
        return False
    finally:
        os.rmdir(p)


def account() -> tuple[int, int]:
    """(uid, gid) of the account that rewrites for root's processes."""
    try:
        pw = pwd.getpwnam(ACCOUNT)
    except KeyError:
        raise SystemStoreError(f"no account '{ACCOUNT}': sudo bincfi daemon enable --system makes it") from None
    if pw.pw_uid == 0:
        raise SystemStoreError(f"the account '{ACCOUNT}' is root")
    return pw.pw_uid, pw.pw_gid


def make_room(root: Path, size: int, quota: int) -> bool:
    """Remove a tree's oldest copies until `size` more bytes fit in `quota`; False if they never
    can. A process that has a removed copy mapped keeps it; the next one asks again. Not a
    refusal: Varnish makes a new module at each change of its configuration, so any limit is
    reached some day."""
    from bincfi import store

    if size > quota:
        return False
    found = [(c.stat().st_mtime, c.stat().st_size, bid) for bid, c in store.copies(root)]
    used = sum(s for _, s, _ in found)
    for _, s, bid in sorted(found):
        if used + size <= quota:
            break
        store.forget(root, bid)
        used -= s
    return True


def gc(dry_run: bool = False) -> list[tuple[Path, str]]:
    """The uids' trees `bincfi store gc --system` removes: those whose uid names nobody any more,
    or somebody else. What is left of a tree is not looked at: its meta names files its user
    chose, which root does not open."""
    out = []
    for uid, t in trees():
        name = user_name(uid)
        try:
            was = (t / OWNER).read_text().strip()
        except OSError:
            was = ""
        if name and name == was:
            continue
        out.append((t, f"uid {uid} was {was or 'unknown'}, now {name or 'nobody'}"))
        if not dry_run:
            shutil.rmtree(t)
    return out
