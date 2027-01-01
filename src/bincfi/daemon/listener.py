# SPDX-License-Identifier: BSD-2-Clause
"""bincfid's socket (docs/design.md, "`wait` mode", component 1).

One service per socket: a `flock` on `<socket>.lock`, which also records the service's pid
(`bincfi daemon stop` falls back to SIGTERM). One service per store: a `flock` on
the store's `tmp/service.lock` (store.service_running: `store gc` refuses while it is held). A
socket file left by a service that crashed is removed only under the lock.

systemd socket activation: when LISTEN_PID is this process and LISTEN_FDS names a socket, that
socket (fd 3) is used, and its file belongs to systemd (never removed here). systemd keeps it
while the service restarts, so a process that connects meanwhile waits in the backlog instead of
being refused.
"""

from __future__ import annotations

import fcntl
import os
import socket
import stat
from pathlib import Path

from bincfi import store

SD_LISTEN_FDS_START = 3


class ListenerError(Exception):
    pass


def _lock(path: Path) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise
    return fd


def lock_path(sock_path: str) -> Path:
    return Path(sock_path + ".lock")


def running_pid(sock_path: str) -> int | None:
    """The pid of the service that holds the lock beside `sock_path`, or None if none runs."""
    lock = lock_path(sock_path)
    if not store.locked(lock):
        return None
    try:
        return int(lock.read_text().strip() or 0) or None
    except (OSError, ValueError):
        return None


def _private_dir(d: Path, mode: int = 0o700) -> None:
    """The socket's directory: created with `mode`; one that exists must be ours and closed to
    others (anyone who can write it could put their own socket there)."""
    try:
        d.mkdir(parents=True, mode=mode)
    except FileExistsError:
        pass
    except OSError as exc:
        raise ListenerError(f"cannot make {d}: {exc.strerror}") from None
    st = d.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise ListenerError(f"{d}: not a directory of yours closed to others (mode {st.st_mode & 0o7777:o})")


class Listener:
    def __init__(self, sock_path: str, root: Path, public: bool = False):
        """`public`: every user may connect (the system service; under systemd, the unit decides)."""
        self.public = public
        self.path = sock_path
        self.root = root
        self.activated = False
        self.locks: list[int] = []
        self.sock: socket.socket | None = None

    def open(self) -> socket.socket:
        d = Path(self.path).parent
        inherited = self._activation()
        if inherited is None:
            _private_dir(d, 0o755 if self.public else 0o700)
        try:
            lock = _lock(lock_path(self.path))
        except BlockingIOError:
            raise ListenerError(f"bincfid already runs (pid {running_pid(self.path)}) on {self.path}") from None
        except OSError as exc:
            raise ListenerError(f"{lock_path(self.path)}: {exc.strerror}") from None
        self.locks.append(lock)
        os.ftruncate(lock, 0)
        os.pwrite(lock, f"{os.getpid()}\n".encode(), 0)
        (self.root / store.TMP_DIR).mkdir(parents=True, exist_ok=True, mode=0o755)
        try:
            self.locks.append(_lock(self.root / store.SERVICE_LOCK))
        except BlockingIOError:
            self.close()
            raise ListenerError(f"another bincfid serves the store {self.root}") from None
        if inherited is not None:
            self.sock, self.activated = inherited, True
        else:
            try:
                os.unlink(self.path)  # left by a service that crashed: we hold the lock
            except FileNotFoundError:
                pass
            s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            old = os.umask(0o111 if self.public else 0o177)
            try:
                s.bind(self.path)
            finally:
                os.umask(old)
            s.listen(1024 if self.public else 64)
            self.sock = s
        self.sock.setblocking(False)
        return self.sock

    def _activation(self) -> socket.socket | None:
        if os.environ.get("LISTEN_PID") != str(os.getpid()):
            return None
        try:
            n = int(os.environ.get("LISTEN_FDS", "0"))
        except ValueError:
            return None
        for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
            os.environ.pop(k, None)
        if n < 1:
            return None
        s = socket.socket(fileno=SD_LISTEN_FDS_START)
        if s.family != socket.AF_UNIX or s.type != socket.SOCK_SEQPACKET:
            raise ListenerError("the socket systemd passed is not an AF_UNIX SOCK_SEQPACKET socket")
        os.set_inheritable(s.fileno(), False)
        name = s.getsockname()
        if isinstance(name, str) and name:
            self.path = name
        return s

    def close(self) -> None:
        if self.sock is not None:
            if not self.activated:
                try:
                    if os.path.exists(self.path):
                        os.unlink(self.path)
                except OSError:
                    pass
            self.sock.close()
            self.sock = None
        for fd in self.locks:
            os.close(fd)
        self.locks.clear()

    def fds(self) -> list[int]:
        """Descriptors a job must not keep (worker.py closes every one but its own)."""
        return [*self.locks, *([self.sock.fileno()] if self.sock is not None else [])]
