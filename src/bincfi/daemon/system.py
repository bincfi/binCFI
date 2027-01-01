# SPDX-License-Identifier: BSD-2-Clause
"""The system bincfid: one service, run by root, for every user (docs/design.md, "The system
service"; the store it writes: bincfi/system.py).

What differs from the per-user service (service.py), whose loop, protocol and answers it keeps:

  - The requester's uid (SO_PEERCRED: the effective uid at connect, from the kernel) chooses the
    tree its copy goes to, root's included (uid/0). Jobs are keyed by (uid, build-id): a job for
    one user's fake libc is never joined by another user's request for the real one.
  - Root never handles a user's file. A descriptor can be of a FUSE file system the user runs,
    where a read, an fstat or even the close waits for that user for ever. So the service only
    peeks at a request (the kernel leaves its descriptor in the queue), and the process that
    takes it runs as the requester.
  - A job is two processes. The publisher (root) holds the module's lock, waits, copies the
    result into the tree and records it; it parses nothing but short JSON lines. The rewriter
    (the requester's uid; the account `bincfi` for root's requests) takes the descriptor, reads
    the original, rewrites and verifies it in a scratch directory of its own, and writes the copy
    into a file the publisher gave it. Running as the requester, someone who breaks into it gains
    nothing: a shared account would let them reach other users' jobs. Root's requests have such
    an account, so they run one at a time.
  - The publisher copies the bytes to a new file: the rewriter's uid may still hold the one it
    wrote.
  - Both start with the request, to learn the module's size as its user, and wait for their turn
    (`go`, which carries the lock). A service that stops leaves the running ones to finish, as
    the per-user one does, and the ones not started end.
  - No prefetch: what a module needs would come from the user's file, and root would open it.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import resource
import select
import selectors
import shutil
import signal
import socket
import stat
import tempfile
import time
from pathlib import Path
from typing import NoReturn

from bincfi import abi, deploy, store, system
from bincfi.daemon import pidfd, worker
from bincfi.daemon import protocol as P
from bincfi.daemon.jobs import EXEC, WAITING, Job, Waiter
from bincfi.daemon.listener import Listener, ListenerError
from bincfi.daemon.scheduler import Scheduler
from bincfi.daemon.service import STOP_TIMEOUT, Service

JOBS_PER_USER = 2  # rewrites at once for one uid
ROOT_JOBS = 1  # for root: they share the account `bincfi`, and one must not reach another
LIVE_PER_USER = 32  # rewrites of one uid, running and queued
CONNECTIONS_PER_USER = 1024  # a server's workers may all wait for one module
QUOTA = 2 << 30  # bytes of copies in one uid's tree; the oldest go first (system.make_room)
PROBE_SECONDS = 15.0  # for the rewriter to say what it was given
MAX_SECONDS = 7200
REAP_SECONDS = 2.0  # for a rewriter that was told to go
MAX_FILE = 16 << 30  # one file a rewriter writes (libLLVM's assembly is gigabytes)
MAX_LINE = 1 << 16
TEXT = 200


def untrusted_installation() -> str:
    """Why root should not run this bincfi as a service, or "": someone else could change it."""
    import sys

    import capstone
    import elftools

    import bincfi

    roots = [Path(os.path.realpath(sys.executable)), *(Path(m.__file__).parent for m in (bincfi, capstone, elftools))]
    if sys.prefix != sys.base_prefix:
        roots.append(Path(sys.prefix))
    if sys.base_prefix not in ("/usr", "/usr/local"):
        roots.append(Path(sys.base_prefix))
    if bad := deploy.untrusted_paths(*roots):
        return ("root would run this bincfi, but someone else can change it: " + ", ".join(bad)
                + ". Install it where only root can (docs/usage.md: a virtualenv under /opt made by root)")
    return ""


def clean(text, limit: int = TEXT) -> str:
    """Text from a user's process, for the log and the messages: printable, and short."""
    return "".join(c if c.isprintable() else "?" for c in str(text)[:limit])


class FairScheduler(Scheduler):
    """Priorities and limits as Scheduler's; within a priority the users take turns: whoever
    has the fewest rewrites running goes first, then who came first."""

    def _running(self, uid: int) -> int:
        return sum(j.uid == uid for j in self.running.values())

    def order(self) -> list[Job]:
        seen: dict[int, int] = {}
        rank = {}
        for j in sorted(self.queue, key=lambda j: (j.priority, j.seq)):
            seen[j.uid] = seen.get(j.uid, self._running(j.uid)) + 1
            rank[j.id] = seen[j.uid]
        self.queue.sort(key=lambda j: (j.priority, rank[j.id], j.seq))
        return self.queue

    def position(self, job: Job) -> int:
        return self.order().index(job) + 1 if job in self.queue else 0

    def ready(self) -> list[Job]:
        out: list[Job] = []
        left = None
        for j in list(self.order()):
            if len(self.running) + len(out) >= self.jobs:
                break
            cap = ROOT_JOBS if j.uid == 0 else JOBS_PER_USER
            if self._running(j.uid) + sum(o.uid == j.uid for o in out) >= cap:
                continue
            if self.running or out:
                if left is None:
                    left = self.room() - sum(o.estimate for o in out)
                if j.estimate > left:
                    continue
                left -= j.estimate
            out.append(j)
        for j in out:
            self.queue.remove(j)
        return out


class SystemService(Service):
    def __init__(self, sock_path: str = system.SOCKET, loader: str | None = None, jobs: int | None = None,
                 budget: int | None = None, stop_timeout: float = STOP_TIMEOUT, quota: int = QUOTA):
        super().__init__(system.STORE, sock_path, loader, jobs, budget, prefetch=False, stop_timeout=stop_timeout)
        self.listener = Listener(sock_path, self.root, public=True)
        self.scheduler = FairScheduler(jobs, budget)
        self.quota = quota
        self.connections: dict[socket.socket, int] = {}  # -> uid
        self.leaving: set[int] = set()  # publishers told to go: reaped in _tick
        self.account = (0, 0)

    def _prepare(self) -> None:
        if bad := untrusted_installation():
            raise ListenerError(bad)
        os.umask(0o022)
        try:
            system.prepare()
            if not system.acls_work():
                raise system.SystemStoreError(f"{system.USERS}: this file system has no POSIX ACLs")
            self.account = system.account()
        except (OSError, system.SystemStoreError) as exc:
            raise ListenerError(str(exc)) from None
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        # Everything a job imports, now: a rewriter may not be able to read root's files.
        import bincfi.rewrite.rewriter  # noqa: F401
        import bincfi.rewrite.sites  # noqa: F401

    def _open_log(self) -> None:
        p = self.root / store.LOG
        if not p.exists():
            os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600))
        os.chmod(p, 0o600)  # every user's paths
        super()._open_log()

    def run(self) -> int:
        self._prepare()
        return super().run()

    def _clean_up(self) -> None:
        for _, t in system.trees():
            for f in store.abandoned(t):
                f.unlink(missing_ok=True)
        for d in system.JOBS.iterdir():
            pid, _, start = d.name.partition("-")
            if not pid.isdigit() or _started(int(pid)) != start.split(".")[0]:
                shutil.rmtree(d, ignore_errors=True)

    # -- connections -----------------------------------------------------------------------------

    def _refuses_peer(self, conn: socket.socket, uid: int) -> bool:
        silent = sum(self.connections.get(c) == uid for c in self.pending)
        if silent >= CONNECTIONS_PER_USER or len(self.connections) >= 32 * CONNECTIONS_PER_USER:
            self.log("refused", uid=uid, reason="too many connections")
            return True
        self.connections[conn] = uid
        return False

    def _close(self, conn: socket.socket) -> None:
        self.connections.pop(conn, None)
        super()._close(conn)

    def _final(self, conn: socket.socket, data: bytes, fd: int | None = None) -> None:
        """A request only peeked at is taken first, without its descriptor: closing a socket with
        unread data resets it, and the client may lose the answer."""
        try:
            conn.recv(P.MAX_MESSAGE)
        except OSError:
            pass
        super()._final(conn, data, fd)

    def _readable(self, conn: socket.socket) -> None:
        if conn not in self.pending:  # its request was taken: this is the end of the client
            try:
                data = conn.recv(P.MAX_MESSAGE)  # without room for a descriptor: the kernel drops it
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                data = b""
            if not data:
                job = self.waiting.pop(conn, None)
                if job is not None:
                    job.waiters = [w for w in job.waiters if w.conn is not conn]
                    if not job.waiters and not job.pid:  # nobody waits, and it has not started
                        self._forget(job)
                self._close(conn)
            return
        try:
            data = conn.recv(P.MAX_MESSAGE, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            data = b""
        del self.pending[conn]
        if not data:
            self._close(conn)
            return
        try:
            self._request(conn, data, [])
        except Exception as exc:  # never the service's end
            self.log("internal", error=repr(exc))
            self._final(conn, P.fail("INTERNAL", "bincfid: internal error"))

    # -- requests ----------------------------------------------------------------------------------

    def _request(self, conn: socket.socket, data: bytes, fds: list[int]) -> None:
        pid, uid, gid = P.peer(conn)
        try:
            req = P.unpack_request(data)
        except P.ProtocolError as exc:
            return self._final(conn, P.fail("BADREQ", str(exc)))
        if req.kind in (0, P.KIND_STATUS, P.KIND_STOP):
            if req.kind and uid != 0:
                return self._final(conn, P.fail("BADREQ", "only root may ask the system bincfid that"))
            return super()._request(conn, data, [])
        if req.kind not in (P.LIB, P.MAIN, P.EXEC):
            return self._final(conn, P.fail("BADREQ", "unknown request"))
        self.counts["requests"] += 1
        entry = {"kind": P.KINDS[req.kind], "pid": pid, "uid": uid, "name": clean(req.path), "build_id": req.build_id}

        def refuse(code: str, reason: str) -> None:
            self.counts["refused" if code != "REWRITE" else "failed"] += 1
            self.log("request", **entry, answer="fail", code=code, reason=reason)
            self._final(conn, P.fail(code, reason))

        if self.stopping is not None:
            return refuse("STOPPED", "bincfid is stopping")
        if not system.is_name(req.store):
            return refuse("STORE", f"this bincfid serves {self.root}, not {clean(req.store)}")
        if req.fmt != abi.FORMAT:
            return refuse("INTERFACE", f"the loader reads header format {req.fmt}, this bincfid writes {abi.FORMAT}: "
                                       "sudo bincfi install-loader")
        if len(req.build_id) < 4:
            return refuse("NOBUILDID", "no build-id (the store finds copies by build-id)")
        if why := system.why_no_tree(uid):
            return refuse("BADREQ", why)
        try:
            root = system.ensure_tree(uid)
        except (OSError, system.SystemStoreError) as exc:
            return refuse("INTERNAL", str(exc))
        bid = req.build_id
        waiter = Waiter(conn, pid, req.kind, req.proto, req.fmt, req.abi_min, req.abi_cur)
        copy = current(root, bid)
        if copy is not None:
            self.counts["hit"] += 1
            self.log("request", **entry, answer="hit")
            return self._answer(waiter, ("done", str(copy)))
        if (why := store.failure(root, bid)) is not None:
            return refuse("REWRITE", f"remembered: {why}")
        mine = [j for j in self.jobs.values() if j.uid == uid]
        if sum(len(j.waiters) for j in mine) >= CONNECTIONS_PER_USER:
            return refuse("INTERNAL", f"uid {uid} has {CONNECTIONS_PER_USER} processes waiting")
        priority = EXEC if req.kind == P.EXEC else WAITING
        job = self.jobs.get((uid, bid))
        if job is not None:
            self.counts["joined"] += 1
            job.priority = min(job.priority, priority)
            conn.recv(P.MAX_MESSAGE)  # take the request, let the kernel drop its descriptor
            answer = "joined"
        else:
            if len(mine) >= LIVE_PER_USER:
                return refuse("INTERNAL", f"uid {uid} has {LIVE_PER_USER} rewrites running or queued")
            self.counts["queued"] += 1
            job = self._launch(conn, uid, gid, bid, clean(req.path), priority)
            self.sel.unregister(conn)  # its request stays unread until the rewriter takes it
            answer = "queued"
        job.waiters.append(waiter)
        self.waiting[conn] = job
        self.log("request", **entry, answer=answer, job=job.id)
        self._send(conn, P.accepted(job.id, self.scheduler.position(job), job.large, proto=req.proto))

    # -- jobs --------------------------------------------------------------------------------------

    def _launch(self, conn, uid: int, gid: int, bid: str, name: str, priority: int) -> Job:
        """The job's processes, which look at the module and wait for `go`."""
        self.seq += 1
        as_uid, as_gid = (uid, gid) if uid != 0 else self.account
        r, w = os.pipe2(os.O_CLOEXEC)
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)

        def run() -> NoReturn:
            signal.set_wakeup_fd(-1)
            os.close(r)
            Publisher(system.tree(uid), uid, as_uid, as_gid, bid, name, self.options, self.quota, w).run(conn, theirs)

        try:
            pid, fd = pidfd.fork(run)
        except BaseException:
            os.close(r)
            ours.close()
            raise
        finally:
            theirs.close()
            os.close(w)
        os.set_blocking(r, False)
        job = Job(self.seq, bid, name, -1, 0, 0, priority, self.seq, False)
        job.uid, job.process, job.go, job.reader = uid, pid, ours, r
        job.inherited = deploy.resident(os.getpid())
        job.stage, job.pidfd = "queued", fd
        self.jobs[(uid, bid)] = job
        self.sel.register(r, selectors.EVENT_READ, ("pipe", job))
        self.sel.register(job.pidfd, selectors.EVENT_READ, ("exit", job))
        return job

    def _start(self, job: Job) -> None:
        """Its turn: `go`, with the module's lock, which so is never free from here to the job's
        end, whenever the service dies."""
        lock = store.take_module_lock(system.tree(job.uid), job.build_id)
        settings = {"relax": sorted(store.read_overrides(system.SHARED, job.build_id)), "word": self._word(job.build_id)}
        try:
            P.send(job.go, json.dumps(settings).encode(), lock)
        except OSError:
            pass  # it is gone: its exit says so
        finally:
            if lock is not None:
                os.close(lock)
        job.go.close()
        job.go = None
        job.pid, job.started, job.stage = job.process, time.monotonic(), "starting"
        self.scheduler.running[job.pid] = job
        self.log("job", job=job.id, pid=job.pid, uid=job.uid, name=job.name, build_id=job.build_id,
                 waiters=len(job.waiters), estimate=job.estimate)

    def _word(self, bid: str) -> int:
        from bincfi.jit import optin

        return optin.word(system.SHARED, bid, trusted=lambda p: not system.why_not_shared(p))

    def _message(self, job: Job, msg: dict) -> None:
        if "probe" in msg:  # the rewriter has taken the request: from now on the client may hang up
            job.size, job.code = int(msg["probe"][0]), int(msg["probe"][1])
            job.rewriter = int(msg["rewriter"])
            job.name = msg["name"] or job.name
            for w in job.waiters[:1]:
                try:
                    self.sel.register(w.conn, selectors.EVENT_READ, ("conn",))
                except (KeyError, ValueError):
                    pass
            self.scheduler.add(job)
            self._schedule()
        else:
            super()._message(job, msg)

    def _ended(self, job: Job) -> None:
        try:
            code = os.waitstatus_to_exitcode(os.waitpid(job.process, 0)[1])
        except ChildProcessError:
            code = None
        self._drain(job)
        copy = current(system.tree(job.uid), job.build_id)
        if copy is not None:
            job.result = ("done", str(copy))
        elif job.result is None or job.result[0] == "done":
            job.result = ("fail", "INTERNAL", "the rewrite was killed" + (" (out of memory?)" if code == -9 else "")
                          if code is not None and code < 0 else "the rewrite ended without a copy")
        self._release(job)
        ok = job.result[0] == "done"
        self.counts["done" if ok else "rewrite_failed"] += 1
        self.log("end", job=job.id, uid=job.uid, name=job.name, build_id=job.build_id, result=job.result[0],
                 code=None if ok else job.result[1], reason=None if ok else job.result[2],
                 seconds=round(time.monotonic() - (job.started or job.queued), 2), status=code)
        for w in job.waiters:
            self.waiting.pop(w.conn, None)
            self._answer(w, job.result)
        job.waiters.clear()
        self._schedule()

    def _release(self, job: Job) -> None:
        for fd in (job.pidfd, job.reader):
            if fd >= 0:
                try:
                    self.sel.unregister(fd)
                except (KeyError, ValueError):
                    pass
                os.close(fd)
        job.pidfd = job.reader = -1
        if job.go is not None:
            job.go.close()  # not started: its processes see the end of the channel and leave
            job.go = None
        self.scheduler.drop(job)
        self.jobs.pop((job.uid, job.build_id), None)

    def _forget(self, job: Job) -> None:
        self._release(job)
        self.leaving.add(job.process)

    def _tick(self) -> None:
        for pid in list(self.leaving):
            try:
                gone = os.waitpid(pid, os.WNOHANG)[0] == pid
            except ChildProcessError:
                gone = True
            if gone:
                self.leaving.discard(pid)
        super()._tick()

    def _drop_unwaited(self) -> None:
        for job in list(self.jobs.values()):
            if not job.pid and not job.waiters:
                self._forget(job)

    def _shutdown(self) -> None:
        for job in [j for j in self.jobs.values() if not j.pid]:
            if job not in self.scheduler.queue:  # still looking at its module: goes with the queued ones
                self.scheduler.queue.append(job)
        super()._shutdown()

    def _refused(self, copy: Path, w: Waiter) -> str | None:
        """As Service's, from what the publisher recorded: root does not parse a user's copy."""
        vector = recorded(copy.parents[2], copy.parent.name + copy.name).get("abi", "")
        try:
            vector = bytes.fromhex(vector)
        except (TypeError, ValueError):
            return "a copy without its record"
        return abi_refused(vector, w)


def abi_refused(vector: bytes, w: Waiter) -> str | None:
    for i, v in enumerate(vector[: abi.SIZE]):
        if v and not (w.abi_min[i] <= v <= w.abi_cur[i]):
            return (f"the copy uses interface {abi.name_of(i)} {v}, the loader serves "
                    f"{w.abi_min[i]}-{w.abi_cur[i]}: sudo bincfi install-loader")
    return None


def recorded(root: Path, bid: str) -> dict:
    made = store.read_meta(root, bid).get("copy")
    return made if isinstance(made, dict) else {}


def current(root: Path, bid: str) -> Path | None:
    """The tree's copy of the module if this binCFI made it."""
    copy = store.lookup_id(root, bid)
    return copy if copy is not None and recorded(root, bid).get("made_by") == abi.made_by() else None


def _started(pid: int) -> str:
    """When process `pid` started (clock ticks after boot), or "" if it is gone."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return ""


# -- the job's two processes -------------------------------------------------------------------------


class _Fail(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code, self.reason = code, reason


class Publisher:
    """Root's half of a job, in the process the service forked. `run` never returns."""

    def __init__(self, root: Path, uid: int, as_uid: int, as_gid: int, bid: str, name: str, options: dict, quota: int,
                 wfd: int):
        self.root, self.uid, self.as_uid, self.as_gid = root, uid, as_uid, as_gid
        self.bid, self.name, self.options, self.quota, self.wfd = bid, name, options, quota, wfd
        self.child = 0
        self.reader = -1
        self.buf = b""
        self.scratch: str | None = None

    def say(self, obj: dict) -> None:
        try:
            os.write(self.wfd, (json.dumps(obj) + "\n").encode())
        except OSError:  # the service is gone, or does not read: only the store matters
            pass

    def run(self, conn: socket.socket, go: socket.socket) -> None:
        status = worker.RESULT_EXIT["INTERNAL"]
        try:
            os.setsid()
            for s in (signal.SIGTERM, signal.SIGHUP):
                signal.signal(s, worker._stop)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_SETMASK, set())
            worker._keep_only({conn.fileno(), go.fileno(), self.wfd})
            null = os.open("/dev/null", os.O_RDWR)
            for i in range(3):
                os.dup2(null, i)
            if null > 2:
                os.close(null)
            os.set_blocking(self.wfd, False)
            for k in [k for k in os.environ if k.startswith(("BINCFI_", "LD_", "PYTHON"))]:
                del os.environ[k]
            self._job(conn, go)
            status = 0
        except _Fail as exc:
            self.say({"fail": exc.code, "reason": exc.reason})
            status = worker.RESULT_EXIT.get(exc.code, status)
        except OSError as exc:
            full = exc.errno in (errno.ENOSPC, errno.EDQUOT)
            self.say({"fail": "NOSPACE" if full else "INTERNAL", "reason": f"the system store: {exc.strerror}"})
        except BaseException:
            pass
        finally:
            self._end_child()
            if self.scratch:
                shutil.rmtree(self.scratch, ignore_errors=True)  # by descriptors: no link is followed
        os._exit(status)

    def _end_child(self) -> None:
        if self.child:
            for kill, target in ((os.killpg, self.child), (os.kill, self.child)):
                try:
                    kill(target, signal.SIGKILL)
                except OSError:
                    pass
            # One stuck in a request to its user's FUSE server cannot be killed before the server
            # answers or ends: left behind, it is a process of that user's making.
            end = time.monotonic() + REAP_SECONDS
            try:
                while os.waitpid(self.child, os.WNOHANG)[0] == 0 and time.monotonic() < end:
                    time.sleep(0.01)
            except ChildProcessError:
                pass
            self.child = 0

    def _job(self, conn: socket.socket, go: socket.socket) -> None:
        self.scratch = tempfile.mkdtemp(prefix=f"{os.getpid()}-{_started(os.getpid())}.", dir=system.JOBS)
        os.chown(self.scratch, self.as_uid, self.as_gid)
        out = os.open(system.JOBS, os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600)
        self.reader, w = os.pipe2(os.O_CLOEXEC)
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        mine = os.getpid()
        self.child = os.fork()
        if self.child == 0:
            rewriter(conn, theirs, w, out, self.scratch, self.as_uid, self.as_gid, self.bid, self.options, mine)
        for s in (conn, theirs):
            s.close()
        os.close(w)
        probe = self._line(time.monotonic() + PROBE_SECONDS)
        size, code = _number(probe.get("size")), _number(probe.get("code"))
        self.name = clean(probe.get("name", ""), 4096) or self.name
        self.say({"probe": [size, code], "rewriter": self.child, "name": self.name})
        settings, fds = P.receive(go)  # its turn; or the service is gone
        go.close()
        if not settings:
            raise _Fail("STOPPED", "bincfid stopped before the rewrite started")
        settings = json.loads(settings)
        _, seconds = worker.limits(deploy.rewrite_memory_for(size, code), code)
        end = time.monotonic() + min(seconds, MAX_SECONDS)
        lock = fds[0] if fds else self._lock(end)
        ours.sendall(json.dumps(settings).encode() + b"\n")
        t0 = time.monotonic()
        while "done" not in (msg := self._line(end)):
            self.say({"stage": clean(msg.get("stage", ""), P.STAGE_LEN - 1), "share": _share(msg.get("share"))})
        self._end_child()
        self._publish(out, msg["done"], time.monotonic() - t0)
        os.close(lock)

    def _lock(self, end: float) -> int:
        """Another job of an earlier service holds the module's lock: wait for it."""
        while (lock := store.take_module_lock(self.root, self.bid)) is None:
            if time.monotonic() >= end:
                raise _Fail("TIMEOUT", "another rewrite of the module goes on")
            time.sleep(0.1)
        return lock

    def _line(self, end: float) -> dict:
        """The rewriter's next message; its failure, its end or the deadline raise _Fail."""
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                raise _Fail("TIMEOUT", "no answer from the rewriter in time")
            if not select.select([self.reader], [], [], left)[0]:
                continue
            chunk = os.read(self.reader, 1 << 14)
            if not chunk or len(self.buf) > MAX_LINE:
                raise _Fail("INTERNAL", "the rewriter ended without a result (killed, or out of memory?)")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            msg = None
        if not isinstance(msg, dict):
            raise _Fail("INTERNAL", "the rewriter sent nonsense")
        if "fail" in msg:
            code = msg["fail"] if msg["fail"] in P.FAILS else "INTERNAL"
            reason = clean(msg.get("reason", ""))
            if code == "REWRITE":
                store.record_failure(self.root, self.bid, reason, self.name)
            raise _Fail(code, reason)
        return msg

    def _publish(self, out: int, facts, seconds: float) -> None:
        vector = facts.get("abi", "") if isinstance(facts, dict) else ""
        if not isinstance(vector, str) or len(vector) != 2 * abi.SIZE or set(vector) - set("0123456789abcdef"):
            raise _Fail("INTERNAL", "the rewriter sent nonsense")
        size = os.fstat(out).st_size
        if size == 0 or not system.make_room(self.root, size, self.quota):
            raise _Fail("NOSPACE", f"a copy of {size >> 20} MiB; uid {self.uid} may have {self.quota >> 20} MiB")
        digest = hashlib.sha256()

        def produce(tmp: str) -> None:
            off = 0
            with open(tmp, "wb") as f:
                while off < size and (chunk := os.pread(out, min(size - off, 1 << 20), off)):
                    digest.update(chunk)
                    f.write(chunk)
                    off += len(chunk)

        dst = store.path_for(self.root, self.bid)
        store.forget_failure(self.root, self.bid)
        meta = {"build_id": self.bid, "paths": [self.name], "copy": {
            "format": abi.FORMAT, "made_by": abi.made_by(), "abi": vector, "time": int(time.time()),
            "seconds": round(seconds, 2)}}

        def record(tmp: str) -> None:  # before the copy appears: `current` needs both
            meta["copy"]["sha256"] = digest.hexdigest()
            store.atomic(store.meta_path(self.root, self.bid),
                         lambda t: Path(t).write_text(json.dumps(meta, indent=1) + "\n"), mode=0o644)

        store.atomic(dst, produce, mode=0o755, check=record, sync=True)
        self.say({"done": str(dst)})


def _number(v) -> int:
    return min(v, 1 << 40) if isinstance(v, int) and v >= 0 else 0


def _share(v) -> float:
    return max(0.0, min(1.0, float(v))) if isinstance(v, (int, float)) else 0.0


def rewriter(conn: socket.socket, go: socket.socket, wfd: int, out: int, scratch: str, uid: int, gid: int, bid: str,
             options: dict, parent: int) -> None:
    """The half that touches the user's file, as that user. Never returns."""
    try:
        import ctypes

        os.setsid()
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_DFL)
        try:
            Path("/proc/self/oom_score_adj").write_text("1000")
        except OSError:
            pass
        worker._keep_only({conn.fileno(), go.fileno(), wfd, out})  # not the channel that carries the lock
        os.umask(0o077)
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        libc = ctypes.CDLL(None)
        libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        libc.prctl(deploy.PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)  # after the uid: changing it clears this
        if os.getppid() != parent or 0 in os.getresuid() or 0 in os.getresgid() and gid != 0:
            os._exit(1)
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.chdir(scratch)
        os.environ.clear()
        os.environ.update(PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOME=scratch, TMPDIR=scratch,
                          LC_ALL="C.UTF-8")
        tempfile.tempdir = scratch
        _rewrite(conn, go, wfd, out, bid, options)
    except BaseException:
        pass
    os._exit(1)


def _rewrite(conn, go, wfd, out, bid, options) -> None:
    def say(obj) -> None:
        os.write(wfd, (json.dumps(obj) + "\n").encode())

    def fail(code: str, reason: str) -> None:
        say({"fail": code, "reason": reason})
        os._exit(1)

    _, fds = P.receive(conn)
    conn.close()
    if len(fds) != 1:
        fail("BADREQ", "a request for a module carries one descriptor")
    fd = fds[0]
    try:
        name = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        name = ""
    st = os.fstat(fd)
    found, code = store.elf_facts(fd) if stat.S_ISREG(st.st_mode) else (None, 0)
    if found != bid:
        fail("BADREQ", "the file does not have the build-id asked for")
    say({"size": st.st_size, "code": code, "name": name})
    text = b""
    while not text.endswith(b"\n"):
        chunk = go.recv(1 << 16)
        if not chunk:
            os._exit(1)
        text += chunk
    settings = json.loads(text)
    space, _ = worker.limits(deploy.rewrite_memory_for(st.st_size, code), code)
    resource.setrlimit(resource.RLIMIT_AS, (space, space))
    sent = [0.0, ""]

    def stage(what: str, share: float) -> None:
        now = time.monotonic()
        if what != sent[1] or now - sent[0] >= deploy.STAGE_EVERY:
            sent[:] = now, what
            say({"stage": what, "share": share})

    import subprocess

    from bincfi.rewrite.sites import RewrittenModule

    name = name or "module"
    try:
        data = worker._read_all(fd, st.st_size)
        if store.elf_facts_of(data)[0] != bid:
            fail("INTERNAL", "the file changed while it waited (written in place)")
        store.write_copy("copy", name, data, st.st_mode, set(settings["relax"]), settings["word"], stage=stage, **options)
        store.verify_copy("copy", bid)
        vector = bytes(RewrittenModule.from_path("copy").abi)
        with open("copy", "rb") as f, os.fdopen(out, "wb") as o:
            shutil.copyfileobj(f, o, 1 << 20)
        say({"done": {"abi": vector.hex()}})
        os._exit(0)
    except MemoryError:
        fail("INTERNAL", f"out of memory (limit {space >> 30} GiB)")
    except OSError as exc:
        fail("NOSPACE" if exc.errno in (errno.ENOSPC, errno.EDQUOT) else "INTERNAL", str(exc))
    except subprocess.CalledProcessError as exc:
        fail("INTERNAL" if exc.returncode < 0 else "REWRITE", f"{exc.cmd[0]} failed ({exc.returncode})")
    except Exception as exc:  # the rewriter refused or raised: remembered, for this user
        text = str(exc).strip().splitlines()[-1] if str(exc).strip() else type(exc).__name__
        fail("REWRITE", text.removeprefix(f"{name}: "))
