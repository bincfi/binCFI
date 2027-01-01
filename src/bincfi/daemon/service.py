# SPDX-License-Identifier: BSD-2-Clause
"""bincfid: makes the store copy a `wait`-mode process is missing, while it waits
(docs/design.md, "`wait` mode: the `bincfid` service", and M6).

One process, one thread: a `selectors` loop over the listening socket, the connections, and each
job's pipe and pidfd. A job is a forked process (worker.py) that outlives the service. A request:

  1. is checked: the same uid (SO_PEERCRED), a protocol version in range, the service's store,
     a loader that reads this binCFI's header format, a regular ELF file with a build-id;
  2. is answered at once from the store (a copy another writer just published) or from the
     failure cache;
  3. joins the module's job, or starts one (jobs.py, scheduler.py).

While it waits, the client gets PROGRESS every second, then OK with the copy's descriptor or
FAIL. A copy the requesting loader would refuse (its interface ranges) is answered FAIL
INTERFACE; the copy stays in the store.

Stopping (SIGTERM, SIGINT, a STOP request): the socket is closed, queued jobs no process waits
for are dropped (and no prefetch is queued), and the clients connected are answered as their
jobs end, until `stop_timeout`. Queued jobs with waiters still start only within the limits
(`jobs`, the memory), as room frees: a stop must not start more at once than the memory allows
(PR #37's review). At `stop_timeout` the rest get FAIL STOPPED: a running job's waiters wait on
the module's lock themselves (waitc.c); a job not started by then never is, and its waiters are
denied, unless a restarted service makes it. Running jobs go on after the service exits. STOP
with FLAG_ABORT ends them too (SIGTERM: they remove their unfinished files); its answer names
their pids, so that `bincfi daemon stop --abort` can tell whether they ended.

The log, `<store>/bincfid.log`, has a JSON line per event.
"""

from __future__ import annotations

import errno
import json
import os
import selectors
import signal
import socket
import stat
import time
from pathlib import Path
from typing import NoReturn

from bincfi import abi, deploy, store
from bincfi.daemon import pidfd, worker
from bincfi.daemon import protocol as P
from bincfi.daemon.jobs import EXEC, PREFETCH, WAITING, Job, Waiter
from bincfi.daemon.listener import Listener
from bincfi.daemon.scheduler import Scheduler

TICK = P.TICK
REQUEST_PATIENCE = 5.0  # a connection that sends nothing is closed then
STOP_TIMEOUT = 10.0
LOG_ROTATE = 8 << 20


def refused_by(copy: Path, fmt: int, abi_min: bytes, abi_cur: bytes) -> str | None:
    """Why a loader reading header format `fmt` with these interface ranges refuses `copy`
    (abi.refusal's rule, with that loader's ranges), or None."""
    from bincfi.rewrite.sites import RewrittenModule

    try:
        m = RewrittenModule.from_path(copy)
    except Exception as exc:
        return f"unreadable copy ({exc})"
    if m.format != fmt:
        return f"the loader reads header format {fmt}, this bincfid writes {m.format}: sudo bincfi install-loader"
    for i, v in enumerate(m.abi):
        if v and not (abi_min[i] <= v <= abi_cur[i]):
            side = "a newer loader" if v > abi_cur[i] else "an older binCFI"
            return (f"the copy needs {side} (interface {abi.name_of(i)} {v}, the loader serves "
                    f"{abi_min[i]}-{abi_cur[i]}): sudo bincfi install-loader")
    return None


class Service:
    def __init__(self, root: Path, sock_path: str, loader: str | None = None, jobs: int | None = None,
                 budget: int | None = None, prefetch: bool = True, stop_timeout: float = STOP_TIMEOUT):
        self.root = Path(root).absolute()
        self.real_root = os.path.realpath(self.root)
        self.listener = Listener(sock_path, self.root)
        self.options = {"loader": loader} if loader else {}
        self.scheduler = Scheduler(jobs, budget)
        self.prefetch = prefetch
        self.stop_timeout = stop_timeout
        self.jobs: dict[str, Job] = {}  # by build-id
        self.pending: dict[socket.socket, float] = {}  # connections that have not sent a request
        self.waiting: dict[socket.socket, Job] = {}
        self.sel = selectors.DefaultSelector()
        self.seq = 0
        self.stopping: float | None = None  # the deadline
        self.abort = False
        self.started = time.time()
        self.counts = {"requests": 0, "hit": 0, "joined": 0, "queued": 0, "failed": 0, "refused": 0,
                       "prefetch": 0, "done": 0, "rewrite_failed": 0}
        self.log_file = None
        self.on_ready = None  # called once the socket listens (cli.py: `daemon start` waits for it)

    # -- the log -------------------------------------------------------------------------------

    def log(self, event: str, **fields) -> None:
        if self.log_file is None:
            return
        line = {"t": round(time.time(), 3), "event": event, **fields}
        try:
            self.log_file.write(json.dumps(line) + "\n")
            self.log_file.flush()
        except OSError:
            pass

    def _open_log(self) -> None:
        p = self.root / store.LOG
        try:
            if p.stat().st_size > LOG_ROTATE:
                os.replace(p, p.with_name(p.name + ".1"))
        except OSError:
            pass
        fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o644)
        self.log_file = os.fdopen(fd, "a", buffering=1)

    # -- running -------------------------------------------------------------------------------

    def run(self) -> int:
        """Serve until stopped. ListenerError if another service runs."""
        lsock = self.listener.open()
        self._open_log()
        self._clean_up()
        # Imported now, so that each forked job has them already.
        import bincfi.rewrite.rewriter  # noqa: F401
        import bincfi.rewrite.sites  # noqa: F401

        r, w = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        r.setblocking(False)
        w.setblocking(False)
        self.wake = (r, w)
        old_wakeup = signal.set_wakeup_fd(w.fileno(), warn_on_full_buffer=False)
        handlers = {s: signal.signal(s, lambda *a: None) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        self.sel.register(lsock, selectors.EVENT_READ, ("listen",))
        self.sel.register(r, selectors.EVENT_READ, ("signal",))
        self.log("start", pid=os.getpid(), socket=self.listener.path, activated=self.listener.activated,
                 made_by=abi.made_by(), jobs=self.scheduler.jobs, prefetch=self.prefetch)
        if self.on_ready is not None:
            self.on_ready()
        try:
            next_tick = time.monotonic()
            while True:
                now = time.monotonic()
                if now >= next_tick:
                    self._tick()
                    next_tick = now + TICK
                if self.stopping is not None and (not self.waiting or now >= self.stopping or self.abort):
                    break
                for key, _ in self.sel.select(max(0.0, next_tick - time.monotonic())):
                    self._event(key)
        finally:
            self._shutdown()
            signal.set_wakeup_fd(old_wakeup)
            for s, h in handlers.items():
                signal.signal(s, h)
            r.close()
            w.close()
        return 0

    def _clean_up(self) -> None:
        for t in store.abandoned(self.root):  # left by writers that are gone
            t.unlink(missing_ok=True)

    def _event(self, key) -> None:
        what = key.data[0]
        if what == "listen":
            self._accept()
        elif what == "signal":
            try:
                got = key.fileobj.recv(64)
            except BlockingIOError:
                got = b""
            for b in got:
                if b in (signal.SIGTERM, signal.SIGINT):
                    self._begin_stop(abort=False, why=signal.Signals(b).name)
        elif what == "conn":
            self._readable(key.fileobj)
        elif what == "pipe":
            self._pipe(key.data[1])
        elif what == "exit":
            self._ended(key.data[1])

    def _accept(self) -> None:
        while self.stopping is None:
            try:
                conn, _ = self.listener.sock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            conn.setblocking(False)
            if self._refuses_peer(conn, P.peer(conn)[1]):
                conn.close()
                continue
            self.pending[conn] = time.monotonic()
            self.sel.register(conn, selectors.EVENT_READ, ("conn",))

    def _refuses_peer(self, conn: socket.socket, uid: int) -> bool:
        if uid == os.getuid():
            return False
        self.log("refused", uid=uid)  # the socket is 0600 in a 0700 directory: never expected
        return True

    def _readable(self, conn: socket.socket) -> None:
        try:
            data, fds = P.receive(conn)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            data, fds = b"", []
        if conn in self.pending:
            del self.pending[conn]
            if data:
                try:
                    self._request(conn, data, fds)
                except Exception as exc:  # never the service's end
                    self.log("internal", error=repr(exc))
                    self._final(conn, P.fail("INTERNAL", f"bincfid: {exc}"))
                finally:
                    for fd in fds:
                        if fd >= 0:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                return
            self._close(conn)
            return
        for fd in fds:
            os.close(fd)
        if not data:  # the client hung up
            job = self.waiting.pop(conn, None)
            if job is not None:
                job.waiters = [w for w in job.waiters if w.conn is not conn]
                if not job.waiters and not job.pid:
                    job.priority = PREFETCH
                    if self.stopping is not None:
                        self._forget(job)
            self._close(conn)

    # -- requests ------------------------------------------------------------------------------

    def _request(self, conn: socket.socket, data: bytes, fds: list[int]) -> None:
        """Answer one request. Received descriptors are closed by the caller: one kept is dup'ed."""
        try:
            req = P.unpack_request(data)
        except P.ProtocolError as exc:
            self._final(conn, P.fail("BADREQ", str(exc)))
            return
        if req.kind == 0:
            self._final(conn, P.fail("VERSION", f"protocol {req.proto}, bincfid serves {P.PROTO_MIN}-{P.PROTO_CUR}",
                                     proto=min(max(req.proto, P.PROTO_MIN), P.PROTO_CUR)))
            return
        if req.kind == P.KIND_STATUS:
            self._final(conn, P.status(json.dumps(self.status())))
            return
        if req.kind == P.KIND_STOP:
            abort = bool(req.flags & P.FLAG_ABORT)
            # the jobs running now: with abort, the ones ended (no job starts after an abort)
            jobs = [j.pid for j in self.scheduler.running.values()]
            self._final(conn, P.status(json.dumps({"stopping": True, "abort": abort, "jobs": jobs})))
            self._begin_stop(abort=abort, why="stop request", timeout=req.pid or None)
            return
        if req.kind not in (P.LIB, P.MAIN, P.EXEC) or len(fds) != 1:
            self._final(conn, P.fail("BADREQ", "a request for a module carries one descriptor"))
            return
        self.counts["requests"] += 1
        pid, _, _ = P.peer(conn)
        fd = fds[0]
        name = _fd_name(fd)
        entry = {"kind": P.KINDS.get(req.kind, req.kind), "pid": pid, "name": name or req.path}

        def refuse(code: str, reason: str) -> None:
            self.counts["refused" if code != "REWRITE" else "failed"] += 1
            self.log("request", **entry, answer="fail", code=code, reason=reason)
            self._final(conn, P.fail(code, reason))

        if self.stopping is not None:
            return refuse("STOPPED", "bincfid is stopping")
        if not self._same_store(req.store, pid):
            return refuse("STORE", f"this bincfid serves the store {self.root}, not {req.store}")
        if req.fmt != abi.FORMAT:
            return refuse("INTERFACE", f"the loader reads header format {req.fmt}, this bincfid writes {abi.FORMAT}: "
                                       "sudo bincfi install-loader")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return refuse("BADREQ", "not a regular file")
        bid, code = store.elf_facts(fd)
        entry["build_id"] = bid
        if bid is None:
            return refuse("NOBUILDID", f"{name}: no build-id (the store finds copies by build-id)")
        if bid != req.build_id:
            return refuse("INTERNAL", f"{name} changed after the loader read it")
        waiter = Waiter(conn, pid, req.kind, req.proto, req.fmt, req.abi_min, req.abi_cur)
        copy = store.lookup_id(self.root, bid)
        if copy is not None and not store.outdated(copy):
            self.counts["hit"] += 1
            self.log("request", **entry, answer="hit")
            self._answer(waiter, ("done", str(copy)))
            return
        if (why := store.failure(self.root, bid)) is not None:
            return refuse("REWRITE", f"remembered: {why}")  # `bincfi store forget FILE` clears it
        priority = WAITING if req.kind in (P.LIB, P.MAIN) else EXEC
        job = self.jobs.get(bid)
        if job is not None:
            self.counts["joined"] += 1
            job.priority = min(job.priority, priority)
            job.prefetch = job.prefetch or self.prefetch
            answer = "joined"
        else:
            self.counts["queued"] += 1
            job = self._new_job(bid, name or req.path, os.dup(fd), st.st_size, code, priority, self.prefetch)
            answer = "queued"
        job.waiters.append(waiter)
        self.waiting[conn] = job
        self.log("request", **entry, answer=answer, job=job.id)
        self._send(conn, P.accepted(job.id, self.scheduler.position(job), job.large, proto=req.proto))
        self._schedule()

    def _same_store(self, requested: str, pid: int) -> bool:
        if not requested:
            return False
        if not requested.startswith("/"):
            try:
                requested = os.path.join(os.readlink(f"/proc/{pid}/cwd"), requested)
            except OSError:
                return False
        return os.path.realpath(requested) == self.real_root

    def _new_job(self, bid: str, name: str, fd: int, size: int, code: int, priority: int, prefetch: bool) -> Job:
        self.seq += 1
        job = Job(self.seq, bid, name, fd, size, code, priority, self.seq, prefetch)
        self.jobs[bid] = job
        self.scheduler.add(job)
        return job

    # -- jobs ----------------------------------------------------------------------------------

    def _schedule(self) -> None:
        if self.stopping is not None:
            if self.abort:
                return
            self._drop_unwaited()
        for job in self.scheduler.ready():
            try:
                self._start(job)
            except Exception as exc:  # never the service's end, nor a job that requests join and wait for
                self._not_started(job, exc)

    def _not_started(self, job: Job, exc: Exception) -> None:
        """The job's process could not be started: whoever waits is told, and the next request
        tries again (nothing goes into the failure cache)."""
        self.log("internal", job=job.id, name=job.name, build_id=job.build_id, error=repr(exc))
        self.counts["rewrite_failed"] += 1
        waiters, job.waiters = job.waiters, []
        self._forget(job)
        for w in waiters:
            self.waiting.pop(w.conn, None)
            self._answer(w, ("fail", "INTERNAL", f"bincfid could not start the rewrite: {exc}"))

    def _start(self, job: Job) -> None:
        r, w = os.pipe2(os.O_CLOEXEC)
        lock = None

        def run() -> NoReturn:  # the job
            signal.set_wakeup_fd(-1)
            os.close(r)
            worker.run(job.fd, w, self.root, job.build_id, job.name, job.estimate, job.code, self.options,
                       job.prefetch, lock)

        try:
            job.inherited = deploy.resident(os.getpid())
            # The module's lock, taken here and inherited: a service killed right after the fork
            # leaves no moment without it, so a waiting process sees the job (None: another writer
            # holds it, and the job waits for it).
            lock = store.take_module_lock(self.root, job.build_id)
            pid, job.pidfd = pidfd.fork(run)
        except BaseException:
            os.close(r)
            raise
        finally:
            if lock is not None:
                os.close(lock)
            os.close(w)
        os.set_blocking(r, False)
        job.pid, job.reader, job.started, job.stage = pid, r, time.monotonic(), "starting"
        self.scheduler.running[pid] = job
        self.sel.register(r, selectors.EVENT_READ, ("pipe", job))
        self.sel.register(job.pidfd, selectors.EVENT_READ, ("exit", job))
        self.log("job", job=job.id, pid=pid, name=job.name, build_id=job.build_id, priority=job.priority,
                 waiters=len(job.waiters), estimate=job.estimate)

    def _pipe(self, job: Job) -> None:
        try:
            chunk = os.read(job.reader, 1 << 16)
        except BlockingIOError:
            return
        except OSError:
            chunk = b""
        if not chunk:
            self.sel.unregister(job.reader)
            os.close(job.reader)
            job.reader = -1
            return
        job.buf += chunk
        *lines, job.buf = job.buf.split(b"\n")
        for line in lines:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            self._message(job, msg)

    def _message(self, job: Job, msg: dict) -> None:
        if "stage" in msg:
            job.stage, job.share = str(msg["stage"])[: P.STAGE_LEN - 1], float(msg.get("share", 0.0))
        elif "deps" in msg:
            self._prefetch(job, msg["deps"])
        elif "done" in msg:
            job.result = ("done", msg["done"])
        elif "fail" in msg:
            job.result = ("fail", msg["fail"], msg.get("reason", ""))

    def _prefetch(self, parent: Job, paths: list[str]) -> None:
        if self.stopping is not None:  # only what a process waits for
            return
        for path in paths:
            try:
                fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                st = os.fstat(fd)
                bid, code = store.elf_facts(fd) if stat.S_ISREG(st.st_mode) else (None, 0)
            except OSError:
                bid = None
            known = bid is None or bid in self.jobs or store.failure(self.root, bid) is not None
            if not known:
                copy = store.lookup_id(self.root, bid)
                known = copy is not None and not store.outdated(copy)
            if known:
                os.close(fd)
                continue
            job = self._new_job(bid, path, fd, st.st_size, code, PREFETCH, False)
            self.counts["prefetch"] += 1
            self.log("prefetch", job=job.id, name=path, build_id=bid, by=parent.id)
        self._schedule()

    def _drain(self, job: Job) -> None:
        """What an ended job still has in its pipe."""
        while job.reader >= 0:
            self._pipe(job)
            if job.reader >= 0 and not select_readable(job.reader):
                break

    def _ended(self, job: Job) -> None:
        try:
            _, status = os.waitpid(job.pid, 0)
            code = os.waitstatus_to_exitcode(status)
        except ChildProcessError:
            code = None
        self._drain(job)
        if job.result is None:
            if code is not None and code < 0:
                why = f"the rewrite was killed by signal {-code}" + (" (out of memory?)" if code == -9 else "")
                job.result = ("fail", "INTERNAL", why)
            else:
                kind = worker.EXIT_RESULT.get(code, "INTERNAL")
                job.result = ("done", "") if kind == "done" else ("fail", kind, f"the rewrite ended with status {code}")
        copy = store.lookup_id(self.root, job.build_id)
        if copy is not None and not store.outdated(copy):
            job.result = ("done", str(copy))  # also when its report was lost: the store decides
        elif job.result[0] == "done":
            job.result = ("fail", "INTERNAL", "the rewrite reported a copy the store does not have")
        self.sel.unregister(job.pidfd)
        os.close(job.pidfd)
        if job.reader >= 0:
            self.sel.unregister(job.reader)
            os.close(job.reader)
        os.close(job.fd)
        self.scheduler.drop(job)
        self.jobs.pop(job.build_id, None)
        ok = job.result[0] == "done"
        self.counts["done" if ok else "rewrite_failed"] += 1
        self.log("end", job=job.id, name=job.name, build_id=job.build_id, result=job.result[0],
                 code=None if ok else job.result[1], reason=None if ok else job.result[2],
                 seconds=round(time.monotonic() - job.started, 2), status=code)
        for w in job.waiters:
            self.waiting.pop(w.conn, None)
            self._answer(w, job.result)
        job.waiters.clear()
        self._schedule()

    def _refused(self, copy: Path, w: Waiter) -> str | None:
        return refused_by(copy, w.fmt, w.abi_min, w.abi_cur)

    def _answer(self, w: Waiter, result: tuple) -> None:
        if result[0] == "done":
            why = self._refused(Path(result[1]), w)
            if why is None:
                try:
                    fd = os.open(result[1], os.O_RDONLY | os.O_CLOEXEC)
                except OSError as exc:
                    self._final(w.conn, P.fail("INTERNAL", f"{result[1]}: {exc.strerror}", proto=w.proto))
                    return
                try:
                    self._final(w.conn, P.ok(proto=w.proto), fd)
                finally:
                    os.close(fd)
                return
            self._final(w.conn, P.fail("INTERFACE", why, proto=w.proto))
            return
        self._final(w.conn, P.fail(result[1], result[2], proto=w.proto))

    def _forget(self, job: Job) -> None:
        """A queued job no one needs any more (the service is stopping)."""
        self.scheduler.drop(job)
        self.jobs.pop(job.build_id, None)
        os.close(job.fd)

    # -- messages ------------------------------------------------------------------------------

    def _send(self, conn: socket.socket, data: bytes, fd: int | None = None) -> bool:
        try:
            P.send(conn, data, fd)
            return True
        except (BlockingIOError, InterruptedError):
            return False  # a client that does not read: PROGRESS is dropped
        except OSError:
            return False

    def _final(self, conn: socket.socket, data: bytes, fd: int | None = None) -> None:
        """The last message of a connection, which is closed (a client that could not take it
        finds the copy in the store: waitc.c)."""
        self._send(conn, data, fd)
        self._close(conn)

    def _close(self, conn: socket.socket) -> None:
        self.pending.pop(conn, None)
        self.waiting.pop(conn, None)
        try:
            self.sel.unregister(conn)
        except (KeyError, ValueError):
            pass
        conn.close()

    def _tick(self) -> None:
        now = time.monotonic()
        for conn, t in list(self.pending.items()):
            if now - t > REQUEST_PATIENCE:
                self._close(conn)
        self._schedule()
        for job in list(self.jobs.values()):
            if not job.waiters:
                continue
            pos = self.scheduler.position(job)
            stage = job.stage if job.pid else "queued"
            done = _overall(job.stage, job.share) if job.pid else 0.0
            for w in job.waiters:
                self._send(w.conn, P.progress(int(done * 1000), int(now - w.since), pos, stage, job.short,
                                              proto=w.proto))

    # -- stopping ------------------------------------------------------------------------------

    def _begin_stop(self, abort: bool, why: str, timeout: float | None = None) -> None:
        if self.stopping is not None:
            self.abort = self.abort or abort
            if abort:
                self._abort_jobs()
            return
        self.stopping = time.monotonic() + (timeout if timeout is not None else self.stop_timeout)
        self.abort = abort
        self.log("stop", why=why, abort=abort, waiting=len(self.waiting), running=len(self.scheduler.running))
        if self.listener.sock is not None:
            try:
                self.sel.unregister(self.listener.sock)
            except (KeyError, ValueError):
                pass
            self.listener.close()
        for conn in list(self.pending):
            self._close(conn)
        self._drop_unwaited()
        if abort:
            self._abort_jobs()
        else:
            self._schedule()

    def _drop_unwaited(self) -> None:
        """Stopping: a queued job no process waits for (prefetch, a client gone) is dropped."""
        for job in list(self.scheduler.queue):
            if not job.waiters:
                self._forget(job)

    def _abort_jobs(self) -> None:
        for job in list(self.scheduler.running.values()):
            try:
                os.kill(job.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    def _shutdown(self) -> None:
        for conn, job in list(self.waiting.items()):
            if self.abort:
                why = "bincfid stopped"
            elif job.pid:
                why = f"bincfid stopped; {job.short} is still being rewritten"
            else:  # still queued at the deadline: never started (the limits hold while stopping)
                why = f"bincfid stopped; {job.short} was not started"
            self._final(conn, P.fail("STOPPED", why))
        for conn in list(self.pending):
            self._close(conn)
        for job in list(self.scheduler.queue):
            self._forget(job)
        for job in list(self.scheduler.running.values()):  # they go on: only our ends close
            for fd in (job.pidfd, job.reader):
                if fd >= 0:
                    try:
                        self.sel.unregister(fd)
                    except (KeyError, ValueError):
                        pass
                    os.close(fd)
            if job.fd >= 0:
                os.close(job.fd)
        self.log("exit", running=[j.id for j in self.scheduler.running.values()], counts=self.counts)
        self.listener.close()
        if self.log_file is not None:
            self.log_file.close()
        self.sel.close()

    def status(self) -> dict:
        return {"pid": os.getpid(), "since": self.started, "store": str(self.root), "socket": self.listener.path,
                "activated": self.listener.activated, "made_by": abi.made_by(), "jobs": self.scheduler.jobs,
                "prefetch": self.prefetch, "stopping": self.stopping is not None,
                "running": [j.describe() for j in self.scheduler.running.values()],
                "queued": [j.describe() for j in self.scheduler.order()], "counts": self.counts}


def _overall(stage: str, share: float) -> float:
    """The share of a rewrite done, from its stage and the share of the stage (progress.STAGES)."""
    from bincfi.progress import STAGES

    before, own = STAGES.get(stage, (0.0, 0.0))
    return before + own * max(0.0, min(1.0, share))


def _fd_name(fd: int) -> str:
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return ""


def select_readable(fd: int) -> bool:
    import select

    try:
        return bool(select.select([fd], [], [], 0)[0])
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return False
        raise
