# SPDX-License-Identifier: BSD-2-Clause
"""One rewrite of bincfid: a process forked by the service (docs/design.md, M6, "The service
stopping at any time").

A job is not tied to the service's life. It runs in a session of its own, with no death signal,
and keeps only its own descriptors: the original's, received from the requesting process, and
the pipe it reports on. So a service that is killed, crashes or restarts loses nothing: the job
finishes and its copy lands in the store. It holds the module's lock from before its start to
its end (the service takes it and the job inherits it: store.take_module_lock), which is how a
waiting process and the next service see that it still works; if another writer held it, the
job waits for it (store.module_lock). It enforces its own limits, since no one may be left to stop it: RLIMIT_AS (the memory
estimate times 4, at least 4 GiB) and a wall-clock alarm (ten times the expected time, at least
10 minutes).

The original is read once, by `pread` through the received descriptor, and every later use works
on those bytes (no snapshot: user, 2026-12-28). Never `read()`: the descriptor shares its file
offset with the requesting ld.so, which reads it after a failed wait (open_verify).

It reports JSON lines on its pipe, dropped when the pipe is full or gone (only the store matters):
  {"deps": [path, ...]}          what the module loads (deploy.dependencies), for prefetching
  {"stage": name, "share": f}    progress (rewrite(stage=)), at most every STAGE_EVERY
  {"done": copy}                 the copy is in the store
  {"fail": code, "reason": text} protocol.FAILS' code
and exits with RESULT_EXIT's status, so that the service knows the result if no line arrived.

Only a rewrite error (the rewriter refused or raised) goes into the failure cache, written here
under the module's lock. A job killed by a signal (the OOM killer, `stop --abort`), stopped by its
alarm, short of memory or of disk space writes none: the next request tries again.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import resource
import signal
import subprocess
import time
from pathlib import Path

from bincfi import deploy, store

MIN_AS = 4 << 30
AS_FACTOR = 4
MIN_SECONDS = 600
SECONDS_PER_CODE_BYTE = 15e-6  # libc: 1.6 MB of code in 26 s (2026-12-27)
TIME_FACTOR = 10
RESULT_EXIT = {"done": 0, "REWRITE": 3, "NOSPACE": 4, "TIMEOUT": 5, "INTERNAL": 6}
EXIT_RESULT = {v: k for k, v in RESULT_EXIT.items()}


def limits(estimate: int, code: int) -> tuple[int, int]:
    """(RLIMIT_AS bytes, seconds) of a job."""
    return max(MIN_AS, AS_FACTOR * estimate), int(max(MIN_SECONDS, TIME_FACTOR * (1 + SECONDS_PER_CODE_BYTE * code)))


class _Alarm(BaseException):
    pass


class _Stopped(BaseException):
    pass


def _keep_only(keep: set[int]) -> None:
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd > 2 and fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_all(fd: int, size: int) -> bytes:
    parts, off = [], 0
    while off < size:
        chunk = os.pread(fd, min(size - off, 1 << 24), off)
        if not chunk:
            break
        parts.append(chunk)
        off += len(chunk)
    return b"".join(parts)


def run(fd: int, wfd: int, root: Path, build_id: str, name: str, estimate: int, code: int,
        options: dict, prefetch: bool, lock: int | None = None) -> None:
    """The job, in the child just forked; `lock` holds the module's lock, or None. Never returns."""
    status = RESULT_EXIT["INTERNAL"]
    try:
        os.setsid()
        for s in (signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, _stop)
        signal.signal(signal.SIGALRM, _alarm)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_SETMASK, set())
        # Descriptors 0-2 go to /dev/null (an `as` message is in the exception); every other
        # one but ours is closed: the listening socket, the service's locks, other requests.
        fd, wfd = os.dup(fd) if fd < 3 else fd, os.dup(wfd) if wfd < 3 else wfd
        if lock is not None and lock < 3:
            lock = os.dup(lock)  # the same open file: the lock stays
        _keep_only({fd, wfd} | ({lock} if lock is not None else set()))
        null = os.open("/dev/null", os.O_RDWR)
        for i in range(3):
            os.dup2(null, i)
        if null > 2:
            os.close(null)
        os.set_blocking(wfd, False)
        for k in [k for k in os.environ if k.startswith("BINCFI_")]:  # `as`, ld.so --list: no waiting
            del os.environ[k]
        try:
            Path("/proc/self/oom_score_adj").write_text("1000")  # the first the OOM killer takes
        except OSError:
            pass
        status = _job(fd, wfd, root, build_id, name, estimate, code, options, prefetch, lock)
    except BaseException:
        pass
    os._exit(status)


def _stop(signum, frame):
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    raise _Stopped()


def _alarm(signum, frame):
    raise _Alarm()


def _job(fd, wfd, root, build_id, name, estimate, code, options, prefetch, lock=None) -> int:
    def say(obj) -> None:
        try:
            os.write(wfd, (json.dumps(obj) + "\n").encode())
        except OSError:  # full (the service is stopped) or gone: only the store matters
            pass

    def fail(code_name: str, reason: str) -> int:
        say({"fail": code_name, "reason": reason})
        return RESULT_EXIT[code_name]

    space, seconds = limits(estimate, code)
    resource.setrlimit(resource.RLIMIT_AS, (space, space))
    signal.alarm(seconds)
    if prefetch and store.read_build_id(name) == build_id:  # the path still holds this module
        try:
            say({"deps": [str(p) for _, p in deploy.dependencies(Path(name)) if p is not None]})
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    sent = [0.0, ""]

    def stage(what: str, share: float) -> None:
        now = time.monotonic()
        if what != sent[1] or now - sent[0] >= deploy.STAGE_EVERY:
            sent[:] = now, what
            say({"stage": what, "share": share})

    try:
        held = (contextlib.nullcontext(True) if lock is not None
                else store.module_lock(root, build_id, waiting=lambda: stage("waiting", 0.0)))
        with held:
            dst = store.lookup_id(root, build_id)
            if dst is not None and not store.outdated(dst):  # published while it waited
                say({"done": str(dst)})
                return RESULT_EXIT["done"]
            st = os.fstat(fd)
            data = _read_all(fd, st.st_size)
            if store.elf_facts_of(data)[0] != build_id:
                return fail("INTERNAL", f"{name} changed while it waited (written in place)")
            try:
                dst = store.put(root, name, data=data, mode=st.st_mode, locked=True, stage=stage, **options)
            except (_Alarm, _Stopped, MemoryError, OSError):
                raise
            except subprocess.CalledProcessError as exc:
                if exc.returncode < 0:  # `as` or `ld` killed: not the module's fault
                    return fail("INTERNAL", f"{exc.cmd[0]} killed by signal {-exc.returncode}")
                return _rewrite_failed(root, build_id, name, data, exc, fail)
            except Exception as exc:  # the rewriter refused or raised: remembered
                return _rewrite_failed(root, build_id, name, data, exc, fail)
            say({"done": str(dst)})
            return RESULT_EXIT["done"]
    except _Alarm:
        return fail("TIMEOUT", f"no copy after {seconds} s")
    except MemoryError:
        return fail("INTERNAL", f"out of memory (limit {space >> 30} GiB)")
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            return fail("NOSPACE", f"the store's disk is full ({exc.strerror})")
        return fail("INTERNAL", str(exc))


def _rewrite_failed(root, build_id, name, data, exc, fail) -> int:
    import hashlib

    reason = str(exc).strip().splitlines()[-1] if str(exc).strip() else type(exc).__name__
    for prefix in (f"{name}: ", f"{os.path.realpath(name)}: "):  # the loader's message names the module
        reason = reason.removeprefix(prefix)
    try:
        store.record_failure(root, build_id, reason, name, hashlib.sha256(data).hexdigest())
    except OSError:
        pass
    return fail("REWRITE", reason)
