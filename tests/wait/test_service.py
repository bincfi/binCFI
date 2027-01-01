# SPDX-License-Identifier: BSD-2-Clause
"""bincfid by itself, through a Python client of its protocol (client.py): requests and their
answers, done-once, the failure cache, prefetch, and the service stopping at any time
(docs/design.md, M6). The loader's side is in test_wait.py."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from bincfi import store
from bincfi.daemon import protocol as P
from bincfi.rewrite.sites import RewrittenModule
from tests.wait import client
from tests.wait.conftest import BINCFI, Service, clean_env, jobs_done, need_sudo, system_lib

SMALL = "libz.so.1"  # rewritten in under a second
MEDIUM = "libsqlite3.so.0"  # several seconds: time to act while its job runs


def _ok_copy(answer: client.Answer, root: Path) -> Path:
    assert answer.ok, f"no copy: {answer.final}"
    path = Path(answer.copy_path())
    assert path.parent.parent.parent == root, path
    answer.close()
    return path


def test_rewrite_then_hit(service):
    lib = system_lib(SMALL)
    a = client.request(service.sock, lib, service.root)
    assert a.replies[0].type == P.ACCEPTED
    copy = _ok_copy(a, service.root)
    m = RewrittenModule.from_path(copy)
    assert m.build_id == store.read_build_id(lib)
    meta = store.read_meta(service.root, m.build_id)
    assert meta["paths"] == [lib] and meta["copy"]["made_by"]
    again = client.request(service.sock, lib, service.root)
    assert [r.type for r in again.replies] == [P.OK]  # from the store, no job
    assert _ok_copy(again, service.root) == copy
    answers = [e["answer"] for e in service.events("request")]
    assert answers == ["queued", "hit"]


def test_requests_refused(service, assemble):
    lib = system_lib(SMALL)
    cases = {
        "STORE": dict(store="/tmp"),
        "INTERFACE": dict(fmt=3),
        "VERSION": dict(proto=P.PROTO_CUR + 7),
        "INTERNAL": dict(build_id="00" * 20),  # not what the descriptor holds
    }
    for code, fields in cases.items():
        a = client.request(service.sock, lib, service.root, **fields)
        assert a.final.type == P.FAIL and a.final.code == code, (code, a.final)
    nobid = assemble(".globl f\nf: ret\n", kind="shared")
    a = client.request(service.sock, str(nobid), service.root)
    assert a.final.code == "NOBUILDID"
    s = client.connect(service.sock)
    lo, hi = client.loader_ranges()
    P.send(s, P.Request(kind=P.LIB, store=str(service.root), abi_min=lo, abi_cur=hi).pack())  # no descriptor
    assert client.receive_all(s).final.code == "BADREQ"
    assert not list(store.copies(service.root))


def test_interface_refused_is_kept(service):
    """A copy the requesting loader would refuse: FAIL INTERFACE, and the copy stays."""
    lib = system_lib(SMALL)
    lo, hi = client.loader_ranges()
    old = bytes(max(0, v - 1) if v else 0 for v in hi)
    a = client.request(service.sock, lib, service.root, abi_cur=old)
    assert a.final.code == "INTERFACE", a.final
    assert "install-loader" in a.final.reason
    assert store.lookup(service.root, lib) is not None


KCFI_LIB = r"""
    .globl g
g:  lea f(%rip), %rax
    mov $0xfffaf86c, %r10d
    add -4(%rax), %r10d
    je 1f
    ud2
1:  jmp *%rax
    .p2align 4
    .fill 11, 1, 0x90
    mov $0x00050794, %eax
f:  ret
"""


def test_failure_cache(service, assemble):
    """A module binCFI refuses (kCFI, docs/cases.md RW-6) fails once, is remembered, and is
    tried again after `store forget`."""
    lib = str(assemble(KCFI_LIB, kind="shared", ldflags=("--build-id",)))
    first = client.request(service.sock, lib, service.root)
    assert first.final.code == "REWRITE" and "kCFI" in first.final.reason, first.final
    bid = store.read_build_id(lib)
    assert store.failure(service.root, bid) is not None
    t0 = time.monotonic()
    second = client.request(service.sock, lib, service.root)
    assert time.monotonic() - t0 < 0.1
    assert second.final.code == "REWRITE" and second.final.reason.startswith("remembered: ")
    assert [r.type for r in second.replies] == [P.FAIL]
    out = subprocess.run([str(BINCFI), "store", "forget", lib, "--store", str(service.root)], capture_output=True,
                         text=True, env=clean_env())
    assert out.returncode == 0, out.stderr
    assert store.failure(service.root, bid) is None
    third = client.request(service.sock, lib, service.root)
    assert third.final.code == "REWRITE" and not third.final.reason.startswith("remembered")
    assert [e["answer"] for e in service.events("request")] == ["queued", "fail", "queued"]


def test_done_once(service):
    """8 processes ask for the same module at once: one rewrite, 7 joined, the same copy."""
    lib = system_lib("libm.so.6")
    answers: list[client.Answer] = [None] * 8
    socks = [client.connect(service.sock) for _ in answers]
    for s in socks:
        client.send_request(s, lib, service.root)

    def get(i):
        answers[i] = client.receive_all(socks[i])

    threads = [threading.Thread(target=get, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    copies = {_ok_copy(a, service.root) for a in answers}
    assert len(copies) == 1
    got = sorted(e["answer"] for e in service.events("request"))
    assert got == ["joined"] * 7 + ["queued"], got
    assert len(service.events("job")) == 1
    assert any(r.type == P.PROGRESS for a in answers for r in a.replies), "no heartbeat during a 3 s rewrite"


def test_hangup_keeps_the_job(service):
    """A client that goes away leaves the job running: the copy is in the store after."""
    lib = system_lib(MEDIUM)
    s = client.connect(service.sock)
    client.send_request(s, lib, service.root)
    data, fds = P.receive(s)
    assert P.unpack_reply(data, fds).type == P.ACCEPTED
    s.close()
    service.wait_for(lambda: service.events("end"), timeout=180)
    assert service.events("end")[0]["result"] == "done"
    assert store.lookup(service.root, lib) is not None


def test_prefetch(wait_dir):
    """A request's module reports what it loads; the misses are rewritten at once, and a later
    request for one of them is a hit or joins its job."""
    svc = Service(wait_dir / "store", str(wait_dir / "s.sock"))
    root = svc.root
    libc = system_lib("libc.so.6")
    _seed_libc(root, libc)
    svc.start()
    try:
        png = system_lib("libpng16.so.16")
        a = client.request(svc.sock, png, root)
        _ok_copy(a, root)
        prefetched = {Path(e["name"]).name for e in svc.events("prefetch")}
        assert {"libz.so.1", "libm.so.6"} <= prefetched, prefetched
        assert "libc.so.6" not in prefetched  # in the store already
        b = client.request(svc.sock, system_lib("libz.so.1"), root)
        _ok_copy(b, root)
        assert svc.events("request")[-1]["answer"] in ("hit", "joined")
    finally:
        svc.stop()


def _seed_libc(root: Path, libc: str) -> None:
    """libc's copy from the session's runtime store if it has one (26 s to make)."""
    import glob

    bid = store.read_build_id(libc)
    for cand in glob.glob(f"/tmp/pytest-of-{os.getenv('USER', '*')}/pytest-*/cfi-runtime*/store"):
        found = store.lookup_id(cand, bid)
        if found is not None and not store.outdated(found):
            dst = store.path_for(root, bid)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(found, dst)
            return
    store.put(root, libc)


def test_service_killed_mid_job(service):
    """SIGKILL of the service while it rewrites: the job finishes and the copy lands in the
    store; the module's lock shows the job working meanwhile (the client's fallback)."""
    lib = system_lib(MEDIUM)
    s = client.connect(service.sock)
    client.send_request(s, lib, service.root)
    service.wait_for(lambda: service.events("job"))
    job_pid = service.events("job")[0]["pid"]
    bid = store.read_build_id(lib)
    # held from before the job is logged: the service takes it and the job inherits it, so a
    # service killed right after the fork leaves no moment without it (seen in ubuntu22.04's root)
    assert store.locked(store.lock_path(service.root, bid)), "the job is logged before its lock is held"
    service.kill(signal.SIGKILL)
    data, _ = P.receive(s)
    while data:  # ACCEPTED, maybe PROGRESS, then the end of the connection
        data, _ = P.receive(s)
    assert store.locked(store.lock_path(service.root, bid)), "the job's lock is not held after the service died"
    assert os.path.exists(f"/proc/{job_pid}")
    jobs_done(service.root, 180)
    copy = store.lookup(service.root, lib)
    assert copy is not None and not store.outdated(copy)
    assert not store.failure(service.root, bid)


def test_lock_held_from_the_fork(wait_dir):
    """A service killed right after it forks a job leaves no moment without the module's lock:
    the service takes it before the fork and the job inherits it. Before, the job took it
    itself, after reporting its dependencies, and a client whose service died in between was
    denied while the job went on (ubuntu22.04's root). strace holds the job at its first
    system call of its own, setsid, for 3 s."""
    if not shutil.which("strace"):
        pytest.skip("needs strace")
    lib = system_lib(MEDIUM)
    bid = store.read_build_id(lib)
    hold = ("strace", "-f", "-qq", "-o", "/dev/null", "--seccomp-bpf", "-e", "trace=setsid",
            "-e", "inject=setsid:delay_enter=3000000")
    svc = Service(wait_dir / "store", str(wait_dir / "s.sock"), "--no-prefetch", prefix=hold)
    svc.start()
    try:
        s = client.connect(svc.sock)
        client.send_request(s, lib, svc.root)
        job = svc.wait_for(lambda: svc.events("job"))[0]
        assert store.locked(store.lock_path(svc.root, bid)), "the job is logged before its lock is held"
        svc.kill(signal.SIGKILL)  # the service; strace goes on holding the job
        assert store.locked(store.lock_path(svc.root, bid)), "the lock went with the service"
        assert os.path.exists(f"/proc/{job['pid']}")
        jobs_done(svc.root, 180)
        copy = store.lookup(svc.root, lib)
        assert copy is not None and not store.outdated(copy)
    finally:
        svc.stop()


# bincfid with os.pidfd_open changed by `{}` first
CHANGED = f"""#!{sys.executable}
import os, sys
{{}}
from bincfi.cli import main
sys.exit(main())
"""


def _changed_service(wait_dir: Path, monkeypatch, change: str) -> Service:
    script = wait_dir / "bincfid"
    script.write_text(CHANGED.format(change))
    script.chmod(0o755)
    monkeypatch.setattr("tests.wait.conftest.BINCFI", script)
    return Service(wait_dir / "store", str(wait_dir / "s.sock"), "--no-prefetch").start()


def test_python_without_pidfd_open(wait_dir, monkeypatch):
    """docs/cases.md DEP-16: a Python built without os.pidfd_open (uv's before 3.12.13, 3.13.14, 3.14.6)."""
    svc = _changed_service(wait_dir, monkeypatch, "vars(os).pop('pidfd_open', None)")
    try:
        lib = system_lib(SMALL)
        _ok_copy(client.request(svc.sock, lib, svc.root), svc.root)
        assert not svc.events("internal")
        assert svc.events("end")[0]["status"] == 0  # its exit was seen
    finally:
        svc.stop()


def test_job_that_cannot_start(wait_dir, monkeypatch):
    """Starting a job fails: every request is answered (the second used to join the dead job and
    wait for ever), no process or lock is left, and once it works the module is rewritten."""
    flag = wait_dir / "broken"
    flag.touch()
    svc = _changed_service(wait_dir, monkeypatch, f"""
real = getattr(os, "pidfd_open", None)
def pidfd_open(pid):
    if os.path.exists({str(flag)!r}):
        raise PermissionError(1, "no pidfd")
    return real(pid)
if real: os.pidfd_open = pidfd_open
""")
    try:
        if not hasattr(os, "pidfd_open"):
            pytest.skip("this Python has no os.pidfd_open to break")
        lib = system_lib(SMALL)
        for _ in range(2):
            a = client.request(svc.sock, lib, svc.root, timeout=20)
            assert a.final.code == "INTERNAL" and "could not start" in a.final.reason, a.final
        assert [e["answer"] for e in svc.events("request")] == ["queued", "queued"]
        assert not Path(f"/proc/{svc.pid}/task/{svc.pid}/children").read_text().split()
        bid = store.read_build_id(lib)
        assert not store.locked(store.lock_path(svc.root, bid)) and store.failure(svc.root, bid) is None
        flag.unlink()
        _ok_copy(client.request(svc.sock, lib, svc.root), svc.root)
    finally:
        svc.stop()


def test_job_killed_is_not_a_failure(service):
    """The job killed (as by the OOM killer): FAIL INTERNAL, no failure-cache entry, and the
    next request rewrites the module."""
    lib = system_lib(MEDIUM)
    s = client.connect(service.sock)
    client.send_request(s, lib, service.root)
    service.wait_for(lambda: service.events("job"))
    os.kill(service.events("job")[0]["pid"], signal.SIGKILL)
    a = client.receive_all(s)
    assert a.final.code == "INTERNAL" and "signal 9" in a.final.reason, a.final
    bid = store.read_build_id(lib)
    assert store.failure(service.root, bid) is None
    b = client.request(service.sock, lib, service.root, timeout=180)
    _ok_copy(b, service.root)
    assert [e["answer"] for e in service.events("request")] == ["queued", "queued"]


@pytest.mark.parametrize("abort", [False, True])
def test_stop_while_waiting(service, abort):
    """`daemon stop`: the clients waiting now get their copies; `--abort`: FAIL STOPPED, the job
    ends and removes its unfinished file."""
    lib = system_lib(MEDIUM)
    s = client.connect(service.sock)
    client.send_request(s, lib, service.root)
    service.wait_for(lambda: service.events("job"))
    words = [str(BINCFI), "daemon", "stop", "--socket", service.sock, "--store", str(service.root), "--timeout", "120"]
    out = subprocess.run(words + (["--abort"] if abort else []), capture_output=True, text=True, env=clean_env(),
                         timeout=180)
    assert out.returncode == 0, out.stderr
    a = client.receive_all(s)
    if abort:
        assert a.final.code == "STOPPED", a.final
        jobs_done(service.root, 30)
        assert store.lookup(service.root, lib) is None
        assert not list((service.root / store.FORMAT_DIR).glob("*/.*"))  # no unfinished file left
    else:
        _ok_copy(a, service.root)
    assert service.proc.wait(10) == 0
    assert not os.path.exists(service.sock)
    if abort:
        assert "1 running rewrite was ended" in out.stdout, out.stdout


def _stop(service: Service, *extra: str) -> subprocess.CompletedProcess:
    words = [str(BINCFI), "daemon", "stop", "--socket", service.sock, "--store", str(service.root), *extra]
    return subprocess.run(words, capture_output=True, text=True, env=clean_env(), timeout=240)


@pytest.mark.parametrize("deadline", [False, True])
def test_stop_keeps_the_limits(wait_dir, deadline):
    """Stopping starts a queued job only within the limits (`-j 1` here), when room frees; a
    job still queued at the stop's deadline is never started, and its clients get FAIL
    STOPPED. Before (PR #37's review), every queued job with waiters started at once, whatever
    `-j` and the memory."""
    svc = Service(wait_dir / "store", str(wait_dir / "s.sock"), "--no-prefetch", "-j", "1")
    svc.start()
    try:
        first, second = system_lib(MEDIUM), system_lib(SMALL)
        a = client.connect(svc.sock)
        client.send_request(a, first, svc.root)
        svc.wait_for(lambda: svc.events("job"))
        b = client.connect(svc.sock)
        client.send_request(b, second, svc.root)
        svc.wait_for(lambda: len(svc.events("request")) == 2)
        out = _stop(svc, "--timeout", "1" if deadline else "120")
        assert out.returncode == 0, out.stderr
        ra, rb = client.receive_all(a), client.receive_all(b)
        assert svc.proc.wait(30) == 0
        jobs = svc.events("job")
        if deadline:
            assert len(jobs) == 1, f"the queued job was started while stopping: {jobs}"
            assert ra.final.code == "STOPPED" and "still being rewritten" in ra.final.reason, ra.final
            assert rb.final.code == "STOPPED" and "was not started" in rb.final.reason, rb.final
            jobs_done(svc.root, 180)
            assert store.lookup(svc.root, first) is not None
            assert store.lookup(svc.root, second) is None
        else:
            _ok_copy(ra, svc.root)
            _ok_copy(rb, svc.root)
            events = svc.events()
            ended = next(i for i, e in enumerate(events) if e["event"] == "end" and e["job"] == jobs[0]["job"])
            started = next(i for i, e in enumerate(events) if e["event"] == "job" and e["job"] == jobs[1]["job"])
            assert started > ended, "two jobs ran at once under -j 1 while stopping"
    finally:
        svc.stop()


FAKE_SERVICE = """
import fcntl, os, socket, sys, time
lock = open(sys.argv[1] + ".lock", "w")
fcntl.flock(lock, fcntl.LOCK_EX)
lock.write(str(os.getpid()))
lock.flush()
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.bind(sys.argv[1])
s.listen(8)
print("ready", flush=True)
time.sleep(300)
"""


@pytest.mark.parametrize("rewriting", [True, False])
def test_stop_abort_unanswered(wait_dir, rewriting):
    """A service that does not answer the stop request is stopped with SIGTERM, which lets its
    rewrites go on: `daemon stop --abort` says so, and fails while a module's lock is held (a
    rewrite may run). Before (PR #37's review), it reported the rewrites ended."""
    sock = str(wait_dir / "s.sock")
    root = wait_dir / "store"
    fake = subprocess.Popen([sys.executable, "-I", "-c", FAKE_SERVICE, sock], stdout=subprocess.PIPE, text=True)
    lock = None
    try:
        assert fake.stdout.readline().strip() == "ready"
        if rewriting:
            lock = store.take_module_lock(root, "ab" * 20)
            assert lock is not None
        out = _stop(Service(root, sock), "--abort")
        assert fake.wait(30) == -signal.SIGTERM
    finally:
        if lock is not None:
            os.close(lock)
        if fake.poll() is None:
            fake.kill()
            fake.wait()
    assert "did not answer the stop request" in out.stdout + out.stderr, out
    if rewriting:
        assert out.returncode == 1, out
        assert "--abort was not carried out" in out.stderr, out.stderr
    else:
        assert out.returncode == 0, out
        assert "no rewrite was running" in out.stdout, out.stdout


def test_refuses_another_uid(service):
    """The service answers only its own user (SO_PEERCRED), even through an open socket."""
    need_sudo()
    d = Path(service.sock).parent
    os.chmod(d, 0o755)
    os.chmod(service.sock, 0o666)
    try:
        code = ("import socket\ns = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.settimeout(10)\n"
                f"s.connect({service.sock!r}); s.send(b'x' * 8)\n"
                "try: print(len(s.recv(100)))\nexcept ConnectionResetError: print(0)")
        out = subprocess.run(["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", code], capture_output=True,
                             text=True, timeout=30)
        assert out.stdout.strip() == "0", out  # closed without an answer
        assert service.events("refused")
    finally:
        os.chmod(d, 0o700)


def test_one_service_per_socket_and_store(service, wait_dir):
    other = Service(service.root, str(wait_dir / "t.sock"), "--no-prefetch")
    proc = subprocess.run([str(BINCFI), "daemon", "run", "--store", str(service.root), "--socket", other.sock],
                          capture_output=True, text=True, env=clean_env(), timeout=30)
    assert proc.returncode == 1 and "another bincfid serves the store" in proc.stderr
    proc = subprocess.run([str(BINCFI), "daemon", "run", "--store", str(wait_dir / "s2"), "--socket", service.sock],
                          capture_output=True, text=True, env=clean_env(), timeout=30)
    assert proc.returncode == 1 and "already runs" in proc.stderr
    out = subprocess.run([str(BINCFI), "store", "gc", "--store", str(service.root)], capture_output=True, text=True,
                         env=clean_env())
    assert out.returncode != 0 and "bincfid" in out.stderr


def test_leftover_socket_and_startup_cleanup(wait_dir):
    """A socket file left by a crash is replaced; start-up removes unfinished copies no writer
    holds, and leaves those of a job still running."""
    root = wait_dir / "store"
    sock = str(wait_dir / "s.sock")
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    stale.bind(sock)
    stale.close()
    base = root / store.FORMAT_DIR / "ab"
    base.mkdir(parents=True)
    dead = base / ".cdef0123.x1"
    dead.write_bytes(b"x")
    busy = base / ".ef012345.x2"
    busy.write_bytes(b"x")
    with store.module_lock(root, "abef012345"):
        svc = Service(root, sock, "--no-prefetch").start()
        try:
            assert not dead.exists() and busy.exists()
            lib = system_lib(SMALL)
            _ok_copy(client.request(sock, lib, root), root)
        finally:
            svc.stop()


def test_daemon_commands(wait_dir):
    root = wait_dir / "store"
    sock = str(wait_dir / "s.sock")
    common = ["--store", str(root), "--socket", sock]

    def bincfi(*words, timeout=60):
        return subprocess.run([str(BINCFI), "daemon", *words, *common], capture_output=True, text=True,
                              env=clean_env(), timeout=timeout)

    assert bincfi("status").returncode == 3
    out = bincfi("start", "--no-prefetch")
    assert out.returncode == 0 and "started" in out.stdout, out
    try:
        assert "already runs" in bincfi("start").stdout
        lib = system_lib(SMALL)
        _ok_copy(client.request(sock, lib, root), root)
        st = bincfi("status")
        assert st.returncode == 0 and "1 rewritten" in st.stdout, st.stdout
        log = bincfi("log")
        assert "request" in log.stdout and "end" in log.stdout
    finally:
        out = bincfi("stop")
    assert out.returncode == 0 and "stopped" in out.stdout, out
    assert bincfi("status").returncode == 3


def test_socket_activation(wait_dir):
    """systemd-socket-activate starts the service at the first request (as the socket unit)."""
    tool = shutil.which("systemd-socket-activate")
    if tool is None:
        pytest.skip("needs systemd-socket-activate")
    root = wait_dir / "store"
    sock = str(wait_dir / "s.sock")
    proc = subprocess.Popen([tool, "--seqpacket", "-l", sock, str(BINCFI), "daemon", "run", "--store", str(root),
                             "--no-prefetch"], env=clean_env(), stderr=open(wait_dir / "err", "w"), start_new_session=True)
    try:
        Service(root, sock).wait_for(lambda: os.path.exists(sock), timeout=10)
        lib = system_lib(SMALL)
        _ok_copy(client.request(sock, lib, root), root)
        start = Service(root, sock).events("start")
        assert start and start[0]["activated"] is True
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(30)


def test_original_replaced_during_the_job(service, tmp_path):
    """The job rewrites what the requester opened, even when the path is replaced by rename
    meanwhile (no snapshot: the descriptor holds the old inode)."""
    a = tmp_path / "liba.so"
    shutil.copy2(system_lib(MEDIUM), a)
    bid = store.read_build_id(a)
    s = client.connect(service.sock)
    client.send_request(s, str(a), service.root)
    service.wait_for(lambda: service.events("job"))
    other = tmp_path / "other.so"
    shutil.copy2(system_lib(SMALL), other)
    os.replace(other, a)  # as dpkg does
    copy = _ok_copy(client.receive_all(s), service.root)
    assert RewrittenModule.from_path(copy).build_id == bid
