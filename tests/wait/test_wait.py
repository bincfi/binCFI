# SPDX-License-Identifier: BSD-2-Clause
"""Wait mode, whole process (docs/design.md, M6): BINCFI_UNINSTRUMENTED=wait, a store that has
only libc, and a bincfid that makes the rest while the process waits.

D1 (user, 2026-12-28): a module whose original exists and of which no copy can be had denies
the process before it is mapped, with the reason; a module that does not exist, or that ld.so
rejects, behaves exactly as without binCFI. The service may stop at any time with minimum
impact: a waiting process takes the copy its job publishes, and a store hit never connects."""

from __future__ import annotations

import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from bincfi import store
from bincfi.daemon import protocol as P
from tests.conftest import SYSTEM_LIBC
from tests.system import GLIBC_COMPANIONS, system_prog
from tests.wait import client
from tests.wait.conftest import Service, clean_env, jobs_done, need_sudo, system_lib
from tests.wait.test_service import KCFI_LIB

SYSTEM_LOADER = Path("/lib64/ld-linux-x86-64.so.2")
SLOW = "libzstd.so.1"  # needs libc only, and its rewrite takes seconds: time to act meanwhile
SLOW_NAME = "libzstd"

DL_C = r"""
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        void *h = dlopen(argv[i], RTLD_NOW);
        printf("%s: %s\n", argv[i], h ? "loaded" : dlerror());
        fflush(stdout);
    }
    return 0;
}
"""

CTOR_C = r"""
#include <unistd.h>
__attribute__((constructor)) static void ctor(void) { if (write(1, "CTOR\n", 5) < 0) _exit(9); }
int ctor_lib(void) { return 7; }
"""

NEEDS_C = r"""
int ctor_lib(void);
int main(void) { return ctor_lib() == 7 ? 0 : 1; }
"""

EXECVP_C = r"""
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    execvp(argv[1], argv + 1);
    printf("execvp %s: %s\n", argv[1], strerror(errno));
    return 3;
}
"""

HELLO_STATIC = r"""
    .globl _start
_start:
    mov $1, %edi
    lea msg(%rip), %rsi
    mov $6, %edx
    mov $1, %eax
    syscall
    mov $0, %edi
    mov $60, %eax
    syscall
    .section .rodata
msg: .ascii "hello\n"
"""


@pytest.fixture(scope="module")
def progs(tmp_path_factory):
    """The test programs, compiled once (gcc gives them build-ids)."""
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    d = tmp_path_factory.mktemp("waitprogs")
    out = {}
    for name, src, extra in (("dl", DL_C, ["-ldl"]), ("execvp", EXECVP_C, [])):
        (d / f"{name}.c").write_text(src)
        subprocess.run(["gcc", "-O1", "-o", d / name, d / f"{name}.c", *extra], check=True)
        out[name] = d / name
    (d / "ctor.c").write_text(CTOR_C)
    subprocess.run(["gcc", "-O1", "-shared", "-fPIC", "-Wl,--build-id", "-o", d / "libctor.so", d / "ctor.c"],
                   check=True)
    out["libctor"] = d / "libctor.so"
    (d / "needs.c").write_text(NEEDS_C)
    subprocess.run(["gcc", "-O1", "-o", d / "needs", d / "needs.c", f"-L{d}", "-lctor", f"-Wl,-rpath,{d}"],
                   check=True)
    out["needs"] = d / "needs"
    # a program whose DT_NEEDED library is gone
    gone = d / "gone"
    gone.mkdir()
    shutil.copy2(d / "libctor.so", gone / "libctor.so")
    subprocess.run(["gcc", "-O1", "-o", d / "needs_gone", d / "needs.c", f"-L{gone}", "-lctor", f"-Wl,-rpath,{gone}"],
                   check=True)
    shutil.rmtree(gone)
    out["needs_gone"] = d / "needs_gone"
    out["notelf"] = d / "notelf.so"
    out["notelf"].write_text("not an ELF file\n")
    return out


@pytest.fixture(scope="module")
def debug_loader(tmp_path_factory):
    """A loader that honours BINCFI_DEBUG_HEARTBEAT (rewritten with --debug-options)."""
    from bincfi.rewrite.rewriter import rewrite

    d = tmp_path_factory.mktemp("dbgld")
    rewrite(SYSTEM_LOADER, d / "ld.dbg", debug_options=True)
    return d / "ld.dbg"


class WaitRuntime:
    """A store seeded with the session's rewritten libc, a bincfid on it, and wait mode.

    libc (and the glibc companions of older systems) only: the session store also holds what
    earlier tests put there, which would turn this module's misses into hits."""

    def __init__(self, cfi_runtime, d: Path, *options: str):
        self.rt = cfi_runtime
        self.dir = d
        self.root = d / "store"
        for lib in (SYSTEM_LIBC, *GLIBC_COMPANIONS):
            bid = store.read_build_id(lib)
            dst = store.path_for(self.root, bid)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(store.path_for(cfi_runtime.store, bid), dst)
        self.sock = str(d / "s.sock")
        self.service = Service(self.root, self.sock, "--loader", str(cfi_runtime.short_loader), *options)

    def env(self, **extra: str) -> dict[str, str]:
        return clean_env(BINCFI_UNINSTRUMENTED="wait", BINCFI_STORE=str(self.root), BINCFI_SOCKET=self.sock,
                         BINCFI_LOG="stderr", **extra)

    def run(self, argv, loader: Path | None = None, timeout: float = 300, **extra) -> subprocess.CompletedProcess:
        return subprocess.run([str(loader or self.rt.loader), *map(str, argv)], env=self.env(**extra),
                              capture_output=True, text=True, timeout=timeout)

    def start(self, argv, loader: Path | None = None, **extra) -> subprocess.Popen:
        return subprocess.Popen([str(loader or self.rt.loader), *map(str, argv)], env=self.env(**extra),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def requests(self) -> list[dict]:
        return self.service.events("request")

    def own(self, *programs: Path) -> None:
        """Copies of the test programs in the store (made here, not by the service)."""
        for p in programs:
            store.put(self.root, p, loader=str(self.rt.short_loader))


@pytest.fixture
def wrt(cfi_runtime, wait_dir):
    w = WaitRuntime(cfi_runtime, wait_dir)
    w.service.start()
    yield w
    w.service.stop()


@pytest.fixture
def wrt_down(cfi_runtime, wait_dir):
    """Wait mode with no service running."""
    return WaitRuntime(cfi_runtime, wait_dir)


def original(argv, **kw) -> subprocess.CompletedProcess:
    return subprocess.run([str(a) for a in argv], capture_output=True, text=True, env=clean_env(), timeout=60, **kw)


def binCFI_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.startswith("binCFI:")]


def without_binCFI(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.startswith("binCFI:"))


# -- an empty store, the service running ------------------------------------------------------


def test_empty_store_program(wrt):
    """ls from a store with libc only: its modules are made while it waits, and the output is
    the original's. A second run takes everything from the store and never connects."""
    ls = str(system_prog("ls"))  # /bin/ls where /usr is not merged (Debian 11)
    want = original([ls, "-d", "/", "/tmp"])
    got = wrt.run([ls, "-d", "/", "/tmp"])
    assert got.returncode == 0, got.stderr
    assert got.stdout == want.stdout
    assert not binCFI_lines(got.stderr), got.stderr
    names = {Path(e["name"]).name for e in wrt.requests()}
    assert "ls" in names, names
    before = len(wrt.requests())
    if shutil.which("strace") is None:
        pytest.skip("needs strace for the second half")
    trace = wrt.dir / "trace"
    again = subprocess.run(["strace", "-f", "-qq", "-e", "trace=connect", "-o", str(trace), str(wrt.rt.loader),
                            ls, "-d", "/", "/tmp"], env=wrt.env(), capture_output=True, text=True, timeout=60)
    assert again.returncode == 0 and again.stdout == want.stdout
    assert len(wrt.requests()) == before
    assert wrt.sock not in trace.read_text(), "a store hit connected to bincfid"


def test_nss_by_dlopen(wrt):
    """getent loads its NSS modules by dlopen (nsswitch.conf): they are made while it waits."""
    getent = shutil.which("getent")
    if getent is None:
        pytest.skip("needs getent")
    want = original([getent, "passwd", "no-such-user-bincfi"])
    got = wrt.run([getent, "passwd", "no-such-user-bincfi"])
    assert (got.returncode, got.stdout) == (want.returncode, want.stdout), got.stderr
    assert not binCFI_lines(got.stderr)
    names = {Path(e["name"]).name for e in wrt.requests()}
    assert any(n.startswith("libnss_") for n in names) or "getent" in names, names


def test_gconv_by_dlopen(wrt):
    iconv = shutil.which("iconv")
    if iconv is None:
        pytest.skip("needs iconv")
    data = "caf\xe9 na\xefve\n".encode("latin-1")
    want = subprocess.run([iconv, "-f", "latin1", "-t", "utf-16"], input=data, capture_output=True, timeout=30)
    got = subprocess.run([str(wrt.rt.loader), iconv, "-f", "latin1", "-t", "utf-16"], input=data, capture_output=True,
                         env=wrt.env(), timeout=300)
    assert got.returncode == 0, got.stderr
    assert got.stdout == want.stdout
    assert any("gconv" in e["name"] for e in wrt.requests()), [e["name"] for e in wrt.requests()]


# -- D1 -------------------------------------------------------------------------------------------


def test_denied_when_the_service_is_down(wrt_down, progs):
    """No service and no job: denied at once, before the module is mapped (its constructor
    never runs), with the cause."""
    wrt_down.own(progs["dl"])
    t0 = time.monotonic()
    got = wrt_down.run([progs["dl"], progs["libctor"]])
    assert time.monotonic() - t0 < 5
    assert got.returncode == 127
    assert "CTOR" not in got.stdout
    assert f"denied: not instrumented: {progs['libctor']} (bincfid unavailable" in got.stderr, got.stderr


def test_denied_when_the_rewrite_fails(wrt, progs, assemble):
    """A module binCFI refuses (kCFI, RW-6): denied with the rewriter's reason; remembered."""
    lib = assemble(KCFI_LIB, kind="shared", ldflags=("--build-id",))
    got = wrt.run([progs["dl"], lib])
    assert got.returncode == 127
    assert f"denied: not instrumented: {lib} (rewrite failed: " in got.stderr and "kCFI" in got.stderr, got.stderr
    t0 = time.monotonic()
    again = wrt.run([progs["dl"], lib])
    assert again.returncode == 127 and "remembered" in again.stderr
    assert time.monotonic() - t0 < 2


@pytest.mark.parametrize("running", [True, False])
def test_transparent_when_there_is_no_module(cfi_runtime, wait_dir, progs, running):
    """A dlopen of a missing file, a non-ELF file and a 32-bit library; a DT_NEEDED library
    that is gone; an execvp of a missing program: the same as without binCFI, service or not."""
    w = WaitRuntime(cfi_runtime, wait_dir)
    w.own(progs["dl"], progs["execvp"], progs["needs_gone"])
    lib32 = next((p for p in ("/usr/lib32/libc.so.6", "/lib/i386-linux-gnu/libc.so.6") if os.path.exists(p)), None)
    targets = ["/nonexistent/libx.so", progs["notelf"], *([lib32] if lib32 else []), "libno-such-lib.so.9"]
    if running:
        w.service.start()
    try:
        cases = [[progs["dl"], *targets], [progs["execvp"], "no-such-program-bincfi"], [progs["needs_gone"]]]
        for argv in cases:
            want = original(argv)
            got = w.run(argv)
            assert got.returncode == want.returncode, (argv, got.stderr)
            assert got.stdout == want.stdout, argv
            assert without_binCFI(got.stderr).replace(str(cfi_runtime.loader), str(argv[0])) == \
                without_binCFI(want.stderr), argv
            assert not binCFI_lines(got.stderr), got.stderr
        assert not w.requests()
    finally:
        w.service.stop()


def test_exec_child_without_a_copy_runs(wrt, progs, assemble):
    """An exec'd child bincfid cannot make runs as it is, with the warning (deny mode's rule)."""
    from tests.unit.test_kcfi import KCFI_CALL

    child = assemble(KCFI_CALL.replace("{reg}", "r10d"), kind="exec", ldflags=("--build-id",))
    wrt.own(progs["execvp"])
    got = wrt.run([progs["execvp"], child])
    assert got.returncode == 0 and got.stdout == "ok\n", got.stderr
    assert f"exec not followed, CFI not enforced: {child} (rewrite failed: " in got.stderr, got.stderr


# -- exec following ---------------------------------------------------------------------------


def test_exec_children(wrt):
    """bash runs ls and date: each is made while the parent waits, and `env -i` children keep
    wait mode (--bincfi-wait)."""
    cmd = ["/bin/bash", "-c", "ls -d / /tmp; env -i /bin/date +%Y"]
    want = original(cmd)
    got = wrt.run(cmd)
    assert got.returncode == 0, got.stderr
    assert got.stdout == want.stdout
    assert not binCFI_lines(got.stderr), got.stderr
    kinds = {(Path(e["name"]).name, e["kind"]) for e in wrt.requests()}
    # one file for both where coreutils is a multi-call binary (uutils, Ubuntu 26.04): date's
    # exec then finds the copy made for ls
    one = store.read_build_id(shutil.which("ls", path=clean_env()["PATH"])) == store.read_build_id("/bin/date")
    assert ("ls", "exec") in kinds and (one or ("date", "exec") in kinds), kinds


def test_static_program(wrt, assemble):
    """`ld.so PROG` for a static program without a copy: its copy is made, then it runs."""
    prog = assemble(HELLO_STATIC, kind="exec", ldflags=("--build-id",))
    got = wrt.run([prog])
    assert (got.returncode, got.stdout) == (0, "hello\n"), got.stderr
    assert [e["kind"] for e in wrt.requests()] == ["main"]


# -- the service stopping at any time ---------------------------------------------------------


def _job_started(w: WaitRuntime, name: str):
    return w.service.wait_for(lambda: [e for e in w.service.events("job") if Path(e["name"]).name.startswith(name)],
                              timeout=60)


def test_service_killed_while_waiting(wrt, progs):
    """SIGKILL of the service mid-rewrite: the job finishes, the process takes its copy from
    the store and runs as it would have."""
    proc = wrt.start([progs["dl"], SLOW])
    _job_started(wrt, SLOW_NAME)
    wrt.service.kill(signal.SIGKILL)
    out, err = proc.communicate(timeout=300)
    assert proc.returncode == 0, err
    assert out == f"{SLOW}: loaded\n"
    assert not binCFI_lines(err), err


def test_service_stopped_silently(cfi_runtime, wait_dir, progs, debug_loader):
    """SIGSTOP of the service: after the (debug) silence limit, the process waits on the job's
    lock and runs."""
    w = WaitRuntime(cfi_runtime, wait_dir)
    w.service.start()
    try:
        proc = w.start([progs["dl"], SLOW], loader=debug_loader, BINCFI_DEBUG_HEARTBEAT="2")
        _job_started(w, SLOW_NAME)
        os.kill(w.service.pid, signal.SIGSTOP)
        out, err = proc.communicate(timeout=300)
        assert proc.returncode == 0, err
        assert out == f"{SLOW}: loaded\n"
    finally:
        os.kill(w.service.pid, signal.SIGCONT)
        w.service.stop()


def test_job_killed_denies_and_is_retried(wrt, progs):
    """The job killed (as by the OOM killer): denied with the cause, and nothing remembered:
    the next run makes the copy."""
    proc = wrt.start([progs["dl"], SLOW])
    job = _job_started(wrt, SLOW_NAME)[0]
    os.kill(job["pid"], signal.SIGKILL)
    out, err = proc.communicate(timeout=120)
    assert proc.returncode == 127
    assert "killed by signal 9" in err, err
    again = wrt.run([progs["dl"], SLOW])
    assert again.returncode == 0 and again.stdout == f"{SLOW}: loaded\n", again.stderr


def test_arriving_while_the_service_is_down(wrt, progs):
    """The service gone while a job of its still runs: a process that needs that module waits
    on the job's lock instead of being denied."""
    wrt.own(progs["dl"])
    lib = system_lib(SLOW)
    s = client.connect(wrt.sock)
    client.send_request(s, lib, wrt.root)
    _job_started(wrt, SLOW_NAME)
    wrt.service.kill(signal.SIGKILL)
    s.close()
    got = wrt.run([progs["dl"], SLOW])
    assert got.returncode == 0 and got.stdout == f"{SLOW}: loaded\n", got.stderr


def test_daemon_stop_while_waiting(wrt, progs):
    proc = wrt.start([progs["dl"], SLOW])
    _job_started(wrt, SLOW_NAME)
    subprocess.run([str(wrt.service.proc.args[0]), "daemon", "stop", "--socket", wrt.sock, "--store", str(wrt.root),
                    "--timeout", "1"], env=clean_env(), capture_output=True, timeout=60, check=True)
    out, err = proc.communicate(timeout=300)
    assert proc.returncode == 0, err  # FAIL STOPPED after 1 s; it waits on the lock itself
    assert out == f"{SLOW}: loaded\n"


@pytest.mark.parametrize("held", ["backlog", "lock"])
def test_wait_timeout_bounds_every_step(wrt_down, progs, held):
    """BINCFI_WAIT_TIMEOUT bounds the whole wait, every step of it: connecting to a service
    whose backlog is full (each attempt used to take the 30 s silence limit, whatever the
    timeout: PR #37's review), and waiting on a job's lock with no service. Denied with the
    timeout as the reason, within the timeout and a margin."""
    w = wrt_down
    w.own(progs["dl"])
    keep: list[socket.socket] = []
    lock = None
    if held == "backlog":
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        srv.bind(w.sock)
        srv.listen(0)
        keep.append(srv)
        while True:  # fill its backlog: one more connect gets EAGAIN
            c = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            c.setblocking(False)
            keep.append(c)
            try:
                c.connect(w.sock)
            except BlockingIOError:
                break
    else:
        lock = store.take_module_lock(w.root, store.read_build_id(progs["libctor"]))
        assert lock is not None
    t = time.monotonic()
    try:
        got = w.run([progs["dl"], progs["libctor"]], timeout=120, BINCFI_WAIT_TIMEOUT="2")
    finally:
        took = time.monotonic() - t
        for s in keep:
            s.close()
        if lock is not None:
            os.close(lock)
    assert got.returncode == 127, got.stderr
    assert "CTOR" not in got.stdout
    assert "no copy within BINCFI_WAIT_TIMEOUT" in got.stderr, got.stderr
    assert took < 2 + 3, f"waited {took:.1f} s with BINCFI_WAIT_TIMEOUT=2"


def test_concurrent_processes(wrt, progs):
    """8 processes need the same module at once: one rewrite, all run."""
    procs = [wrt.start([progs["dl"], "libm.so.6"]) for _ in range(8)]
    for p in procs:
        out, err = p.communicate(timeout=300)
        assert p.returncode == 0 and out == "libm.so.6: loaded\n", err
    jobs = [e for e in wrt.service.events("job") if Path(e["name"]).name.startswith("libm")]
    assert len(jobs) == 1


# -- safety ------------------------------------------------------------------------------------


class FakeService:
    """Answers every request with OK and a descriptor of `answer`."""

    def __init__(self, path: str, answer: Path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.sock.bind(path)
        self.sock.listen(8)
        self.answer = answer
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.recv(4096)
                fd = os.open(self.answer, os.O_RDONLY)
                try:
                    P.send(conn, P.ok(), fd)
                finally:
                    os.close(fd)
                time.sleep(0.2)

    def close(self):
        self.sock.close()


@pytest.mark.parametrize("bad", ["writable", "other-module", "not-elf", "other-owner"])
def test_refuses_bad_replies(wrt_down, progs, bad):
    """The loader checks the copy the service sends as it checks a store file: refused copies
    end in D1's deny."""
    w = wrt_down
    w.own(progs["dl"])
    other = store.put(w.dir / "other", system_lib("libz.so.1"))
    target = w.dir / "answer"
    if bad == "writable":
        store.put(w.dir / "own", progs["libctor"])
        shutil.copy2(store.lookup(w.dir / "own", progs["libctor"]), target)
        os.chmod(target, 0o666)
    elif bad == "other-module":
        shutil.copy2(other, target)
    elif bad == "not-elf":
        target.write_text("junk\n")
    else:
        need_sudo()
        os.chmod(w.dir, 0o755)
        shutil.copy2(other, w.dir / "src")
        os.chmod(w.dir / "src", 0o644)
        subprocess.run(["sudo", "-n", "-u", "nobody", "cp", str(w.dir / "src"), "/tmp/bcw-nobody-copy"], check=True)
        target = Path("/tmp/bcw-nobody-copy")
    fake = FakeService(w.sock, target)
    try:
        got = w.run([progs["dl"], progs["libctor"]])
    finally:
        fake.close()
        if bad == "other-owner":
            subprocess.run(["sudo", "-n", "rm", "-f", "/tmp/bcw-nobody-copy"])
    assert got.returncode == 127, got.stderr
    assert "CTOR" not in got.stdout
    assert "bincfid's copy was refused" in got.stderr, got.stderr


def test_refuses_a_service_of_another_user(wrt_down, progs):
    need_sudo()
    w = wrt_down
    w.own(progs["dl"])
    os.chmod(w.dir, 0o777)
    code = ("import socket, os, time\ns = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
            f"s.bind({w.sock!r}); os.chmod({w.sock!r}, 0o777); s.listen(4)\n"
            "c, _ = s.accept(); time.sleep(5)\n")
    fake = subprocess.Popen(["sudo", "-n", "-u", "nobody", "/usr/bin/python3", "-I", "-c", code])
    try:
        Service(w.root, w.sock).wait_for(lambda: os.path.exists(w.sock), timeout=10)
        got = w.run([progs["dl"], progs["libctor"]])
    finally:
        fake.wait(30)
        os.chmod(w.dir, 0o700)
        subprocess.run(["sudo", "-n", "rm", "-f", w.sock])
    assert got.returncode == 127
    assert "served by another user" in got.stderr, got.stderr


def test_setgid_program_makes_no_request(wrt, cfi_runtime, progs):
    """Under AT_SECURE (a setgid copy) the environment is ignored: no wait mode, no request."""
    groups = [g for g in os.getgroups() if g != os.getgid()]
    if not groups:
        pytest.skip("needs a supplementary group")
    exe = wrt.dir / "needs.cfi"
    from bincfi.rewrite.rewriter import rewrite

    rewrite(progs["needs"], exe, interp=str(cfi_runtime.short_loader))
    try:
        os.chown(exe, -1, groups[0])
        os.chmod(exe, 0o2755)
    except OSError:  # a group not mapped here (a distribution root maps only uid 0)
        pytest.skip("cannot make a setgid file here")
    if not os.stat(exe).st_mode & stat.S_ISGID:
        pytest.skip("cannot make a setgid file here")
    subprocess.run([str(exe)], env=wrt.env(), capture_output=True, timeout=60)
    assert not wrt.requests()


def test_systemd_restart_while_waiting(cfi_runtime, wait_dir, progs):
    """Under socket activation, a restart of the service while 4 processes wait: all four run
    (opt-in: needs a user systemd; uses runtime units of its own)."""
    if os.environ.get("BINCFI_TEST_SYSTEMD") != "1":
        pytest.skip("set BINCFI_TEST_SYSTEMD=1 (uses the user's systemd manager)")
    from bincfi.daemon import cli as dcli

    w = WaitRuntime(cfi_runtime, wait_dir)
    name = f"bincfid-test-{os.getpid()}"
    units = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "systemd" / "user"
    units.mkdir(parents=True, exist_ok=True)
    words = ["--store", str(w.root), "--loader", str(cfi_runtime.short_loader)]
    sock_text = dcli.unit_text("bincfid.socket", "", []).replace("%t/bincfi/bincfid.sock", w.sock)
    svc_text = dcli.unit_text("bincfid.service", str(Path(sys.prefix) / "bin" / "bincfi"), words) \
        .replace("bincfid.socket", f"{name}.socket")
    (units / f"{name}.socket").write_text(sock_text.replace("[Install]\nWantedBy=sockets.target\n", ""))
    (units / f"{name}.service").write_text(svc_text)

    def ctl(*a):
        return subprocess.run(["systemctl", "--user", *a], capture_output=True, text=True, timeout=60)

    try:
        ctl("daemon-reload")
        assert ctl("start", f"{name}.socket").returncode == 0
        procs = [w.start([progs["dl"], SLOW]) for _ in range(4)]
        _job_started(w, SLOW_NAME)
        assert ctl("restart", f"{name}.service").returncode == 0
        for p in procs:
            out, err = p.communicate(timeout=300)
            assert p.returncode == 0 and out == f"{SLOW}: loaded\n", err
    finally:
        ctl("stop", f"{name}.socket", f"{name}.service")
        for suffix in ("socket", "service"):
            (units / f"{name}.{suffix}").unlink(missing_ok=True)
        ctl("daemon-reload")
        jobs_done(w.root)


def test_default_socket_agrees(cfi_runtime, wait_dir, progs):
    """Without BINCFI_SOCKET the loader and `bincfi daemon run` choose the same socket: in the
    runtime directory, or in the store when there is none (no login session)."""
    w = WaitRuntime(cfi_runtime, wait_dir)
    env = {k: v for k, v in clean_env(XDG_RUNTIME_DIR="/nonexistent-bincfi").items()}
    proc = subprocess.Popen([str(Path(sys.prefix) / "bin" / "bincfi"), "daemon", "run", "--store", str(w.root),
                             "--no-prefetch"], env=env, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stderr.readline()
        assert "serves" in line, line
        if not os.path.isdir(f"/run/user/{os.getuid()}"):
            assert f"on {w.root}/tmp/bincfid.sock" in line, line
        got = subprocess.run([str(w.rt.loader), str(progs["dl"]), SLOW], capture_output=True, text=True,
                             timeout=120, env={**env, "BINCFI_UNINSTRUMENTED": "wait", "BINCFI_STORE": str(w.root),
                                               "BINCFI_LOG": "stderr"})
        assert got.returncode == 0 and got.stdout == f"{SLOW}: loaded\n", got.stderr
    finally:
        proc.terminate()
        proc.wait(30)
