# SPDX-License-Identifier: BSD-2-Clause
"""The system store and root's bincfid (docs/design.md, "The system service"): servers that start
as root and switch user, whose tree a copy goes to, and what a user cannot do to the others."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from bincfi import store, system
from tests.sysd.conftest import ALICE, BINCFI, BOB, OPT, Box, install, public_dir
from tests.wait.conftest import system_lib

HERE = Path(__file__).parent
LOADER = "/lib64/ld-bincfi64.so.2"
WAIT = {"BINCFI_STORE": "system", "BINCFI_UNINSTRUMENTED": "wait"}
DENY = {"BINCFI_STORE": "system", "BINCFI_UNINSTRUMENTED": "deny"}
SLOW = "libzstd.so.1"  # its rewrite takes seconds: time to act meanwhile


def lib(tmp: Path, name: str, answer: int, build_id: str) -> Path:
    """A library whose test_id() returns `answer`, with the build-id given."""
    (tmp / f"{name}.c").write_text(f"int test_id(void) {{ return {answer}; }}\n")
    out = tmp / f"{name}.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-nostdlib", f"-Wl,--build-id=0x{build_id}", "-o", out, tmp / f"{name}.c"],
                   check=True)
    return out


@pytest.fixture(scope="module")
def tmp(tmp_path_factory):
    d = tmp_path_factory.mktemp("libs")
    d.chmod(0o755)
    return d


@pytest.fixture(scope="module")
def switch(box, tmp):
    """The server, prewarmed."""
    subprocess.run(["gcc", "-O2", "-o", tmp / "switch", HERE / "switch.c"], check=True)
    d = public_dir(box, "server")
    prog = install(box, tmp / "switch", f"{d}/switch")
    r = box.root(BINCFI, "prewarm", "--system", "--no-discover", prog)
    assert r.returncode == 0, r.stdout + r.stderr
    return prog


def run_switch(box: Box, switch: str, how: str, uid: int, *actions: str, env=WAIT) -> subprocess.CompletedProcess:
    return box.root(LOADER, switch, how, uid, *actions, env=env)


BID = "%040x"


# -- servers that switch user ------------------------------------------------------------------------


def test_switched_server_loads_a_new_module(served, switch, tmp):
    """Issue #34's shape: every descriptor closed, setuid, then dlopen of a module made just now."""
    bid = BID % 0x111
    plugin = install(served, lib(tmp, "new", 11, bid), public_dir(served, "p1", ALICE) + "/new.so", ALICE)
    for _ in range(2):  # rewritten, then found
        r = run_switch(served, switch, "full", ALICE, plugin)
        assert (r.returncode, r.stdout, r.stderr) == (0, f"{plugin}: loaded 11\n", "")
    assert served.tree(ALICE) == [bid]
    assert served.tree(0) == []
    assert not served.exists(store.path_for(system.SHARED, bid))
    assert [e["answer"] for e in served.log("request")] == ["queued"]  # the second run never asked


def test_effective_uid_alone_gets_only_shared_copies(served, switch, tmp):
    """0/ALICE/0 (varnishd, for moments) could become root again: not ALICE's copies, though
    they are there."""
    bid = BID % 0x222
    plugin = install(served, lib(tmp, "eff", 22, bid), public_dir(served, "p2", ALICE) + "/eff.so", ALICE)
    assert run_switch(served, switch, "full", ALICE, plugin).returncode == 0
    assert served.tree(ALICE) == [bid]
    r = run_switch(served, switch, "euid", ALICE, plugin)
    assert r.returncode == 127 and "uids differ" in r.stderr and "loaded" not in r.stdout
    assert len(served.log("request")) == 1
    # A prewarmed module loads as usual.
    shared = install(served, lib(tmp, "effs", 23, BID % 0x223), public_dir(served, "p2s") + "/effs.so")
    assert served.root(BINCFI, "store", "put", "--system", shared).returncode == 0
    r = run_switch(served, switch, "euid", ALICE, shared)
    assert (r.returncode, r.stdout) == (0, f"{shared}: loaded 23\n"), r.stderr


def test_root_without_capabilities(served, switch, tmp):
    plugin = install(served, lib(tmp, "caps", 33, BID % 0x333), public_dir(served, "p3") + "/caps.so")
    r = served.root("setpriv", "--bounding-set=-all", "--inh-caps=-all", LOADER, switch, "stay", 0, plugin, env=WAIT)
    assert (r.returncode, r.stdout) == (0, f"{plugin}: loaded 33\n"), r.stderr
    assert served.tree(0) == [BID % 0x333]


def test_exec_after_the_switch(served, switch):
    """A child whose program the store lacks: its copy is made for the new user."""
    r = run_switch(served, switch, "full", ALICE, "exec", "/usr/bin/uname", "-s")
    assert (r.returncode, r.stdout, r.stderr) == (0, "Linux\n", "")
    assert len(served.tree(ALICE)) == 1 and served.tree(0) == []


def test_prewarmed_server_needs_no_service(box, switch):
    box.stop()
    for how in ("full", "euid"):
        r = run_switch(box, switch, how, ALICE, "libm.so.6", env=DENY)
        assert (r.returncode, r.stdout) == (0, "libm.so.6: loaded 0\n"), r.stderr
    r = run_switch(box, switch, "full", ALICE, "/usr/lib/x86_64-linux-gnu/libz.so.1", env=WAIT)
    assert r.returncode == 127 and "bincfid unavailable" in r.stderr and "--system" in r.stderr


# -- whose copy --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def victim(box, tmp):
    """A system library nobody prewarmed, and ALICE's fake with its build-id."""
    bid = BID % 0x666
    real = install(box, lib(tmp, "real", 1, bid), public_dir(box, "syslib") + "/real.so")
    fake = install(box, lib(tmp, "fake", 666, bid), public_dir(box, "alice", ALICE) + "/fake.so", ALICE)
    return bid, real, fake


@pytest.mark.parametrize("together", [False, True])
def test_a_fake_reaches_only_its_user(served, switch, victim, together):
    bid, real, fake = victim
    if together:  # the fake's job still runs when the others ask
        ps = [subprocess.Popen(served.argv(LOADER, switch, "full", u, p, env=WAIT), stdout=subprocess.PIPE, text=True)
              for u, p in ((ALICE, fake), (BOB, real), (0, real))]
        out = [p.communicate(timeout=60)[0] for p in ps]
    else:
        out = [run_switch(served, switch, "full", u, p).stdout for u, p in ((ALICE, fake), (BOB, real), (0, real))]
    assert out == [f"{fake}: loaded 666\n", f"{real}: loaded 1\n", f"{real}: loaded 1\n"]
    assert served.tree(ALICE) == served.tree(BOB) == served.tree(0) == [bid]
    assert not served.exists(store.path_for(system.SHARED, bid))


def test_root_loading_a_fake_is_no_confused_deputy(served, switch, victim):
    """A root server loads a plugin from a directory ALICE can write (user, 2026-12-31)."""
    bid, real, fake = victim
    assert run_switch(served, switch, "stay", 0, fake).stdout == f"{fake}: loaded 666\n"
    assert served.tree(0) == [bid] and not served.exists(store.path_for(system.SHARED, bid))
    assert run_switch(served, switch, "full", BOB, real).stdout == f"{real}: loaded 1\n"


@pytest.mark.parametrize("how", ["owner", "directory", "group", "sticky", "link"])
def test_prewarm_refuses_what_others_can_change(box, victim, tmp, how):
    bid, _, fake = victim
    if how == "owner":
        f = fake
    elif how == "link":
        d = public_dir(box, "r-link")
        f = f"{d}/fake.so"
        box.root("ln", "-s", fake, f)
    else:
        uid, mode = {"directory": (ALICE, "755"), "group": (0, "775"), "sticky": (0, "1777")}[how]
        f = install(box, tmp / "fake.so", public_dir(box, f"r-{how}", uid, mode) + "/fake.so")
    for words in (("prewarm", "--system", f), ("prewarm", "--system", "--no-discover", "/usr/bin/true", f),
                  ("store", "put", "--system", f)):
        r = box.root(BINCFI, *words)
        assert r.returncode != 0 and "shared" in r.stdout + r.stderr, r.stdout + r.stderr
    assert not box.exists(store.path_for(system.SHARED, bid))


@pytest.mark.parametrize("cmd", ["put", "prewarm"])
def test_a_symlink_flip_never_reaches_the_shared_tree(box, victim, cmd):
    """LDR-31: a user flips a symlink between root's library and her own while root adds that
    path to the shared tree. The ownership check and the read of the bytes are one open, so her
    file never lands there; whenever a copy does, its bytes are root's. (The TOCTOU the first
    cut had: the check walked the path, the read re-opened it, and the flip in between won.)"""
    bid, real, fake = victim
    real_sha = box.root("sha256sum", real).stdout.split()[0]
    fake_sha = box.root("sha256sum", fake).stdout.split()[0]
    assert real_sha and real_sha != fake_sha
    d = public_dir(box, f"race-{cmd}", ALICE)
    link = f"{d}/x.so"
    words = ("store", "put", "--system", link) if cmd == "put" else ("prewarm", "--system", "--no-discover", link)
    copy, meta = store.path_for(system.SHARED, bid), store.meta_path(system.SHARED, bid)
    # Static: the link to root's file is taken; the link to the user's own is refused.
    box.user(ALICE, "ln", "-sf", real, link)
    assert box.root(BINCFI, *words).returncode == 0 and box.exists(copy)
    box.root(BINCFI, "store", "forget", "--system", bid)
    box.user(ALICE, "ln", "-sf", fake, link)
    r = box.root(BINCFI, *words)
    assert "shared" in r.stdout + r.stderr and not box.exists(copy), r.stdout + r.stderr
    # Racing: the flip runs as fast as it can while root adds the path, over and over.
    flip = f"""
import os
print('go', flush=True)
while True:
    for t in ({real!r}, {fake!r}):
        try:
            os.symlink(t, {d!r} + '/t'); os.rename({d!r} + '/t', {link!r})
        except OSError:
            pass
"""
    p = subprocess.Popen(box.argv(f"{OPT}/bin/python3", "-c", flip, uid=ALICE), stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "go\n"
        for _ in range(60):
            box.root(BINCFI, "store", "forget", "--system", bid)
            box.root(BINCFI, *words)
            if box.exists(copy):
                got = json.loads(box.root("cat", meta).stdout or "{}").get("sha256")
                assert got == real_sha, f"the shared tree got a file that is not root's (sha256 {got})"
    finally:
        box.root("pkill", "-9", "-u", str(ALICE))
        box.root(BINCFI, "store", "forget", "--system", bid)


def test_a_user_cannot_touch_the_store(served, switch, victim):
    bid, real, _ = victim
    for uid in (ALICE, BOB):
        assert run_switch(served, switch, "full", uid, real).returncode == 0
    mine = store.path_for(system.tree(ALICE), bid)
    code = f"""
import os
def t(f, *a):
    try: f(*a)
    except OSError: return 'no'
    return 'yes'
bob, mine, d = {str(system.tree(BOB))!r}, {str(mine)!r}, {str(system.tree(ALICE))!r}
print(t(os.listdir, bob), t(open, {str(store.path_for(system.tree(BOB), bid))!r}), t(open, mine),
      t(open, mine, 'r+'), t(open, d + '/x', 'w'), t(os.rename, mine, mine + 'x'), t(os.unlink, mine),
      t(os.chmod, d, 0o777), t(os.link, mine, os.path.dirname(mine) + '/y'), t(os.listdir, {str(system.USERS)!r}),
      t(open, {str(system.STORE / 'bincfid.log')!r}), t(os.listdir, {str(system.SHARED / 'tmp')!r}))
"""
    r = served.python(code, uid=ALICE)
    assert r.stdout.split() == ["no", "no", "yes"] + ["no"] * 9, r.stderr


# -- who does the work ---------------------------------------------------------------------------------


def _rewriting(box: Box, libpath: str, switch: str, uid: int):
    """A process of uid waiting for `libpath`, and the rewriter's status once it works."""
    p = subprocess.Popen(box.argv(LOADER, switch, "full", uid, libpath, env=WAIT), stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    end = time.monotonic() + 20
    while time.monotonic() < end:
        jobs = [e for e in box.log("job") if e["uid"] == uid]
        if jobs:
            kids = box.root("sh", "-c", f"cat /proc/{jobs[0]['pid']}/task/*/children").stdout.split()
            if kids:
                return p, jobs[0]["pid"], int(kids[0]), box.root("cat", f"/proc/{kids[0]}/status").stdout
        time.sleep(0.05)
    raise AssertionError(p.communicate(timeout=30))


@pytest.mark.parametrize("uid", [ALICE, 0])
def test_no_rewrite_runs_as_root(served, switch, uid):
    slow = system_lib(SLOW)
    p, _, _, status = _rewriting(served, slow, switch, uid)
    fields = dict(line.split(":", 1) for line in status.splitlines())
    assert fields["Uid"].split() == [str(uid or 5109)] * 4
    assert fields["Groups"].strip() == "" and fields["NoNewPrivs"].strip() == "1" and int(fields["CapEff"], 16) == 0
    out, err = p.communicate(timeout=120)
    assert (p.returncode, out) == (0, f"{slow}: loaded 0\n"), err
    assert served.root("ls", system.JOBS).stdout == ""


def test_service_killed_while_a_user_waits(served, switch):
    """As M6: the job outlives the service, and the waiting process takes its copy."""
    slow = system_lib(SLOW)
    p, *_ = _rewriting(served, slow, switch, ALICE)
    served.root("kill", "-9", served.service_pid())
    served.daemon.wait(30)
    out, err = p.communicate(timeout=120)
    assert (p.returncode, out) == (0, f"{slow}: loaded 0\n"), err


def test_service_restarted_while_a_user_waits(served, switch):
    slow = system_lib(SLOW)
    p, *_ = _rewriting(served, slow, switch, ALICE)
    served.stop()
    served.start()
    out, err = p.communicate(timeout=120)
    assert (p.returncode, out) == (0, f"{slow}: loaded 0\n"), err


def test_abort_ends_both_processes(served, switch):
    p, publisher, rewriter, _ = _rewriting(served, system_lib(SLOW), switch, ALICE)
    r = served.root(BINCFI, "daemon", "stop", "--system", "--abort")
    assert r.returncode == 0 and "1 running rewrite was ended" in r.stdout, r.stdout + r.stderr
    assert not served.exists(f"/proc/{publisher}") and not served.exists(f"/proc/{rewriter}")
    assert p.wait(60) == 127
    assert served.root("ls", system.JOBS).stdout == "" and served.tree(ALICE) == []


# -- hostile clients -------------------------------------------------------------------------------------


CLIENT = """
import fcntl, os, socket, sys, time
sys.path.insert(0, %r)
from bincfi import abi, store
from bincfi.daemon import protocol as P
def connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.settimeout(40); s.connect('/run/bincfi/bincfid.sock'); return s
def ask(s, path, bid, fd):
    lo, hi = bytes(f for f in [0] * abi.SIZE), bytes([255] * abi.SIZE)
    P.send(s, P.Request(kind=P.LIB, build_id=bid, store='/var/lib/bincfi/store', path=path, abi_min=lo, abi_cur=hi,
                        fmt=abi.FORMAT).pack(), fd)
def final(s):
    while True:
        d, fds = P.receive(s)
        if not d: return None
        r = P.unpack_reply(d, fds)
        if r.type in (P.OK, P.FAIL, P.STATUS): return r
""" % f"{OPT}/lib"


def _others_are_served(box: Box, switch: str, victim) -> None:
    t0 = time.monotonic()
    r = run_switch(box, switch, "full", BOB, victim[1])
    assert (r.returncode, r.stdout) == (0, f"{victim[1]}: loaded 1\n"), r.stderr
    assert time.monotonic() - t0 < 5


def test_a_file_that_never_answers(served, switch, victim):
    """A FUSE file whose reads, attributes and close hang for ever: only its own job waits."""
    d = public_dir(served, "fuse")
    f = install(served, "/dev/null", f"{d}/lib.so")
    install(served, HERE / "fuse_stall.py", f"{d}/stall.py")
    fs = subprocess.Popen(served.argv("python3", f"{d}/stall.py", f), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if fs.stdout.readline() != "mounted\n":
        pytest.skip(f"no FUSE here: {fs.stderr.read()}")
    code = CLIENT + f"""
s = connect(); fd = os.open({f!r}, os.O_RDONLY); ask(s, {f!r}, 'ab' * 20, fd); print('asked', flush=True)
r = final(s); print(r.code, r.reason, flush=True); os._exit(0)
"""
    p = subprocess.Popen(served.argv(f"{OPT}/bin/python3", "-c", code, uid=ALICE), stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "asked\n"
        time.sleep(0.5)
        _others_are_served(served, switch, victim)
        assert served.root(BINCFI, "daemon", "status", "--system").returncode == 0
        assert "TIMEOUT" in p.stdout.readline()
        assert served.tree(ALICE) == []
    finally:
        served.root("pkill", "-9", "-f", f"^python3 {d}/stall.py")  # ends every request to it
        served.root("umount", "-l", f)
        p.wait(30)


def test_locks_and_connections_of_one_user(served, switch, victim):
    """ALICE holds her module's lock and opens every connection she is given."""
    bid, real, _ = victim
    assert run_switch(served, switch, "full", ALICE, real).returncode == 0
    code = CLIENT + f"""
import resource
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
fd = os.open({str(system.tree(ALICE) / store.LOCK_DIR / bid)!r}, os.O_RDONLY); fcntl.flock(fd, fcntl.LOCK_SH)
held = []
for _ in range(1500):
    try: held.append(connect())
    except OSError: break
print(len(held), flush=True); sys.stdin.read()
"""
    p = subprocess.Popen(served.argv(f"{OPT}/bin/python3", "-c", code, uid=ALICE), stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    assert int(p.stdout.readline()) >= 1024
    _others_are_served(served, switch, victim)
    p.communicate(timeout=30)


def test_requests_refused(served, victim):
    bid, real, _ = victim
    code = CLIENT + f"""
for kind in (P.KIND_STATUS, P.KIND_STOP):
    s = connect(); P.send(s, P.Request(kind=kind).pack()); r = final(s); print(r.code, r.reason)
s = connect(); ask(s, 'x', 'cd' * 20, os.open({real!r}, os.O_RDONLY)); r = final(s); print(r.code, r.reason)  # another build-id
r0, w0 = os.pipe(); s = connect(); ask(s, 'x', 'cd' * 20, r0); r = final(s); print(r.code, r.reason)  # not a file
s = connect(); ask(s, 'x', 'cd' * 20, None); r = final(s); print(r.code, r.reason)  # no descriptor
s = connect(); s.send(b'junk'); r = final(s); print(r.code)
"""
    r = served.python(code, uid=ALICE)
    lines = r.stdout.splitlines()
    assert len(lines) == 6 and all(line.startswith("BADREQ") for line in lines), r.stdout + r.stderr
    assert "root" in lines[0] and "root" in lines[1] and "build-id" in lines[2]
    r = served.python(CLIENT + f"s = connect(); ask(s, 'x', {bid!r}, os.open({real!r}, os.O_RDONLY)); r = final(s); print(r.code, r.reason)",
                      uid=61500)
    assert "DynamicUser" in r.stdout
    assert served.root("ls", system.JOBS).stdout == ""


SERVICE = """
import json, os, sys
import bincfi.daemon.system as S
from bincfi import abi
def hostile(conn, go, wfd, out, bid, options):
    S.P.receive(conn)
    os.write(wfd, b'{"size": 1, "code": 1, "name": "\\\\u001b[31mx"}\\n'); go.recv(100)
    what = HOW
    if what == 'nonsense': os.write(wfd, b'[1, 2]\\n')
    if what == 'vector': os.write(wfd, b'{"done": {"abi": 7}}\\n')
    if what == 'empty': os.write(wfd, json.dumps({"done": {"abi": "00" * abi.SIZE}}).encode() + b'\\n')
    if what == 'large': os.ftruncate(out, 3 << 30); os.write(wfd, json.dumps({"done": {"abi": "00" * abi.SIZE}}).encode() + b'\\n')
    if what == 'other': os.write(out, b'\\x7fELF' + bytes(500)); os.write(wfd, json.dumps({"done": {"abi": "00" * abi.SIZE}}).encode() + b'\\n')
    if what == 'gone': os._exit(0)
    if what == 'noline': os.write(wfd, b'x' * (1 << 17))
    import time; time.sleep(60)
S._rewrite = hostile
S.untrusted_installation = lambda: ''
s = S.SystemService(); s.on_ready = lambda: print('serves', file=sys.stderr, flush=True); s.run()
"""


@pytest.mark.parametrize("how", ["nonsense", "vector", "empty", "large", "other", "gone", "noline"])
def test_a_rewriter_taken_over(served, switch, victim, how):
    """Whatever the user's half sends, the user is denied and root's half ends cleanly."""
    served.stop()
    served.daemon = subprocess.Popen(served.argv(f"{OPT}/bin/python3", "-c", SERVICE.replace("HOW", repr(how))),
                                     stderr=subprocess.PIPE, text=True)
    assert "serves" in served.daemon.stderr.readline()
    r = run_switch(served, switch, "full", ALICE, victim[1])
    assert r.returncode == 127 and "loaded" not in r.stdout, r.stdout + r.stderr
    assert "\x1b" not in r.stderr
    assert served.root("ls", system.JOBS).stdout == ""
    assert not served.exists(store.path_for(system.SHARED, victim[0]))
    assert "\\u001b" not in served.root("cat", system.STORE / "bincfid.log").stdout


PIDFD = """
import os, sys
CHANGE
import bincfi.daemon.system as S
S.untrusted_installation = lambda: ''
s = S.SystemService(); s.on_ready = lambda: print('serves', file=sys.stderr, flush=True); s.run()
"""


def _start_changed(served: Box, change: str) -> None:
    served.stop()
    served.daemon = subprocess.Popen(served.argv(f"{OPT}/bin/python3", "-c", PIDFD.replace("CHANGE", change)),
                                     stderr=subprocess.PIPE, text=True)
    assert "serves" in served.daemon.stderr.readline()


def test_python_without_pidfd_open(served, switch, victim):
    """docs/cases.md DEP-16, in the system service."""
    _start_changed(served, "vars(os).pop('pidfd_open', None)")
    r = run_switch(served, switch, "full", ALICE, victim[1])
    assert (r.returncode, r.stdout) == (0, f"{victim[1]}: loaded 1\n"), r.stderr
    assert not served.log("internal")


def test_job_that_cannot_start(served, switch, victim):
    """Every request is denied, none waits for ever, and no process is left."""
    _start_changed(served, "def broken(pid): raise PermissionError(1, 'no pidfd')\nos.pidfd_open = broken")
    for _ in range(2):
        r = run_switch(served, switch, "full", ALICE, victim[1])
        assert r.returncode == 127 and "loaded" not in r.stdout, r.stdout + r.stderr
    pid = served.service_pid()
    assert not Path(f"/proc/{pid}/task/{pid}/children").read_text().split()


# -- keeping it ---------------------------------------------------------------------------------------------


def test_oldest_copies_go_when_the_quota_is_reached(served, switch, tmp):
    served.stop()
    served.daemon = subprocess.Popen(
        served.argv(f"{OPT}/bin/python3", "-c", "import sys; import bincfi.daemon.system as S; s = S.SystemService(quota=60 << 10); "
                    "s.on_ready = lambda: print('serves', file=sys.stderr, flush=True); s.run()"), stderr=subprocess.PIPE, text=True)
    assert "serves" in served.daemon.stderr.readline()
    d = public_dir(served, "many", ALICE)
    ids = [BID % (0x7000 + i) for i in range(6)]
    for i, bid in enumerate(ids):
        f = install(served, lib(tmp, f"q{i}", i + 1, bid), f"{d}/q{i}.so", ALICE)
        assert run_switch(served, switch, "full", ALICE, f).stdout == f"{f}: loaded {i + 1}\n"
    left = served.tree(ALICE)
    assert 0 < len(left) < len(ids) and left == ids[-len(left):]


def test_a_uid_that_became_someone_else(served, switch, victim):
    """The tree of a uid whose name changed is emptied before use; gc removes it."""
    bid, real, _ = victim
    assert run_switch(served, switch, "full", ALICE, real).returncode == 0
    owner = system.tree(ALICE) / system.OWNER
    served.root("sh", "-c", f"echo carol > {owner}")
    r = served.root(BINCFI, "store", "gc", "--system", "-n")
    assert r.returncode == 2 and "stop it first" in r.stderr
    served.stop()
    r = served.root(BINCFI, "store", "gc", "--system", "-n")
    assert f"would remove {system.tree(ALICE)}: uid {ALICE} was carol, now alice" in r.stdout
    served.start()
    other = "/usr/bin/uname"
    assert run_switch(served, switch, "full", ALICE, "exec", other).returncode == 0
    assert bid not in served.tree(ALICE) and served.root("cat", owner).stdout == "alice\n"


def test_root_does_not_serve_from_a_users_installation(box):
    """This checkout's virtualenv belongs to the user who runs the tests."""
    if os.getuid() == 0:
        pytest.skip("the checkout is root's")
    box.stop()
    r = box.root(sys.executable, "-m", "bincfi.cli", "daemon", "run", "--system", env={"PYTHONPATH": str(HERE.parents[1] / "src")})
    assert r.returncode == 1 and "someone else can change it" in r.stderr


def test_commands_need_root(box):
    for words in (("prewarm", "--system", "/usr/bin/true"), ("daemon", "status", "--system"), ("store", "gc", "--system")):
        r = box.user(ALICE, BINCFI, *words)
        assert r.returncode == 2 and "sudo" in r.stderr, r.stderr
