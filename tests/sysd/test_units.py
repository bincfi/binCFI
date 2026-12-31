# SPDX-License-Identifier: BSD-2-Clause
"""The system bincfid under the machine's own systemd, and Ubuntu's Varnish as packaged (issue
#34). BINCFI_TEST_SYSTEM_UNITS=1 only: it CHANGES THE MACHINE (an installation under /opt, the
account bincfi, /etc/systemd/system, /var/lib/bincfi, the varnish service), so it is for a
machine that is thrown away: CI's."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from bincfi import system
from tests.sysd.conftest import system_python

pytestmark = pytest.mark.skipif(os.environ.get("BINCFI_TEST_SYSTEM_UNITS") != "1",
                                reason="changes the machine: BINCFI_TEST_SYSTEM_UNITS=1")
REPO = Path(__file__).parents[2]
OPT = "/opt/bincfi"
BINCFI = f"{OPT}/bin/bincfi"
GCC = "/usr/libexec/gcc/x86_64-linux-gnu/13"
DROP_IN = f"""[Service]
ExecStart=
ExecStart={BINCFI} run --system /usr/sbin/varnishd -j unix,user=vcache -F -a :6081 -T localhost:6082 \\
  -f /etc/varnish/default.vcl -S /etc/varnish/secret -s malloc,256m
Environment=BINCFI_UNINSTRUMENTED=wait
"""


def sudo(*words, check: bool = True, timeout: float = 1800, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(["sudo", "-n", *map(str, words)], capture_output=True, text=True, timeout=timeout, **kw)
    assert not check or r.returncode == 0, f"{words}: {r.stdout[-3000:]}{r.stderr[-3000:]}"
    return r


@pytest.fixture(scope="module")
def enabled():
    python = system_python()
    packages = Path(sudo(python, "-c", f"import venv, glob; venv.create({OPT!r}); print(glob.glob({OPT!r} + '/lib/python3*/site-packages')[0])")
                    .stdout.strip())
    import capstone
    import elftools

    for d in (Path(capstone.__file__).parent, Path(elftools.__file__).parent, REPO / "src" / "bincfi"):
        sudo("cp", "-r", d, packages)
    sudo("tee", BINCFI, input=f"#!{OPT}/bin/python3\nimport sys\nfrom bincfi.cli import main\nsys.exit(main())\n")
    sudo("chmod", "755", BINCFI)
    sudo("chown", "-R", "root:root", OPT)
    # Compiled now: root's umask on GitHub's runners would leave a later __pycache__ writable by others.
    sudo(f"{OPT}/bin/python3", "-m", "compileall", "-q", packages)
    sudo("chmod", "-R", "go-w", OPT)
    # GitHub's runners let every account write to /opt, so to replace what root would run here.
    if Path(OPT).parent.stat().st_mode & 0o022:
        r = sudo(BINCFI, "daemon", "enable", "--system", check=False)
        assert r.returncode != 0 and "someone else can change it: /opt." in r.stderr
        sudo("chmod", "go-w", Path(OPT).parent)
    sudo(BINCFI, "install-loader")
    # A lax umask, and a unit file left writable by others: neither may let a user change what root runs.
    units = [f"/etc/systemd/system/bincfid.{kind}" for kind in ("service", "socket")]
    sudo("install", "-m", "666", "/dev/null", units[0])
    out = sudo("sh", "-c", f"umask 0; exec {BINCFI} daemon enable --system")
    assert "enabled" in out.stdout
    assert [os.stat(u).st_mode & 0o777 for u in units] == [0o644, 0o644]
    yield
    print(sudo("journalctl", "-u", "bincfid.service", "-n", "50", "--no-pager", check=False).stdout)
    print(sudo(BINCFI, "daemon", "log", "--system", check=False).stdout[-6000:])


def test_socket_activation_and_group(enabled):
    sudo(BINCFI, "prewarm", "--system", "--no-discover", "/usr/bin/true")
    run = ("env", "BINCFI_UNINSTRUMENTED=wait", BINCFI, "run", "--system", "/usr/bin/id", "-u")
    assert sudo("systemctl", "is-active", "bincfid.service", check=False).stdout.strip() != "active"
    r = sudo("-u", "daemon", *run)
    assert r.stdout == "1\n"
    assert sudo("systemctl", "is-active", "bincfid.service").stdout.strip() == "active"
    # Restarted under the same socket.
    sudo("systemctl", "restart", "bincfid.service")
    assert sudo("-u", "daemon", "env", "BINCFI_UNINSTRUMENTED=wait", BINCFI, "run", "--system", "/usr/bin/uname").stdout == "Linux\n"
    # One group only: systemd's own setting, nothing of ours.
    sudo("mkdir", "-p", "/etc/systemd/system/bincfid.socket.d")
    sudo("tee", "/etc/systemd/system/bincfid.socket.d/group.conf", input="[Socket]\nSocketMode=0660\nSocketGroup=mail\n")
    try:
        sudo("systemctl", "daemon-reload")
        sudo("systemctl", "stop", "bincfid.service", "bincfid.socket")
        sudo("systemctl", "start", "bincfid.socket")
        who = ("env", "BINCFI_UNINSTRUMENTED=wait", BINCFI, "run", "--system", "/usr/bin/arch")
        r = sudo("-u", "daemon", *who, check=False)
        assert r.returncode == 127 and "bincfid unavailable" in r.stderr
        assert sudo("-u", "mail", *who).returncode == 0
    finally:
        sudo("rm", "-r", "/etc/systemd/system/bincfid.socket.d")
        sudo("systemctl", "daemon-reload")
        sudo("systemctl", "stop", "bincfid.service", "bincfid.socket")
        sudo("systemctl", "start", "bincfid.socket")


def _status(path: str = "/") -> str:
    return subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"http://127.0.0.1:6081{path}"],
                          capture_output=True, text=True).stdout


def _wait_status(want: str) -> None:
    end = time.monotonic() + 60
    while (got := _status()) != want:
        assert time.monotonic() < end, (got, sudo("journalctl", "-u", "varnish", "-n", "60", "--no-pager").stdout)
        time.sleep(0.2)


def test_varnish_as_packaged(enabled):
    """Its own unit, started as root, VCL loaded as vcache: start, serve, reload, stop."""
    if shutil.which("varnishd") is None:
        pytest.skip("needs varnish")
    sudo("systemctl", "stop", "varnish")
    sudo(BINCFI, "jit", "enable", "--system", "/usr/sbin/varnishd", "pcre2")
    r = sudo(BINCFI, "prewarm", "--system", "-q", "--exclude", "*LLVM*", "/usr/sbin/varnishd", "/usr/bin/gcc", "/usr/bin/as",
             "/usr/bin/ld.bfd", "/usr/bin/make", "/usr/bin/rm", "/usr/bin/mv", "/usr/bin/touch", "/bin/sh",
             *(f"{GCC}/{p}" for p in ("cc1", "collect2", "lto-wrapper", "lto1")), check=False)
    print(r.stdout[-3000:])
    sudo("mkdir", "-p", "/etc/systemd/system/varnish.service.d")
    sudo("tee", "/etc/systemd/system/varnish.service.d/bincfi.conf", input=DROP_IN)
    vcl = 'vcl 4.1;\nbackend default none;\nsub vcl_recv { return (synth(%s, "x")); }\n'
    sudo("tee", "/etc/varnish/default.vcl", input=vcl % 200)
    sudo("systemctl", "daemon-reload")
    sudo("systemctl", "start", "varnish")
    _wait_status("200")
    sudo("tee", "/etc/varnish/default.vcl", input=vcl % 201)
    sudo("systemctl", "reload", "varnish")
    _wait_status("201")
    pids = sudo("cat", "/sys/fs/cgroup/system.slice/varnish.service/cgroup.procs").stdout.split()
    assert len(pids) >= 2
    private = set()
    for pid in pids:
        maps = [line.split(None, 5) for line in sudo("cat", f"/proc/{pid}/maps").stdout.splitlines()]
        files = {m[5] for m in maps if "x" in m[1] and len(m) == 6 and m[5].startswith("/")}
        assert all(f.startswith(f"{system.STORE}/") or f == "/usr/lib64/ld-bincfi64.so.2" for f in files), files
        private |= {f for f in files if f.startswith(f"{system.USERS}/")}
    vcache = subprocess.run(["id", "-u", "vcache"], capture_output=True, text=True).stdout.strip()
    assert len(private) == 2 and all(f.startswith(f"{system.USERS}/{vcache}/") for f in private), private
    log = [line for line in sudo(BINCFI, "daemon", "log", "--system", "-n", "1000").stdout.splitlines() if " request " in line]
    made = [line for line in log if f"uid={vcache} " in line]
    assert len(made) == 2 and all("vgc.so" in line for line in made), log
    sudo("systemctl", "stop", "varnish")
    # systemd sends SIGTERM to the cache child too, and the manager may report that as a failure:
    # exit status 64, with and without binCFI. It exits by itself, and nothing crashed.
    ended = dict(line.split("=", 1) for line in
                 sudo("systemctl", "show", "varnish", "-p", "ExecMainCode", "-p", "ExecMainStatus").stdout.splitlines())
    assert ended["ExecMainCode"] == "1" and ended["ExecMainStatus"] in ("0", "64"), ended  # 1: CLD_EXITED
    journal = sudo("journalctl", "-u", "varnish", "--no-pager", "-o", "cat").stdout
    assert set(re.findall(r"died signal=(\d+)", journal)) <= {"15"}, journal[-3000:]
