# SPDX-License-Identifier: BSD-2-Clause
"""The system store and root's bincfid, tested as root in a mount namespace of its own: there
/var/lib/bincfi, /run/bincfi, the binCFI loader, /etc/passwd and a root-owned installation of
this checkout are the test's, and the machine's are untouched. Needs `sudo -n`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import capstone
import elftools
import pytest

from bincfi import system
from tests.wait.conftest import need_sudo

REPO = Path(__file__).parents[2]
OPT = "/opt/bincfi-test"
BINCFI = f"{OPT}/bin/bincfi"
ALICE, BOB = 5101, 5102  # uids that name nobody here; the box's passwd gives them names
PASSWD = f"""alice:x:{ALICE}:5100::/nonexistent:/bin/sh
bob:x:{BOB}:5100::/nonexistent:/bin/sh
bincfi:x:5109:5109::/nonexistent:/usr/sbin/nologin
"""


def system_python() -> str:
    """A python3 of root's that can run binCFI: not uv's, which is in the user's home."""
    for p in ("/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/python3.13", "/usr/bin/python3.14"):
        if os.path.exists(p) and subprocess.run([p, "-c", "import sys, venv; sys.exit(sys.version_info < (3, 12))"],
                                                capture_output=True).returncode == 0:
            return p
    pytest.skip("needs the system's python3, 3.12 or later, with venv")


class Box:
    """The namespace. `root(...)` and `user(uid, ...)` run a command in it."""

    def __init__(self, work: Path):
        self.work = work
        self.holder: subprocess.Popen | None = None
        self.pid = 0
        self.daemon: subprocess.Popen | None = None

    def open(self) -> None:
        w = self.work
        site = w / "venv"
        subprocess.run([system_python(), "-m", "venv", "--without-pip", "--copies", site], check=True)
        packages = next(site.glob("lib/python3*/site-packages"))
        for module in (capstone, elftools):
            shutil.copytree(Path(module.__file__).parent, packages / module.__name__)
        shutil.copytree(REPO / "src" / "bincfi", packages / "bincfi", ignore=shutil.ignore_patterns("__pycache__"))
        (site / "bin" / "bincfi").write_text(f"#!{OPT}/bin/python3\nimport sys\nfrom bincfi.cli import main\nsys.exit(main())\n")
        (site / "bin" / "bincfi").chmod(0o755)
        subprocess.run([sys.executable, "-m", "bincfi.cli", "install-loader", "--dest", w / "loader"], check=True, cwd=REPO,
                       capture_output=True)
        (w / "passwd").write_text(Path("/etc/passwd").read_text() + PASSWD)
        loader = "/lib64/ld-bincfi64.so.2"
        script = f"""set -e
mount -t tmpfs -o mode=755 tmpfs /opt
mkdir {OPT} && cp -a {site}/. {OPT}/ && chown -R root:root {OPT} && chmod -R go-w {OPT}
{OPT}/bin/python3 -m compileall -q {OPT}/lib
cp {w}/loader /opt/loader && chown root:root /opt/loader && chmod 755 /opt/loader
mount --bind /opt/loader {loader}
mount -t tmpfs -o mode=755 tmpfs /var/lib
mount -t tmpfs -o mode=755 tmpfs /run
cp {w}/passwd /opt/passwd && mount --bind /opt/passwd /etc/passwd
echo $$; exec sleep infinity
"""
        if not os.path.exists(loader):
            pytest.skip(f"needs {loader}, to mount the test's over it")
        self.holder = subprocess.Popen(["sudo", "-n", "unshare", "-m", "--propagation", "private", "sh", "-c", script],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.holder.stdout.readline().strip()
        assert line.isdigit(), self.holder.stderr.read()
        self.pid = int(line)

    def argv(self, *words, env: dict | None = None, uid: int = 0, gid: int = 0) -> list[str]:
        out = ["sudo", "-n", "nsenter", "-t", str(self.pid), "-m", f"--wd={'/'}"]
        if uid:
            out += ["setpriv", f"--reuid={uid}", f"--regid={gid or 5100}", "--clear-groups"]
        return [*out, "env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8",
                *(f"{k}={v}" for k, v in (env or {}).items()), *map(str, words)]

    def root(self, *words, env=None, timeout: float = 300, **kw) -> subprocess.CompletedProcess:
        return subprocess.run(self.argv(*words, env=env), capture_output=True, text=True, timeout=timeout, **kw)

    def user(self, uid: int, *words, env=None, timeout: float = 120, **kw) -> subprocess.CompletedProcess:
        return subprocess.run(self.argv(*words, env=env, uid=uid), capture_output=True, text=True, timeout=timeout, **kw)

    def python(self, code: str, *args, uid: int = 0, timeout: float = 120) -> subprocess.CompletedProcess:
        return subprocess.run(self.argv(f"{OPT}/bin/python3", "-c", code, *args, uid=uid), capture_output=True, text=True,
                              timeout=timeout)

    # -- the service -------------------------------------------------------------------------------

    def start(self, *options: str) -> None:
        self.daemon = subprocess.Popen(self.argv(BINCFI, "daemon", "run", "--system", *options), stderr=subprocess.PIPE,
                                       text=True)
        line = self.daemon.stderr.readline()
        assert "serves" in line, line + self.daemon.stderr.read()

    def stop(self) -> None:
        if self.daemon is not None and self.daemon.poll() is None:
            r = self.root(BINCFI, "daemon", "stop", "--system")
            assert r.returncode == 0, r.stdout + r.stderr
            self.daemon.wait(30)
        self.daemon = None

    def service_pid(self) -> int:
        return int(self.root("cat", system.SOCKET + ".lock").stdout)

    def log(self, event: str | None = None) -> list[dict]:
        text = self.root("cat", system.STORE / "bincfid.log").stdout
        out = [json.loads(line) for line in text.splitlines()]
        return [e for e in out if event is None or e["event"] == event]

    def exists(self, path) -> bool:
        return self.root("test", "-e", path).returncode == 0

    def tree(self, uid: int) -> list[str]:
        """The build-ids of the copies in uid's tree (0 included)."""
        from bincfi.store import FORMAT_DIR

        out = self.root("find", system.tree(uid) / FORMAT_DIR, "-type", "f", "-not", "-name", ".*").stdout.split()
        return sorted("".join(p.split("/")[-2:]) for p in out)

    def close(self) -> None:
        self.stop()
        if self.pid:
            subprocess.run(["sudo", "-n", "kill", str(self.pid)], capture_output=True)
            self.holder.wait(30)


@pytest.fixture(scope="session")
def box(tmp_path_factory):
    need_sudo()
    b = Box(tmp_path_factory.mktemp("sysd"))
    b.work.chmod(0o755)
    t0 = time.monotonic()
    b.open()
    try:
        r = b.root(BINCFI, "prewarm", "--system", "--no-discover", "/usr/bin/true", "/usr/bin/id", "/usr/bin/setpriv")
        assert r.returncode == 0, r.stdout + r.stderr
        print(f"box ready in {time.monotonic() - t0:.0f} s")
        yield b
    finally:
        b.close()


@pytest.fixture
def served(box):
    """The box with root's bincfid running and no user's tree."""
    box.stop()
    box.root("sh", "-c", f"rm -rf {system.USERS}/* {system.STORE}/bincfid.log {system.JOBS}/*")
    box.start()
    yield box
    box.stop()


def public_dir(box: Box, name: str, uid: int = 0, mode: str = "755") -> str:
    """A directory in the box's /opt (root's, so everything above it is) for test files."""
    d = f"/opt/{name}"
    r = box.root("sh", "-c", f"rm -rf {d}; mkdir {d}; chown {uid}:{5100 if uid else 0} {d}; chmod {mode} {d}")
    assert r.returncode == 0, r.stderr
    return d


def install(box: Box, src, dst: str, uid: int = 0, mode: str = "755") -> str:
    r = box.root("sh", "-c", f"cp {os.fspath(src)} {dst}; chown {uid}:{5100 if uid else 0} {dst}; chmod {mode} {dst}")
    assert r.returncode == 0, r.stderr
    return dst
