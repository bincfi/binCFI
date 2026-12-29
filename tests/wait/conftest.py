# SPDX-License-Identifier: BSD-2-Clause
"""Fixtures of the wait-mode tests: a bincfid per test, on a store and a socket of its own."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from bincfi import store
from bincfi.daemon import protocol as P

BINCFI = Path(sys.prefix) / "bin" / "bincfi"


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    env.update(extra)
    return env


class Service:
    """`bincfi daemon run` on `root`, listening on `sock`."""

    def __init__(self, root: Path, sock: str, *options: str, prefix: tuple[str, ...] = ()):
        """`prefix`: a command the service runs under (strace)."""
        self.root, self.sock, self.options, self.prefix = root, sock, options, prefix
        self.proc: subprocess.Popen | None = None

    def start(self, *extra: str) -> Service:
        self.proc = subprocess.Popen(
            [*self.prefix, str(BINCFI), "daemon", "run", "--store", str(self.root), "--socket", self.sock, *self.options, *extra],
            stderr=subprocess.PIPE, text=True, env=clean_env(), start_new_session=True)
        line = self.proc.stderr.readline()
        assert "serves" in line, f"bincfid did not start: {line}{self.proc.stderr.read() if self.proc.poll() is not None else ''}"
        return self

    @property
    def pid(self) -> int:
        return self.proc.pid

    def events(self, event: str | None = None) -> list[dict]:
        p = self.root / store.LOG
        if not p.exists():
            return []
        out = [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
        return [e for e in out if event is None or e["event"] == event]

    def status(self) -> dict:
        from tests.wait import client

        s = client.connect(self.sock, 10)
        P.send(s, P.Request(kind=P.KIND_STATUS).pack())
        return json.loads(client.receive_all(s).final.text)

    def wait_for(self, what, timeout: float = 60.0, every: float = 0.05):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            got = what()
            if got:
                return got
            time.sleep(every)
        raise AssertionError(f"timed out after {timeout} s waiting for {what}")

    def stop(self) -> int | None:
        if self.proc is None or self.proc.poll() is not None:
            return self.proc.returncode if self.proc else None
        pid = self.service_pid
        if pid:
            os.kill(pid, signal.SIGTERM)
        try:
            return self.proc.wait(30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()

    @property
    def service_pid(self) -> int | None:
        """The service's own pid: under a prefix, not the prefix's."""
        if not self.prefix:
            return self.proc.pid
        from bincfi.daemon.listener import running_pid

        return running_pid(self.sock)

    def kill(self, sig: int = signal.SIGKILL) -> None:
        os.kill(self.service_pid, sig)
        if sig in (signal.SIGKILL, signal.SIGTERM) and not self.prefix:  # strace stays while it traces a job
            self.proc.wait(30)


def jobs_done(root: Path, timeout: float = 300.0) -> None:
    """Wait until no process holds a module lock of `root` (jobs outlive their service)."""
    end = time.monotonic() + timeout
    locks = root / store.LOCK_DIR
    while time.monotonic() < end:
        if not locks.is_dir() or not any(store.locked(p) for p in locks.iterdir()):
            return
        time.sleep(0.1)
    raise AssertionError(f"a job of {root} still runs after {timeout} s")


@pytest.fixture
def wait_dir():
    """A short directory (a socket path holds 107 bytes) for the store and the socket."""
    d = Path(tempfile.mkdtemp(prefix="bcw", dir="/tmp"))
    yield d
    jobs_done(d / "store")
    if not os.environ.get("BINCFI_TEST_KEEP"):
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def service(wait_dir):
    """A bincfid without prefetch, started; `service.options` for another start."""
    s = Service(wait_dir / "store", str(wait_dir / "s.sock"), "--no-prefetch")
    s.start()
    yield s
    s.stop()


def need_sudo() -> None:
    """Skip unless `sudo -n` works (another user's process; not in a distribution root, where
    only uid 0 is mapped and sudo may not be installed)."""
    try:
        ok = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    if not ok:
        pytest.skip("needs sudo -n")


def system_lib(name: str) -> str:
    for d in ("/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib64", "/usr/lib64"):
        if os.path.exists(f"{d}/{name}"):
            return os.path.realpath(f"{d}/{name}")
    pytest.skip(f"needs {name}")
