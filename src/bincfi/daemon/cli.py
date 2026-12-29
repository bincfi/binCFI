# SPDX-License-Identifier: BSD-2-Clause
"""`bincfi daemon run|start|stop|status|log|enable|disable` (cli.py registers it).

`run` serves in the foreground (systemd runs this). `start` runs it in the background, or starts
the systemd socket when the units are enabled. `enable` writes ~/.config/systemd/user/bincfid.
{socket,service} with this bincfi's absolute path and the store, and enables the socket: the
service then starts at the first request.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from bincfi.progress import Progress, duration

UNITS = ("bincfid.socket", "bincfid.service")
START_PATIENCE = 20.0


def add_parser(sub) -> None:
    from bincfi.cli import store_root

    p = sub.add_parser(
        "daemon",
        help="bincfid, the service that rewrites a missing module while a wait-mode process waits",
        description="run: serve in the foreground; start: in the background (or start the systemd socket); stop "
        "[--abort]: stop it (running rewrites finish unless --abort); status; log [-f]; enable/disable: the systemd "
        "user units (the service starts at the first request)",
    )
    p.add_argument("action", choices=("run", "start", "stop", "status", "log", "enable", "disable"))
    p.add_argument("--store", type=Path, help="store directory (default: $BINCFI_STORE or ~/.cache/bincfi/store)")
    p.add_argument("--socket", help="socket path (default: $BINCFI_SOCKET, else $XDG_RUNTIME_DIR/bincfi/bincfid.sock, else /run/user/UID/bincfi/bincfid.sock, else STORE/tmp/bincfid.sock)")
    p.add_argument("--loader", type=Path, help="interpreter for copies of executables (default /lib64/ld-bincfi64.so.2)")
    p.add_argument("-j", "--jobs", type=int, help="rewrites at once (default: half the cores, at most 8)")
    p.add_argument("--no-prefetch", action="store_true",
                   help="rewrite only what is asked for, not also what a requested module loads")
    p.add_argument("--abort", action="store_true", help="stop: also end the running rewrites")
    p.add_argument("--timeout", type=float, default=None,
                   help="stop: seconds to go on answering the processes waiting now (default 10)")
    p.add_argument("-f", "--follow", action="store_true", help="log: keep printing new lines")
    p.add_argument("-n", "--lines", type=int, default=40, help="log: lines to show (default 40)")
    p.add_argument("--json", action="store_true", help="status, log: print the JSON as it is")
    p.add_argument("--ready-fd", type=int, help=argparse.SUPPRESS)
    p.set_defaults(func=lambda args: cmd_daemon(args, store_root(args)))


def cmd_daemon(args: argparse.Namespace, root: Path) -> int:
    from bincfi.daemon import protocol

    sock = args.socket or protocol.default_socket(root=root.absolute())
    return {"run": _run, "start": _start, "stop": _stop, "status": _status, "log": _log,
            "enable": _enable, "disable": _disable}[args.action](args, root.absolute(), sock)


def _say(text: str) -> None:
    print(f"bincfi: {text}", file=sys.stderr)


# -- run and start ---------------------------------------------------------------------------


def _run(args, root: Path, sock: str) -> int:
    from bincfi.daemon.listener import ListenerError
    from bincfi.daemon.service import STOP_TIMEOUT, Service

    service = Service(root, sock, loader=str(args.loader) if args.loader else None, jobs=args.jobs,
                      prefetch=not args.no_prefetch,
                      stop_timeout=args.timeout if args.timeout is not None else STOP_TIMEOUT)
    ready = args.ready_fd

    def started() -> None:
        _say(f"bincfid serves {root} on {service.listener.path} (pid {os.getpid()})")
        if ready is not None:
            os.write(ready, b"ready\n")
            os.close(ready)

    try:
        service.on_ready = started
        return service.run()
    except ListenerError as exc:
        if ready is not None:
            os.write(ready, f"error: {exc}\n".encode())
        _say(str(exc))
        return 1


def _units_enabled() -> bool:
    return _systemctl("is-enabled", "--quiet", "bincfid.socket", check=False) == 0


def _systemctl(*words: str, check: bool = True) -> int:
    if shutil.which("systemctl") is None:
        if check:
            raise OSError("systemctl is not available")
        return 1
    out = subprocess.run(["systemctl", "--user", *words], capture_output=True, text=True)
    if check and out.returncode:
        raise OSError(f"systemctl --user {' '.join(words)}: {out.stderr.strip() or f'status {out.returncode}'}")
    return out.returncode


def _ask(sock: str, kind: int, flags: int = 0, arg: int = 0, timeout: float = 5.0):
    """One STATUS or STOP request (`arg`: its `pid` field); the reply, or None if no service
    answers."""
    from bincfi.daemon import protocol

    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    s.settimeout(timeout)
    try:
        s.connect(sock)
        protocol.send(s, protocol.Request(kind=kind, flags=flags, pid=arg).pack())
        data, fds = protocol.receive(s)
        return protocol.unpack_reply(data, fds) if data else None
    except OSError:
        return None
    finally:
        s.close()


def _start(args, root: Path, sock: str) -> int:
    from bincfi.daemon.listener import running_pid

    if (pid := running_pid(sock)) is not None:
        print(f"bincfid already runs (pid {pid}) on {sock}")
        return 0
    if args.socket is None and _units_enabled():
        _systemctl("start", "bincfid.socket")
        print("bincfid.socket started: the service starts at the first request (systemd)")
        return 0
    r, w = os.pipe()
    words = [str(Path(sys.prefix) / "bin" / "bincfi"), "daemon", "run", "--store", str(root), "--socket", sock,
             "--ready-fd", str(w)]
    if args.loader:
        words += ["--loader", str(args.loader)]
    if args.jobs:
        words += ["-j", str(args.jobs)]
    if args.no_prefetch:
        words.append("--no-prefetch")
    if not Path(words[0]).exists():
        words[:1] = [sys.executable, "-m", "bincfi.cli"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("BINCFI_")}
    with open(os.devnull, "r+b") as null:
        proc = subprocess.Popen(words, stdin=null, stdout=null, stderr=null, pass_fds=(w,), start_new_session=True,
                                env=env, cwd="/")
    os.close(w)
    got = b""
    end = time.monotonic() + START_PATIENCE
    display = Progress()
    try:
        while b"\n" not in got and time.monotonic() < end:
            display.finding("starting bincfid", "", duration(time.monotonic() - (end - START_PATIENCE)))
            import select

            if select.select([r], [], [], 0.25)[0]:
                chunk = os.read(r, 4096)
                if not chunk:
                    break
                got += chunk
    finally:
        display.close()
        os.close(r)
    line = got.decode(errors="replace").strip()
    if line == "ready":
        print(f"bincfid started (pid {proc.pid}): serves {root} on {sock}")
        return 0
    if proc.poll() is None and not line:
        _say(f"bincfid did not start within {START_PATIENCE:.0f} s (pid {proc.pid})")
        return 1
    _say(line.removeprefix("error: ") or f"bincfid exited with status {proc.wait()}")
    return 1


# -- stop --------------------------------------------------------------------------------------


ABORT_WAIT = 10.0  # seconds for the jobs `--abort` ended to exit (they remove their unfinished files)


def _stop(args, root: Path, sock: str) -> int:
    from bincfi.daemon import protocol
    from bincfi.daemon.listener import running_pid
    from bincfi.daemon.service import STOP_TIMEOUT

    systemd = args.socket is None and _units_enabled()
    pid = running_pid(sock)
    if pid is None:
        if systemd:
            _systemctl("stop", "bincfid.socket", check=False)
            print("bincfid was not running; bincfid.socket stopped (until `bincfi daemon start` or the next login)")
        else:
            print("bincfid is not running")
        return 0
    wait = args.timeout if args.timeout is not None else STOP_TIMEOUT
    reply = _ask(sock, protocol.KIND_STOP, protocol.FLAG_ABORT if args.abort else 0, max(1, round(wait)))
    answered = reply is not None and reply.type == protocol.STATUS
    jobs: dict[int, int | None] = {}  # with --abort: the jobs the service ended, and a pidfd of each
    if answered and args.abort:
        try:
            jobs = {int(p): _pidfd(int(p)) for p in json.loads(reply.text).get("jobs", [])}
        except (ValueError, TypeError, AttributeError):
            answered = False
    if not answered:  # SIGTERM stops it the same way, but cannot carry --abort (PR #37's review)
        _say(f"bincfid (pid {pid}) did not answer the stop request: stopping it with SIGTERM"
             + (", which lets its running rewrites go on" if args.abort else ""))
        os.kill(pid, signal.SIGTERM)
    timeout = wait + 5.0
    end = time.monotonic() + timeout
    display = Progress()
    try:
        while _alive(pid) and time.monotonic() < end:
            display.finding("stopping bincfid", "", f"pid {pid}, answering the processes waiting now")
            time.sleep(0.2)
    finally:
        display.close()
    if _alive(pid):
        _close_pidfds(jobs)
        _say(f"bincfid (pid {pid}) has not stopped after {timeout:.0f} s")
        return 1
    if systemd:
        _systemctl("stop", "bincfid.socket", "bincfid.service", check=False)
    if args.abort and answered:
        return _jobs_ended(jobs)
    running = _held_locks(root)
    if args.abort:  # not carried out: only no module lock held shows that no rewrite runs
        if running:
            _say(f"bincfid stopped; --abort was not carried out: {running} module lock{'s are' if running != 1 else ' is'} "
                 "held, so rewrites it started may go on")
            return 1
        print("bincfid stopped; no rewrite was running")
        return 0
    print("bincfid stopped" + (f"; {running} rewrite{'s' if running != 1 else ''} it started go on and put "
                               "their copies in the store" if running else ""))
    return 0


def _pidfd(pid: int) -> int | None:
    """A pidfd of `pid` (readable once it exits); -1 if it is gone; None without pidfds."""
    try:
        return os.pidfd_open(pid)
    except ProcessLookupError:
        return -1
    except (OSError, AttributeError):
        return None


def _close_pidfds(jobs: dict[int, int | None]) -> None:
    for fd in jobs.values():
        if fd is not None and fd >= 0:
            os.close(fd)


def _job_runs(pid: int, fd: int | None) -> bool:
    if fd is None:
        return _alive(pid)
    return fd >= 0 and not select.select([fd], [], [], 0)[0]


def _jobs_ended(jobs: dict[int, int | None]) -> int:
    """`daemon stop --abort`, answered: success only once every job the service ended has exited."""
    end = time.monotonic() + ABORT_WAIT
    display = Progress()
    try:
        while (left := [p for p, fd in jobs.items() if _job_runs(p, fd)]) and time.monotonic() < end:
            display.finding("stopping bincfid", "", f"ending {len(left)} rewrite{'s' if len(left) != 1 else ''}")
            time.sleep(0.1)
    finally:
        display.close()
        _close_pidfds(jobs)
    n = len(jobs)
    if left:
        _say(f"bincfid stopped; {len(left)} of its {n} running rewrite{'s' if n != 1 else ''} did not end within "
             f"{ABORT_WAIT:.0f} s of SIGTERM (pid {', '.join(map(str, left))})")
        return 1
    print("bincfid stopped; " + (f"its {n} running rewrite{'s were' if n != 1 else ' was'} ended" if n
                                 else "no rewrite was running"))
    return 0


def _held_locks(root: Path) -> int:
    from bincfi import store

    locks = root / store.LOCK_DIR
    return sum(store.locked(p) for p in locks.iterdir()) if locks.is_dir() else 0


def _alive(pid: int) -> bool:
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return st.rsplit(")", 1)[1].split()[0] != "Z"


# -- status and log -------------------------------------------------------------------------------


def _status(args, root: Path, sock: str) -> int:
    from bincfi.daemon import protocol
    from bincfi.daemon.listener import running_pid

    pid = running_pid(sock)
    reply = _ask(sock, protocol.KIND_STATUS) if pid is not None else None
    if reply is None or reply.type != protocol.STATUS:
        enabled = args.socket is None and _units_enabled()
        if args.json:
            print(json.dumps({"running": False, "socket": sock, "systemd": enabled}))
        else:
            print("bincfid: not running" + (" (bincfid.socket is enabled: it starts at the first request)"
                                            if enabled else "; start it with `bincfi daemon start`"))
        return 3
    st = json.loads(reply.text)
    if args.json:
        print(json.dumps({"running": True, **st}, indent=1))
        return 0
    c = st["counts"]
    print(f"bincfid: running (pid {st['pid']}, {duration(time.time() - st['since'])})"
          + (", stopping" if st["stopping"] else "") + (", started by systemd" if st["activated"] else ""))
    print(f"  store:    {st['store']}")
    print(f"  socket:   {st['socket']}")
    print(f"  requests: {c['requests']} ({c['hit']} in the store, {c['joined']} joined, {c['queued']} rewritten, "
          f"{c['failed']} known failures, {c['refused']} refused); prefetched {c['prefetch']}")
    for what, jobs in (("running", st["running"]), ("queued", st["queued"])):
        for j in jobs:
            share = f" {j['share']:.0%}" if what == "running" else ""
            print(f"  {what:8}  {Path(j['name']).name}: {j['stage']}{share}, {duration(j['seconds'])}, "
                  f"{j['waiters']} waiting")
    return 0


def _log(args, root: Path, sock: str) -> int:
    from bincfi import store

    p = root / store.LOG
    if not p.exists():
        print(f"bincfid has not written {p} yet")
        return 0
    with open(p) as f:
        lines = f.readlines()[-args.lines:] if args.lines > 0 else []
        for line in lines:
            _print_log(line, args.json)
        while args.follow:
            line = f.readline()
            if line:
                _print_log(line, args.json)
            else:
                time.sleep(0.5)
    return 0


def _print_log(line: str, raw: bool) -> None:
    if raw:
        print(line.rstrip("\n"), flush=True)
        return
    try:
        e = json.loads(line)
    except ValueError:
        return
    t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.pop("t", 0)))
    event = e.pop("event", "?")
    print(f"{t} {event:8} " + " ".join(f"{k}={v}" for k, v in e.items() if v not in (None, "")), flush=True)


# -- systemd units ---------------------------------------------------------------------------------


def unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user"


def unit_text(name: str, bincfi: str, words: list[str]) -> str:
    text = (Path(__file__).parent / "systemd" / name).read_text()
    return text.replace("@BINCFI@", bincfi).replace("@ARGS@", " ".join(words))


def _enable(args, root: Path, sock: str) -> int:
    from bincfi.daemon.listener import running_pid

    if args.socket is not None:
        _say("--socket: the systemd units use the default socket ($XDG_RUNTIME_DIR/bincfi/bincfid.sock)")
        return 2
    if (pid := running_pid(sock)) is not None and not _units_enabled():
        _say(f"a bincfid started by hand runs (pid {pid}): stop it first (bincfi daemon stop)")
        return 1
    bincfi = Path(sys.prefix) / "bin" / "bincfi"
    if not bincfi.exists():
        _say(f"{bincfi} does not exist: enable from an installed bincfi")
        return 1
    words = ["--store", str(root)]
    if args.loader:
        words += ["--loader", str(args.loader.absolute())]
    if args.jobs:
        words += ["-j", str(args.jobs)]
    if args.no_prefetch:
        words.append("--no-prefetch")
    if any(c.isspace() or c in "%\\\"'" for w in [str(bincfi), *words] for c in w):
        _say("the path of bincfi or of the store has a space, quote or %: systemd units cannot name it as it is")
        return 1
    d = unit_dir()
    d.mkdir(parents=True, exist_ok=True)
    for name in UNITS:
        (d / name).write_text(unit_text(name, str(bincfi), words))
    try:
        _systemctl("daemon-reload")
        _systemctl("enable", "--now", "bincfid.socket")
    except OSError as exc:
        _say(str(exc))
        return 1
    print(f"enabled: {d / UNITS[0]}, {d / UNITS[1]}; bincfid starts at the first request (store {root})")
    return 0


def _disable(args, root: Path, sock: str) -> int:
    d = unit_dir()
    _systemctl("disable", "--now", "bincfid.socket", check=False)
    _systemctl("stop", "bincfid.service", check=False)
    removed = [n for n in UNITS if (d / n).exists()]
    for n in removed:
        (d / n).unlink()
    _systemctl("daemon-reload", check=False)
    print("disabled" + (f"; removed {', '.join(str(d / n) for n in removed)}" if removed else ""))
    return 0
