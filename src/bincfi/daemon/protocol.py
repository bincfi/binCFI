# SPDX-License-Identifier: BSD-2-Clause
"""bincfid's protocol (docs/design.md, M6): one request per connection on a SOCK_SEQPACKET
socket, so message boundaries hold and no descriptor stays open in the requesting process.

Every message starts with HEADER {u32 magic "BCFD", u16 proto, u16 type}, little-endian.

  REQUEST   client -> service: REQUEST_BODY, plus the original's descriptor (SCM_RIGHTS) for
            LIB, MAIN and EXEC. `fmt`, `abi_min`/`abi_cur`: the header format the requesting
            loader reads and its interface ranges (abi.py), so that the service never answers
            with a copy that loader refuses. `pid`: the requesting process, for the log (the
            service takes the peer's credentials, SO_PEERCRED); in KIND_STOP, the seconds to go
            on answering the processes waiting (0: the service's own default).
  ACCEPTED  ACCEPTED_BODY: job id, queue position (0: running), large (a module that takes
            minutes and gigabytes: deploy.LARGE_CODE)
  PROGRESS  PROGRESS_BODY, every second: per mille done, seconds, queue position, stage, name
  OK        the copy's descriptor (SCM_RIGHTS), opened read-only
  FAIL      FAIL_BODY: a code (FAILS) and a reason
  STATUS    a JSON text: the answer to a STATUS request; and to KIND_STOP, {stopping, abort,
            jobs: the pids of the jobs running, which FLAG_ABORT ends}

A proto outside [PROTO_MIN, PROTO_CUR] gets FAIL VERSION. The loader and the service may come
from different binCFIs (the loader is system-wide, the service is the user's), so a change here
bumps PROTO_CUR, and a change old loaders cannot follow also PROTO_MIN, like the interface
versions of abi.py (docs/abi.md). runtime/ldso/waitc.c has the same layouts; `cflags` gives it
the numbers and the sizes it asserts.
"""

from __future__ import annotations

import array
import os
import socket
import struct
from dataclasses import dataclass

MAGIC = 0x44464342  # b"BCFD"
PROTO_CUR = 1
PROTO_MIN = 1

# message types
REQUEST, ACCEPTED, PROGRESS, OK, FAIL, STATUS = 1, 2, 3, 4, 5, 6
# request kinds: a library ld.so opened, the program ld.so opened (`bincfi run`, a followed
# exec), a program exec following is about to start, the service's state, stopping it
LIB, MAIN, EXEC, KIND_STATUS, KIND_STOP = 1, 2, 3, 4, 5
KINDS = {LIB: "lib", MAIN: "main", EXEC: "exec", KIND_STATUS: "status", KIND_STOP: "stop"}
FLAG_ABORT = 1  # KIND_STOP: end the running jobs too

FAILS = {
    "VERSION": 1,  # protocol version outside the service's range
    "STORE": 2,  # the request names another store than the service's
    "INTERFACE": 3,  # the copies this binCFI makes would be refused by that loader
    "NOBUILDID": 4,  # the store finds copies by build-id
    "REWRITE": 5,  # binCFI cannot rewrite the module (remembered: the failure cache)
    "NOSPACE": 6,  # the disk is full
    "TIMEOUT": 7,  # the job ran out of time
    "INTERNAL": 8,  # anything else: a job killed, a bad copy
    "STOPPED": 9,  # the service stopped before the job ran
    "BADREQ": 10,  # a malformed request
}
FAIL_NAMES = {v: k for k, v in FAILS.items()}

STORE_LEN, PATH_LEN, BID_LEN, STAGE_LEN, NAME_LEN, REASON_LEN = 512, 256, 32, 16, 64, 240
HEADER = struct.Struct("<IHH")
REQUEST_BODY = struct.Struct(f"<BBBBI8s8s{BID_LEN}s{STORE_LEN}s{PATH_LEN}s")
ACCEPTED_BODY = struct.Struct("<IIII")
PROGRESS_BODY = struct.Struct(f"<IIII{STAGE_LEN}s{NAME_LEN}s")
FAIL_BODY = struct.Struct(f"<II{REASON_LEN}s")
OK_BODY = struct.Struct("<II")
MAX_MESSAGE = 1 << 16  # STATUS's JSON is cut there
TICK = 1.0  # seconds between two PROGRESS messages to a waiting client
SILENCE = 30  # seconds without a message after which a client counts the service as stopped


class ProtocolError(Exception):
    pass


def default_socket(env=None, root=None) -> str:
    """Where bincfid listens, chosen as the loader chooses it (rt.c wait_settings):
    $BINCFI_SOCKET; else in the user's runtime directory, $XDG_RUNTIME_DIR or /run/user/<uid>,
    whichever exists first: <dir>/bincfi/bincfid.sock (what the systemd socket unit uses, %t);
    else, without one (no login session: WSL without a user systemd, cron, containers), in
    the store `root`: <store>/tmp/bincfid.sock."""
    env = os.environ if env is None else env
    if env.get("BINCFI_SOCKET", "").startswith("/"):
        return env["BINCFI_SOCKET"]
    for run in (env.get("XDG_RUNTIME_DIR", ""), f"/run/user/{os.getuid()}"):
        if run.startswith("/") and os.path.isdir(run):
            return f"{run}/bincfi/bincfid.sock"
    if root is None:
        from bincfi import store

        root = store.default_root()
    return f"{root}/tmp/bincfid.sock"


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode(errors="replace")


def _fixed(s: str, n: int) -> bytes:
    b = s.encode(errors="replace")[: n - 1]
    return b + b"\0" * (n - len(b))


@dataclass
class Request:
    kind: int
    pid: int = 0
    build_id: str = ""
    store: str = ""
    path: str = ""
    flags: int = 0
    abi_min: bytes = bytes(8)
    abi_cur: bytes = bytes(8)
    proto: int = PROTO_CUR
    fmt: int = 0

    def pack(self) -> bytes:
        bid = bytes.fromhex(self.build_id)[:31]
        body = REQUEST_BODY.pack(self.kind, self.flags, len(bid), self.fmt, self.pid, self.abi_min, self.abi_cur,
                                 bid.ljust(BID_LEN, b"\0"), _fixed(self.store, STORE_LEN), _fixed(self.path, PATH_LEN))
        return HEADER.pack(MAGIC, self.proto, REQUEST) + body


def header(data: bytes) -> tuple[int, int]:
    """(proto, type) of a message, or ProtocolError."""
    if len(data) < HEADER.size:
        raise ProtocolError("short message")
    magic, proto, typ = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise ProtocolError("not a bincfid message")
    return proto, typ


def unpack_request(data: bytes) -> Request:
    proto, typ = header(data)
    if typ != REQUEST:
        raise ProtocolError(f"message type {typ}, expected a request")
    if proto < PROTO_MIN or proto > PROTO_CUR:
        return Request(kind=0, proto=proto)  # the service answers FAIL VERSION
    if len(data) < HEADER.size + REQUEST_BODY.size:
        raise ProtocolError("short request")
    kind, flags, bidlen, fmt, pid, amin, acur, bid, store, path = REQUEST_BODY.unpack_from(data, HEADER.size)
    return Request(kind, pid, bid[: min(bidlen, 31)].hex(), _cstr(store), _cstr(path), flags, amin, acur, proto, fmt)


def accepted(job: int, position: int, large: bool, proto: int = PROTO_CUR) -> bytes:
    return HEADER.pack(MAGIC, proto, ACCEPTED) + ACCEPTED_BODY.pack(job, position, int(large), 0)


def progress(per_mille: int, seconds: int, position: int, stage: str, name: str, proto: int = PROTO_CUR) -> bytes:
    return HEADER.pack(MAGIC, proto, PROGRESS) + PROGRESS_BODY.pack(
        max(0, min(1000, per_mille)), max(0, seconds), position, 0, _fixed(stage, STAGE_LEN), _fixed(name, NAME_LEN))


def ok(proto: int = PROTO_CUR) -> bytes:
    return HEADER.pack(MAGIC, proto, OK) + OK_BODY.pack(0, 0)


def fail(code: str, reason: str, proto: int = PROTO_CUR) -> bytes:
    return HEADER.pack(MAGIC, proto, FAIL) + FAIL_BODY.pack(FAILS[code], 0, _fixed(reason, REASON_LEN))


def status(text: str, proto: int = PROTO_CUR) -> bytes:
    return HEADER.pack(MAGIC, proto, STATUS) + text.encode()[: MAX_MESSAGE - HEADER.size]


@dataclass
class Reply:
    type: int
    fd: int = -1
    job: int = 0
    position: int = 0
    large: bool = False
    per_mille: int = 0
    seconds: int = 0
    stage: str = ""
    name: str = ""
    code: str = ""
    reason: str = ""
    text: str = ""


def unpack_reply(data: bytes, fds: list[int]) -> Reply:
    _, typ = header(data)
    body = data[HEADER.size:]
    fd = fds[0] if fds else -1
    for extra in fds[1:]:
        os.close(extra)
    if typ == ACCEPTED:
        job, pos, large, _ = ACCEPTED_BODY.unpack_from(body)
        return Reply(typ, fd, job=job, position=pos, large=bool(large))
    if typ == PROGRESS:
        pm, secs, pos, _, stage, name = PROGRESS_BODY.unpack_from(body)
        return Reply(typ, fd, per_mille=pm, seconds=secs, position=pos, stage=_cstr(stage), name=_cstr(name))
    if typ == FAIL:
        code, _, reason = FAIL_BODY.unpack_from(body)
        return Reply(typ, fd, code=FAIL_NAMES.get(code, str(code)), reason=_cstr(reason))
    if typ == STATUS:
        return Reply(typ, fd, text=body.decode(errors="replace"))
    return Reply(typ, fd)


def send(sock: socket.socket, data: bytes, fd: int | None = None) -> None:
    anc = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))] if fd is not None and fd >= 0 else []
    sock.sendmsg([data], anc)


def receive(sock: socket.socket) -> tuple[bytes, list[int]]:
    """One message and the descriptors it carried (close-on-exec). b"" at the end."""
    data, fds, _, _ = socket.recv_fds(sock, MAX_MESSAGE, 4, socket.MSG_CMSG_CLOEXEC)
    return data, list(fds)


def peer(sock: socket.socket) -> tuple[int, int, int]:
    """(pid, uid, gid) of the other end (SO_PEERCRED)."""
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))


def cflags() -> list[str]:
    """The numbers and sizes runtime/ldso/waitc.c is compiled with (rewrite/ldso.py)."""
    out = [f"-DWAIT_MAGIC={MAGIC:#x}u", f"-DWAIT_PROTO={PROTO_CUR}",
           f"-DWAIT_REQUEST={REQUEST}", f"-DWAIT_ACCEPTED={ACCEPTED}", f"-DWAIT_PROGRESS={PROGRESS}",
           f"-DWAIT_OK={OK}", f"-DWAIT_FAIL={FAIL}",
           f"-DWAIT_LIB={LIB}", f"-DWAIT_MAIN={MAIN}", f"-DWAIT_EXEC={EXEC}",
           f"-DWAIT_STORE_LEN={STORE_LEN}", f"-DWAIT_PATH_LEN={PATH_LEN}", f"-DWAIT_BID_LEN={BID_LEN}",
           f"-DWAIT_STAGE_LEN={STAGE_LEN}", f"-DWAIT_NAME_LEN={NAME_LEN}", f"-DWAIT_REASON_LEN={REASON_LEN}",
           f"-DWAIT_REQUEST_SIZE={HEADER.size + REQUEST_BODY.size}",
           f"-DWAIT_PROGRESS_SIZE={HEADER.size + PROGRESS_BODY.size}",
           f"-DWAIT_FAIL_SIZE={HEADER.size + FAIL_BODY.size}",
           f"-DWAIT_ACCEPTED_SIZE={HEADER.size + ACCEPTED_BODY.size}", f"-DWAIT_SILENCE={SILENCE}"]
    out += [f"-DWAIT_FAIL_{name}={code}" for name, code in FAILS.items()]
    return out
