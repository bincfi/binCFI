# SPDX-License-Identifier: BSD-2-Clause
"""A client of bincfid speaking its protocol as the loader does (runtime/ldso/waitc.c), for
testing the service by itself."""

from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass, field

from bincfi import abi, store
from bincfi.daemon import protocol as P


def loader_ranges() -> tuple[bytes, bytes]:
    """This binCFI's loader's interface ranges, as a request carries them."""
    lo, hi = bytearray(abi.SIZE), bytearray(abi.SIZE)
    for f in abi.FIELDS:
        lo[f.byte], hi[f.byte] = f.min, f.cur
    return bytes(lo), bytes(hi)


@dataclass
class Answer:
    replies: list[P.Reply] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def final(self) -> P.Reply | None:
        return self.replies[-1] if self.replies else None

    @property
    def ok(self) -> bool:
        return self.final is not None and self.final.type == P.OK and self.final.fd >= 0

    def copy_path(self) -> str:
        return os.readlink(f"/proc/self/fd/{self.final.fd}")

    def close(self) -> None:
        for r in self.replies:
            if r.fd >= 0:
                os.close(r.fd)
                r.fd = -1


def connect(sock_path: str, timeout: float = 120.0) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    s.settimeout(timeout)
    s.connect(sock_path)
    return s


def send_request(s: socket.socket, path: str, root, kind: int = P.LIB, **fields) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        lo, hi = loader_ranges()
        req = P.Request(kind=kind, pid=os.getpid(), build_id=store.read_build_id(path) or "", store=str(root),
                        path=path, abi_min=lo, abi_cur=hi, fmt=abi.FORMAT)
        for k, v in fields.items():
            setattr(req, k, v)
        P.send(s, req.pack(), fd)
    finally:
        os.close(fd)


def receive_all(s: socket.socket) -> Answer:
    out = Answer()
    t0 = time.monotonic()
    while True:
        data, fds = P.receive(s)
        if not data:
            break
        r = P.unpack_reply(data, fds)
        out.replies.append(r)
        if r.type in (P.OK, P.FAIL, P.STATUS):
            break
    out.seconds = time.monotonic() - t0
    s.close()
    return out


def request(sock_path: str, path: str, root, kind: int = P.LIB, timeout: float = 120.0, **fields) -> Answer:
    s = connect(sock_path, timeout)
    send_request(s, path, root, kind, **fields)
    return receive_all(s)
