# SPDX-License-Identifier: BSD-2-Clause
"""bincfid's jobs: one per module (build-id), whoever asks for it (docs/design.md, M6).

A request for a module that has a job joins it: the module is rewritten once however many
processes wait for it. A job without a waiter (prefetch, or its waiters hung up) runs at the
lowest priority; a request raises it.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from pathlib import Path

from bincfi import deploy

# priorities, lowest first
WAITING = 0  # a process is stopped in ld.so (LIB, MAIN)
EXEC = 1  # a process is about to start a program (exec following)
PREFETCH = 2  # what a requested module loads: no one waits yet


@dataclass
class Waiter:
    conn: socket.socket
    pid: int
    kind: int
    proto: int
    fmt: int
    abi_min: bytes
    abi_cur: bytes
    since: float = field(default_factory=time.monotonic)


@dataclass
class Job:
    id: int
    build_id: str
    name: str  # the original's path when it was received (only a name: worker.py)
    fd: int  # the original's descriptor, held until the job has ended
    size: int
    code: int
    priority: int
    seq: int
    prefetch: bool  # report what the module loads
    waiters: list[Waiter] = field(default_factory=list)
    queued: float = field(default_factory=time.monotonic)
    pid: int = 0
    pidfd: int = -1
    reader: int = -1
    buf: bytes = b""
    started: float = 0.0
    inherited: int = 0
    stage: str = "queued"
    share: float = 0.0
    result: tuple | None = None  # ("done", copy) or ("fail", code, reason)
    # The system service (system.py): whose job it is, its process before it starts to rewrite
    # (`pid` is 0 until then), the channel that starts it, and the process that takes the memory.
    uid: int = -1
    process: int = 0
    go: socket.socket | None = None
    rewriter: int = 0

    @property
    def estimate(self) -> int:
        return deploy.rewrite_memory_for(self.size, self.code)

    @property
    def large(self) -> bool:
        return self.code >= deploy.LARGE_CODE

    @property
    def short(self) -> str:
        return Path(self.name.removesuffix(" (deleted)")).name

    def to_come(self) -> int:
        """Memory it may still take (deploy._Running.to_come)."""
        return max(0, self.estimate - max(0, deploy.resident(self.rewriter or self.pid) - self.inherited))

    def describe(self) -> dict:
        now = time.monotonic()
        return {"job": self.id, "name": self.name, "build_id": self.build_id, "priority": self.priority,
                "waiters": len(self.waiters), "stage": self.stage, "share": round(self.share, 3),
                "seconds": round(now - (self.started or self.queued), 1), "pid": self.pid or None,
                "code": self.code, "estimate": self.estimate}
