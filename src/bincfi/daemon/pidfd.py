# SPDX-License-Identifier: BSD-2-Clause
"""pidfds (pidfd_open(2), Linux 5.3): a descriptor that is readable once its process has exited.

Python has os.pidfd_open only if the headers it was built with had the system call: uv's builds
before 3.12.13, 3.13.14 and 3.14.6 do not. The kernel has it all the same, so there it is called
through libc's syscall() (docs/cases.md DEP-16).
"""

from __future__ import annotations

import ctypes
import os
import signal
from collections.abc import Callable
from typing import NoReturn

SYS_PIDFD_OPEN = 434  # x86-64


def pidfd_open(pid: int) -> int:
    """A pidfd of `pid`, close-on-exec. Raises OSError (ProcessLookupError: no such process)."""
    if hasattr(os, "pidfd_open"):
        return os.pidfd_open(pid)
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    fd = syscall(ctypes.c_long(SYS_PIDFD_OPEN), ctypes.c_int(pid), ctypes.c_uint(0))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return fd


def fork(child: Callable[[], NoReturn]) -> tuple[int, int]:
    """Fork a process that runs `child`: its pid and a pidfd of it. Without a pidfd no one would
    see it end, so then it is killed, and the error raised."""
    pid = os.fork()
    if pid == 0:
        try:
            child()
        finally:
            os._exit(1)  # never back into the service's code
    try:
        return pid, pidfd_open(pid)
    except BaseException:
        os.kill(pid, signal.SIGKILL)  # SIGTERM has the service's handler until the child sets its own
        os.waitpid(pid, 0)
        raise
