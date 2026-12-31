# SPDX-License-Identifier: BSD-2-Clause
"""Run as the original client inside the isolated service container."""

import http.client
import os
import signal
import socket
import sys
import time
from pathlib import Path

from bincfi import store

service, mode = sys.argv[1:3]
port = {"nginx": 8080, "redis": 6379, "valkey": 6379, "memcached": 11211}[service]


def connect():
    return socket.create_connection(("127.0.0.1", port), timeout=5)


def retry(probe):
    for _ in range(100):
        try:
            if probe():
                return
        except (ConnectionRefusedError, FileNotFoundError, ProcessLookupError):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{service}: timed out waiting for {probe.__name__}")


def ready():
    with connect():
        return True


def verify(pid):
    maps = Path(f"/proc/{pid}/maps").read_text()
    root = Path(os.environ["BINCFI_STORE"])
    if mode == "original":
        assert "ld-bincfi64.so.2" not in maps and str(root) not in maps
        return
    files = {row.split()[-1] for row in maps.splitlines() if "x" in row.split()[1] and "/" in row}
    assert any(path.endswith("/ld-bincfi64.so.2") for path in files), files
    program = {"nginx": "/usr/sbin/nginx", "memcached": "/usr/bin/memcached"}.get(service, f"/usr/bin/{service}-server")
    for path in (program, "/lib/x86_64-linux-gnu/libc.so.6"):
        assert str(store.lookup(root, path)) in files, (pid, path, files)
    for path in files:
        assert path.endswith("/ld-bincfi64.so.2") or path.startswith(f"{root}/"), (pid, path)


def nginx():
    def get(headers):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        client.request("GET", "/", headers=headers)
        response = client.getresponse()
        data = response.read()
        client.close()
        return response, data

    master = int(Path("/tmp/nginx.pid").read_text())
    verify(master)

    def workers():
        return set(Path(f"/proc/{master}/task/{master}/children").read_text().split())

    before = workers()
    assert before
    for worker in before:
        verify(worker)
    response, data = get({})
    assert response.status == 200 and data == b"Hello from binCFI\n"
    partial, data = get({"Range": "bytes=0-4"})
    assert partial.status == 206 and data == b"Hello"
    assert get({"If-None-Match": response.getheader("ETag")})[0].status == 304
    os.kill(master, signal.SIGHUP)
    retry(lambda: bool(current := workers()) and current.isdisjoint(before))
    assert get({})[0].status == 200
    for worker in workers():
        verify(worker)
    print("nginx: static, range, conditional GET, reload")


def key_value():
    with connect() as s, s.makefile("rb") as replies:
        def command(*args):
            data = f"*{len(args)}\r\n" + "".join(f"${len(arg)}\r\n{arg}\r\n" for arg in args)
            s.sendall(data.encode())
            return replies.readline()

        assert command("SET", "n", "40") == b"+OK\r\n"
        assert command("INCRBY", "n", "2") == b":42\r\n"
        assert command("EVAL", "return redis.call('INCR',KEYS[1])", "1", "n") == b":43\r\n"
        assert command("MULTI") == b"+OK\r\n"
        assert command("INCR", "n") == b"+QUEUED\r\n"
        assert command("EXEC") == b"*1\r\n" and replies.readline() == b":44\r\n"
    print(f"{service}: data types, Lua, transactions")


def memcached():
    with connect() as s, s.makefile("rb") as replies:
        s.sendall(b"set n 0 0 2\r\n40\r\nincr n 2\r\nget n\r\ndelete n\r\n")
        expected = b"STORED\r\n42\r\nVALUE n 0 2\r\n42\r\nEND\r\nDELETED\r\n"
        assert replies.read(len(expected)) == expected
    print("memcached: storage, arithmetic, retrieval, deletion")


retry(ready)
if len(sys.argv) == 4:
    # Measure from before docker run to the first successful connection.
    print((time.time_ns() - int(sys.argv[3])) // 1_000_000)
if service == "nginx":
    nginx()
else:
    # Find the foreground server under Tini, excluding its adopted daemon.
    children = Path("/proc/1/task/1/children").read_text().split()
    servers = [pid for pid in children if service.encode() in Path(f"/proc/{pid}/cmdline").read_bytes()]
    assert len(servers) == 1, children
    verify(servers[0])
    if service == "memcached":
        memcached()
    else:
        key_value()
