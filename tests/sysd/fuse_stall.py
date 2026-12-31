# SPDX-License-Identifier: BSD-2-Clause
"""A FUSE file system that is one regular file, says root owns it, and after its open answers
nothing more: what a user can hand to root's bincfid (tests/sysd). fuse_stall.py MOUNTPOINT"""

import ctypes
import os
import struct
import sys

point = sys.argv[1]
fd = os.open("/dev/fuse", os.O_RDWR)
libc = ctypes.CDLL(None, use_errno=True)
opts = f"fd={fd},rootmode=100000,user_id=0,group_id=0,allow_other".encode()
if libc.mount(b"stall", point.encode(), b"fuse", 0, opts):
    sys.exit(f"mount: {os.strerror(ctypes.get_errno())}")
print("mounted", flush=True)
opened = False
while True:
    req = os.read(fd, 1 << 18)
    length, op, unique, node, uid, gid, pid, _ = struct.unpack_from("<IIQQIIII", req)
    if opened and op != 38:  # 38: DESTROY
        continue
    if op == 26:  # INIT
        body = struct.pack("<IIIIHHI", 7, 31, 0, 0, 1, 1, 1 << 12).ljust(64, b"\0")
    elif op == 3:  # GETATTR: a root-owned 0755 file, not cached
        body = struct.pack("<QII", 0, 0, 0) + struct.pack("<6Q10I", 1, 1 << 20, 8, 0, 0, 0, 0, 0, 0, 0o100755, 1, 0, 0, 0, 4096, 0)
    elif op == 14:  # OPEN
        body = struct.pack("<QII", 1, 1, 0)
        opened = True
    else:
        os.write(fd, struct.pack("<IiQ", 16, -38, unique))
        continue
    os.write(fd, struct.pack("<IiQ", 16 + len(body), 0, unique) + body)
