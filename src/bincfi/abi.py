# SPDX-License-Identifier: BSD-2-Clause
"""Interface versions: which loader can run which rewritten copy (docs/abi.md).

Every rewritten file carries, at offset 160 of its binCFI header, the interface vector: one
byte per interface between the loader and a copy, or between two copies. A byte is the
version of that interface the copy uses, 0 if it does not use it; versions start at 1. The
loader serves each interface over a range [MIN, CUR] and loads a copy only if every non-zero
byte is inside its range; a byte this loader has no field for has the range [1, 0], so a copy
using an interface newer than the loader is refused. `prewarm` rewrites a copy whose non-zero
bytes are not all CUR.

When a commit changes an interface (what one side expects of the other), bump its field here
and record it in docs/abi.md:
  - additive: the new loader still serves old copies, and old and new copies still work
    together in one process: CUR + 1;
  - breaking: CUR + 1 and MIN = CUR.
A fix that changes no interface bumps nothing. FORMAT says where the vector lives; it changes
only with the header's fixed part, and then every field restarts at 1.

This module is the one source of these numbers: the rewriter writes them, rt.c gets them as
-D flags (rewrite/ldso.py), the store directory is named after FORMAT. tests/unit/test_abi.py
fails when an interface's definitions change without a bump of its field.
"""

from __future__ import annotations

import functools
import hashlib
from dataclasses import dataclass
from pathlib import Path

FORMAT = 12  # the binCFI header's format: where the vector is (offset 8 of the header)
HEADER_ABI = 160  # the vector's offset in the binCFI header
SIZE = 8  # bytes in the vector
STAMP_SECTION = ".bincfi.made"  # not loaded: which binCFI made the file (made_by)
CODE_SUFFIXES = (".py", ".s", ".c", ".h")  # the files made_by hashes: the code that rewrites


@dataclass(frozen=True)
class Field:
    name: str
    byte: int
    cur: int  # the version this binCFI writes, and the newest its loader serves
    min: int  # the oldest version its loader serves
    covers: str


FIELDS = (
    Field("core", 0, 1, 1, "the header's fixed part, the link page's slots, the lookups and the loader's cross-module "
          "dispatchers, the MTT tables, the shadow-stack ring, translated unwind tables"),
    Field("sys", 1, 1, 1, "hooked syscall sites (site table, rt_syscall), clone-family stubs and the child's "
          "handler, translated rseq descriptors"),
    Field("hooks", 2, 1, 1, "M5d's hooks: glibc's and libgcc's anchors, stack switches, the landing-pad table"),
    Field("ffi", 3, 1, 1, "libffi's closures"),
    Field("jit", 4, 2, 1, "JIT engines: engine id, opt-in word, the JIT record, gates, the engine dispatchers, the engine "
          "modules' shadow-stack hooks"),
)
BY_NAME = {f.name: f for f in FIELDS}
assert sorted(f.byte for f in FIELDS) == list(range(len(FIELDS))) and len(FIELDS) <= SIZE


def name_of(byte: int) -> str:
    return FIELDS[byte].name if byte < len(FIELDS) else f"byte{byte}"


def vector(used: set[str] | frozenset[str]) -> bytes:
    """The vector of a copy that uses the interfaces named in `used` (CUR for each)."""
    unknown = set(used) - set(BY_NAME)
    if unknown:
        raise ValueError(f"unknown interfaces: {sorted(unknown)}")
    out = bytearray(SIZE)
    for name in used:
        out[BY_NAME[name].byte] = BY_NAME[name].cur
    return bytes(out)


def with_field(vec: bytes, name: str, on: bool) -> bytes:
    """`vec` with interface `name` set to CUR (on) or 0 (not used)."""
    out = bytearray(vec)
    out[BY_NAME[name].byte] = BY_NAME[name].cur if on else 0
    return bytes(out)


def describe(vec: bytes) -> str:
    """The interfaces a vector uses, as "core 1, sys 1"."""
    return ", ".join(f"{name_of(i)} {v}" for i, v in enumerate(vec) if v) or "none"


def refusal(vec: bytes, fmt: int = FORMAT) -> str | None:
    """Why this binCFI's loader refuses a copy with this format and vector (the rule rt.c
    applies, abi_refused), or None if it loads it."""
    if fmt != FORMAT:
        return f"header format {fmt}, this loader reads {FORMAT}: rewrite it again (bincfi prewarm)"
    for i, v in enumerate(vec):
        if not v:
            continue
        lo, hi = (FIELDS[i].min, FIELDS[i].cur) if i < len(FIELDS) else (1, 0)
        if v < lo:
            return f"made by an older binCFI (interface {name_of(i)} {v}, this loader serves {lo}-{hi}): run `bincfi prewarm`"
        if v > hi:
            return f"needs a newer loader (interface {name_of(i)} {v}, this loader serves {lo}-{hi}): run `sudo bincfi install-loader`"
    return None


def outdated(vec: bytes, fmt: int = FORMAT) -> list[str]:
    """The interfaces of a copy that are not at this binCFI's version, as "jit 1 (now 2)";
    empty when the copy is current. A copy of another format is outdated as a whole."""
    if fmt != FORMAT:
        return [f"format {fmt} (now {FORMAT})"]
    out = []
    for i, v in enumerate(vec):
        cur = FIELDS[i].cur if i < len(FIELDS) else 0
        if v and v != cur:
            out.append(f"{name_of(i)} {v} (now {cur})")
    return out


def cflags() -> list[str]:
    """The numbers rt.c is compiled with (rewrite/ldso.py)."""
    cur = [FIELDS[i].cur if i < len(FIELDS) else 0 for i in range(SIZE)]
    lo = [FIELDS[i].min if i < len(FIELDS) else 1 for i in range(SIZE)]
    names = ",".join(f'"{name_of(i)}"' for i in range(SIZE))
    return [f"-DFORMAT={FORMAT}", f"-DABI_CUR={','.join(map(str, cur))}", f"-DABI_MIN={','.join(map(str, lo))}", f"-DABI_NAMES={names}"]


@functools.lru_cache(maxsize=1)
def made_by() -> str:
    """This binCFI, as the stamp a rewritten file carries (STAMP_SECTION): a hash of the
    package's code files, so any change to the code that rewrites, committed or not, changes it.
    Fixes reach existing copies through `prewarm --refresh`, which compares it."""
    root = Path(__file__).parent
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix in CODE_SUFFIXES:
            h.update(str(p.relative_to(root)).encode() + b"\0")
            h.update(p.read_bytes())
    return f"binCFI {h.hexdigest()[:16]}"
