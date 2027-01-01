# SPDX-License-Identifier: BSD-2-Clause
"""V8 (Node.js 18 and later): the engine, and its embedded blob (docs/cases.md JIT-7).

V8 compiles its builtins (JSEntry, the bytecode handlers, the interpreter's entry, ...) when
V8 itself is built, and links them into the module's text as one blob, the embedded blob's
code. It reaches each builtin at the blob's start plus an offset from its own tables. So the
blob has no FDE and no symbol, and the only code pointer to it is its start: binCFI's
analysis finds none of V8's entry points in it, and the call from C++ into JSEntry is a
violation in every process, `node --jitless` included.

Finding the blob takes V8's own facts, and V8 exports them (libnode, Node.js's library), or
names them in .symtab (nodejs.org's builds since Node 24; JIT-24): two accessors, `v8::internal::DefaultEmbeddedBlobCode()` and `DefaultEmbeddedBlobCodeSize()`,
each a load of a variable (the blob's start, a relocated pointer; its size, a 32-bit
constant). The range they give is then checked against the binary: it lies in the
file-backed part of an executable segment, no FDE crosses its ends, all of it is decoded, and
no instruction outside it branches into it directly. A module whose facts do not hold has no
blob found; its summary says which fact failed.

The engine is one module: libnode (Debian, Ubuntu, Fedora, Rocky 10), or a `node` program
with V8 linked in that does not load libnode (Rocky 8 and 9, Amazon Linux, openSUSE, nodejs.org's
builds). Its facts (docs/design.md "JIT engines" v2):
  - the blob is found (above); it is the module's static zone: its original code runs natively
    in opted-in processes, entered by the module's own indirect calls and jumps, as JIT code is
    (C2). Node 10's V8 exports no accessor and Node 12's (V8 7.x) a single blob of data and
    code: no blob is found and they stay strict (docs/cases.md JIT-7);
  - allocation sites: every request of executable memory the module makes by a call. V8's code
    space is RWX up to Node 18 and R|W|X-toggled later; from Node 20 V8 also maps its builtins a
    second time, from the module's own file, inside its code range: a zone like any other;
  - the allowed set A: the functions the module takes the address of, outside the blob. Not its
    exports: unlike PHP's extensions, no module hands libnode's exports to V8 (docs/cases.md
    JIT-16). Not its code-pointer labels: V8's code reaches C++ by calling functions only
    (JIT-25);
  - the one function whose return address V8 changes, by name, and its returns (JIT-26);
  - `pkey_mprotect`, one more allocation site in Node 18 and 20: engines/v8_pkey.py (JIT-30).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow
from bincfi.disasm.insn import TERMINATORS
from bincfi.jit.core import Allowed, ExecRequest, JitError, taken_functions
from bincfi.jit.engines.v8_pkey import PkeyError, pkey_calls

V8_BLOB_CODE = "_ZN2v88internal23DefaultEmbeddedBlobCodeEv"  # v8::internal::DefaultEmbeddedBlobCode()
V8_BLOB_CODE_SIZE = "_ZN2v88internal27DefaultEmbeddedBlobCodeSizeEv"  # v8::internal::DefaultEmbeddedBlobCodeSize()
# v8::internal::RegExpMacroAssemblerX64::CheckStackGuardState (in v8::internal::regexp since V8 15)
V8_STACK_GUARD = r"_ZN2v88internal(6regexp)?23RegExpMacroAssemblerX6420CheckStackGuardStateE\w+"


class V8BlobError(Exception):
    """V8's facts about its embedded blob do not hold in this binary."""


@dataclass(frozen=True)
class V8Blob:
    start: int
    end: int
    pointers: tuple[int, ...]  # code pointers the module takes to it (CK targets inside)
    exits: tuple[int, ...]  # targets outside it of its own direct branches

    def summary(self) -> str:
        return (
            f"V8 embedded blob at {self.start:#x}-{self.end:#x} ({self.end - self.start} bytes),"
            f" entered at addresses V8 computes: {len(self.pointers)} code pointer(s) to it,"
            f" {len(self.exits)} direct branch target(s) outside"
        )


def _symbol(image, name: str) -> int | None:
    """The address of one of V8's functions: exported, or named in .symtab only (nodejs.org's
    builds since Node 24 hide V8's internal symbols and are not stripped; JIT-24)."""
    for table in (image.dynamic_symbols, image.static_symbols):
        for s in table:
            if s.name == name and s.defined:
                return s.value
    return None


def _accessor(a, name: str, size: int) -> tuple[str, int]:
    """What an exported accessor returns: ("variable", X) for `[endbr64;] mov X(%rip),REG; ret`
    or `[endbr64;] lea X(%rip),R; mov (R),REG; ret`, with REG of `size` bytes; ("address", X)
    for `[endbr64;] lea X(%rip),%rax; ret` (V8 since Node 20 links the blob as a symbol of its
    own and returns its address; docs/cases.md JIT-7), and for `mov $X,%eax; ret` in a
    fixed-address program; any of them inside a frame (`push %rbp; mov %rsp,%rbp; ...; pop
    %rbp`, builds that keep frame pointers; JIT-24)."""
    insn = a.dis.at(_symbol(a.image, name))
    if insn is not None and insn.mnemonic == "endbr64":
        insn = a.dis.next_insn(insn)
    body = []
    while insn is not None and insn.flow != Flow.RET and len(body) < 5:
        body.append(insn)
        insn = a.dis.next_insn(insn)
    if (
        len(body) > 3
        and (body[0].mnemonic, body[0].reg_ops) == ("push", ("rbp",))
        and (body[1].mnemonic, body[1].reg_ops) == ("mov", ("rbp", "rsp"))
        and (body[-1].mnemonic, body[-1].reg_ops) == ("pop", ("rbp",))
    ):
        body = body[2:-1]
    if insn is not None and insn.flow == Flow.RET:
        first, last = body[0] if body else None, body[-1] if body else None
        if len(body) == 1 and first.mnemonic == "mov" and first.mem is not None and first.mem.base == "rip" and first.mem.size == size:
            return "variable", first.rip_ref
        if len(body) == 1 and first.mnemonic == "lea" and first.rip_ref is not None and first.reg_ops[0] == "rax" and size == 8:
            return "address", first.rip_ref
        if (
            len(body) == 1
            and size == 8
            and not a.image.is_position_independent
            and first.mnemonic == "mov"
            and first.mem is None
            and first.imms
            and first.reg_ops[0] in ("eax", "rax")
        ):
            return "address", first.imms[0]
        if (
            len(body) == 2
            and first.mnemonic == "lea"
            and first.rip_ref is not None
            and last.mnemonic == "mov"
            and last.mem is not None
            and last.mem.base == first.reg_ops[0]
            and last.mem.index is None
            and last.mem.disp == 0
            and last.mem.size == size
        ):
            return "variable", first.rip_ref
    raise V8BlobError(f"{name} is no load of a variable or an address")


def _variable(a, name: str, size: int) -> int:
    kind, x = _accessor(a, name, size)
    if kind != "variable":
        raise V8BlobError(f"{name} is no load of a variable")
    return x


def find_v8_blob(a) -> tuple[V8Blob | None, str | None]:
    """(V8's embedded blob, None); (None, None) for a module without V8's accessors;
    (None, why) when they are there and a fact does not hold."""
    if _symbol(a.image, V8_BLOB_CODE) is None or _symbol(a.image, V8_BLOB_CODE_SIZE) is None:
        return None, None
    try:
        kind, slot = _accessor(a, V8_BLOB_CODE, 8)
        start = a.image.pointer_at(slot) if kind == "variable" else slot
        if start is None:
            raise V8BlobError(f"no pointer at {slot:#x}")
        size_var = _variable(a, V8_BLOB_CODE_SIZE, 4)
        if a.image.relocation_at(size_var) is not None or not any(
            s.vaddr <= size_var and size_var + 4 <= s.vaddr + s.filesz for s in a.image.load_segments
        ):
            raise V8BlobError(f"the size at {size_var:#x} is no constant in the file")
        end = start + a.image.read_u32(size_var)
        if end == start or not any(
            s.executable and s.vaddr <= start and end <= s.vaddr + s.filesz for s in a.image.load_segments
        ):
            raise V8BlobError(f"{start:#x}-{end:#x} is not in the module's code")
        # V8 15 (Node 27) describes JSEntry and its two variants with FDEs of their own (JIT-24)
        inside = lambda f: start <= f.code_start and f.end <= end  # noqa: E731
        fde = next((f for f in a.eh.frame_entries if f.code_start < end and start < f.end and f.end > f.code_start and not inside(f)), None)
        if fde is not None:
            raise V8BlobError(f"an FDE covers {max(fde.code_start, start):#x} and code outside the blob")
        # all of it decoded: a gap would hide its branches, or a branch into it from outside
        # (a direct target inside one of its instructions makes the disassembler leave a gap)
        gap = next((g for g in a.dis.gaps if g.start < end and start < g.end), None)
        if gap is not None:
            raise V8BlobError(f"{max(gap.start, start):#x} is not decoded ({gap.reason})")
        exits = set()
        for insn in a.dis.insns:
            if insn.target is None:
                continue
            inside, into = start <= insn.addr < end, start <= insn.target < end
            if into and not inside and insn.addr in a.reachable:
                raise V8BlobError(f"{insn.addr:#x} branches to {insn.target:#x} directly")
            if inside and not into:
                exits.add(insn.target)
    except V8BlobError as e:
        return None, f"V8 embedded blob not found ({e})"
    pointers = tuple(sorted(t for t, c in a.targets.classes.items() if c & TargetClass.CK and start <= t < end))
    return V8Blob(start, end, pointers, tuple(sorted(exits))), None


def _hex(addrs) -> list[str]:
    return [f"{x:#x}" for x in addrs]


def report_json(a) -> dict | None:
    """`bincfi analyze -o`'s "v8_blob": the blob, why it was not found, or None."""
    blob, why = find_v8_blob(a)
    if blob is None:
        return {"problem": why} if why else None
    return {"start": f"{blob.start:#x}", "end": f"{blob.end:#x}", "pointers": _hex(blob.pointers), "exits": _hex(blob.exits)}


def analyze_line(a) -> str | None:
    blob, why = find_v8_blob(a)
    return f"V8            {blob.summary() if blob else why}" if blob is not None or why else None


def rewrite_line(a) -> str | None:
    blob, why = find_v8_blob(a)
    if blob is None:
        return why
    return f"{blob.summary()}; binCFI finds none of V8's entry points in it, so a call into it is a violation (docs/cases.md JIT-7)"


SONAMES = r"libnode\.so\.\d+"
PROGRAMS = r"node(js)?(-?\d+)?"


def member(image) -> bool:
    """A `node` program with V8 linked in (not loading libnode, which the soname names)."""
    name = Path(os.path.realpath(image.path)).name if image.path else ""
    if image.interp is None or image.soname is not None or not re.fullmatch(PROGRAMS, name):
        return False
    if any(re.fullmatch(SONAMES, n) for n in image.needed):
        return False
    return _symbol(image, V8_BLOB_CODE) is not None


def moving_returns(a: Analysis, functions: tuple[int, ...]) -> tuple[int, ...]:
    """The `ret`s of CheckStackGuardState, the one C++ function whose return address V8 changes: a
    running regular expression's code calls it, and it may collect garbage, which can move that
    code (docs/cases.md JIT-26). JitError unless there is one such function, JIT code may call
    it, and it returns only by `ret`s of its own: a return binCFI did not find would be a false
    violation at run time."""
    found = {s.value for t in (a.image.dynamic_symbols, a.image.static_symbols) for s in t if s.defined and re.fullmatch(V8_STACK_GUARD, s.name)}
    if len(found) != 1:
        raise JitError(f"{len(found) or 'no'} functions named RegExpMacroAssemblerX64::CheckStackGuardState, whose return address V8 changes")
    (f,) = found
    if f not in functions:
        raise JitError(f"CheckStackGuardState at {f:#x} is not in the allowed set")
    frame = lambda x: next(iter(a.eh.frame_entries_containing(x)), None)  # noqa: E731
    own, todo, seen, rets = frame(f), [f], set(), set()
    while todo:
        x = todo.pop()
        insn, fde = a.dis.at(x), frame(x)
        if x in seen:
            continue
        seen.add(x)
        if insn is None or fde is None or (insn.flow == Flow.JMP and insn.target is None) or (insn.flow == Flow.RET and fde != own):
            raise JitError(f"CheckStackGuardState at {f:#x} is left at {x:#x}, not by a `ret` of its own")
        if insn.flow == Flow.RET:
            rets.add(x)
        if insn.flow in (Flow.JMP, Flow.JCC):
            todo.append(insn.target)  # maybe a cold part, which must not return
        if insn.flow not in TERMINATORS and insn.end < fde.end:  # a call that ends an FDE does not return
            todo.append(insn.end)
    if not rets:
        raise JitError(f"CheckStackGuardState at {f:#x} has no `ret`")
    return tuple(sorted(rets))


def facts(a: Analysis, requests: list[ExecRequest]) -> Allowed:
    blob, why = find_v8_blob(a)
    if blob is None:
        raise JitError(why or "no V8 embedded blob (Node 18 or later)")
    if blob.exits:
        # a direct branch out of the blob lands on original code outside any zone, which is
        # not executable: refused here rather than a fault at run time (docs/cases.md JIT-20;
        # none in Node 18 to 22, whose builtins reach C++ through external references)
        raise JitError(f"the V8 blob branches directly to {blob.exits[0]:#x} outside it ({len(blob.exits)} target(s))")
    outside = lambda ts: tuple(t for t in ts if not blob.start <= t < blob.end)  # noqa: E731
    requesters, notes = {r.ret for r in requests if r.ret is not None}, ()
    try:
        if pkey := pkey_calls(a):
            requesters |= set(pkey)
            notes = (f"{len(pkey)} of them pkey_mprotect, looked up by name",)
    except PkeyError as e:
        # only those calls stay refused: V8 makes them where the CPU has protection keys
        notes = (f"pkey_mprotect, looked up by name, stays denied ({e}): WebAssembly fails on CPUs with protection keys",)
    functions = outside(taken_functions(a))
    return Allowed(tuple(sorted(requesters)), functions, zones=((blob.start, blob.end),), moved=moving_returns(a, functions), notes=notes)
