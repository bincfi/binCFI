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
  - one more allocation site in Node 18 and 20: `pkey_mprotect`, which V8 finds with `dlsym` and
    calls through a variable, for WebAssembly code on CPUs with protection keys (JIT-30).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from bincfi.analysis.module import Analysis
from bincfi.analysis.noreturn import callee_key, noreturn_callees
from bincfi.analysis.registers import CALLER_SAVED, GPR, reg64
from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow, Insn
from bincfi.disasm.insn import TERMINATORS
from bincfi.jit.core import Allowed, ExecRequest, JitError, function_of, plt_entries, taken_functions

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


PKEY = "pkey_mprotect"
# instructions whose only register written is their first operand, when that is a register
WRITES_FIRST = re.compile(r"(mov|movabs|movzx|movsx|movsxd|lea|xor|or|and|add|sub|pop|set[a-z]+|cmov[a-z]+)$")
WRITES_NONE = frozenset({"cmp", "test", "push", "nop", "endbr64"})
NOWHERE: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset())


class PkeyError(Exception):
    """V8 looks pkey_mprotect up, and its calls to it are not all found."""


def _writes_memory(insn: Insn) -> bool:
    """The first (destination) operand is memory."""
    return "[" in insn.op_str.split(",")[0]


def _holding(a: Analysis, lo: int, hi: int, source, noreturn: frozenset[int], outside: set[int]):
    """Where one value is in the function [lo, hi): for each instruction, the registers that hold
    it on every path to the instruction, and those that hold it on some path. `source(insn)`: the
    register in which insn leaves the value, or None. `outside`: addresses entered in ways the
    function's own branches do not show (other functions, jump tables, landing pads): the value
    is in no register there. A branch out of the function (a cold part, a tail call) is followed as
    long as some register may hold the value, and nothing is known to hold it there."""

    def after(insn: Insn, state):
        every, some = state
        dest = reg64(insn.reg_ops[0]) if insn.reg_ops and not _writes_memory(insn) else None
        if insn.flow is Flow.CALL:
            every, some = every - CALLER_SAVED, some - CALLER_SAVED
        elif insn.flow is not Flow.NONE or insn.mnemonic in WRITES_NONE:
            pass
        elif WRITES_FIRST.match(insn.mnemonic):
            copied = insn.mnemonic == "mov" and insn.mem is None and len(insn.reg_ops) == 2 and set(insn.reg_ops) <= GPR
            src = insn.reg_ops[1] if copied else None
            every, some = (s | {dest} if src in s else s - {dest} for s in (every, some))
        else:
            every = frozenset()  # anything else may write any register
        if (r := source(insn)) is not None:
            every, some = every | {r}, some | {r}
        return frozenset(every), frozenset(some)

    states = {x: NOWHERE for x in {lo} | {x for x in outside if lo <= x < hi}}
    todo = list(states)
    while todo:
        x = todo.pop()
        insn = a.dis.at(x)
        if insn is None:
            continue
        out = after(insn, states[x])
        nexts = [insn.target] if insn.flow in (Flow.JMP, Flow.JCC) and insn.target is not None else []
        if insn.flow not in TERMINATORS and not (insn.flow is Flow.CALL and callee_key(insn) in noreturn):
            nexts.append(insn.end)
        for y in nexts:
            here = out
            if not lo <= y < hi:
                if not out[1]:
                    continue
                here = (frozenset(), out[1])
            old = states.get(y)
            new = here if old is None else (old[0] & here[0], old[1] | here[1])
            if new != old:
                states[y] = new
                todo.append(y)
    return states


def _names_pkey(a: Analysis, k: int) -> int | None:
    """Where the straight line before the call insns[k] sets %rsi (`dlsym`'s name) to the constant
    string "pkey_mprotect", or None."""
    insns = a.dis.insns
    for j in range(k - 1, max(k - 8, -1), -1):
        p = insns[j]
        if p.end != insns[j + 1].addr or p.flow is not Flow.NONE or not (WRITES_FIRST.match(p.mnemonic) or p.mnemonic in WRITES_NONE):
            return None
        if p.reg_ops and p.mnemonic not in WRITES_NONE and reg64(p.reg_ops[0]) == "rsi" and not _writes_memory(p):
            at = p.rip_ref if p.mnemonic == "lea" else p.imms[0] if p.mnemonic == "mov" and p.imms and p.mem is None else None
            seg = a.image.segment_for(at) if at is not None else None
            if seg is None or seg.writable or at + len(PKEY) + 1 > seg.vaddr + seg.filesz:
                return None
            return p.addr if a.image.read(at, len(PKEY) + 1) == PKEY.encode() + b"\0" else None
    return None


def pkey_calls(a: Analysis) -> tuple[int, ...]:
    """The return addresses of V8's calls to pkey_mprotect, in the versions that find it with
    `dlsym` (Node 18 and 20, docs/cases.md JIT-30); () if the module does not look it up. Proved
    from the code, or PkeyError:
    1. one call to `dlsym` has the constant name "pkey_mprotect";
    2. its result is stored in one variable of the module, zero in the file;
    3. nothing else writes the variable or takes its address;
    4. every indirect call that can have the variable's value as its target has it on every path
       to the call, and none is a jump (its return address would be the caller's)."""
    insns, reachable = a.dis.insns, a.reachable
    slots = {r.offset: "dlsym" for r in a.image.relocations if r.symbol is not None and r.symbol.name == "dlsym"}
    if not slots:
        return ()
    plt = plt_entries(a, slots)
    lookups = [
        (i, named)
        for k, i in enumerate(insns)
        if i.flow is Flow.CALL and i.addr in reachable and (i.target in plt or (i.indirect and i.rip_ref in slots)) and (named := _names_pkey(a, k)) is not None
    ]
    if not lookups:
        return ()
    if len(lookups) != 1:
        raise PkeyError(f"{len(lookups)} lookups of it")
    ((lookup, named),) = lookups
    noreturn = noreturn_callees(a.dis, a.eh.frame_entries)
    # entered from elsewhere: every target but plain return addresses, and other functions' branches
    entered = {t for t, c in a.targets.classes.items() if c & ~TargetClass.RA}
    if any(named < t <= lookup.addr for t in entered) or any(i.target is not None and named < i.target <= lookup.addr for i in insns):
        raise PkeyError(f"a branch enters its lookup at {lookup.addr:#x} with another name")

    def holding(addr: int, source):
        lo, hi = function_of(a, addr)
        far = {i.target for i in insns if i.target is not None and lo <= i.target < hi and not lo <= i.addr < hi}
        return _holding(a, lo, hi, source, noreturn, entered | far)

    states = holding(lookup.addr, lambda i: "rax" if i is lookup else None)
    stores = []
    for x, (every, some) in states.items():
        i = a.dis.at(x)
        if i is None or not _writes_memory(i) or not i.reg_ops:
            continue
        src = reg64(i.reg_ops[-1])
        if src in some and i.mnemonic not in WRITES_NONE:
            if i.mnemonic != "mov" or i.rip_ref is None or i.mem.size != 8 or src not in every:
                raise PkeyError(f"{x:#x} stores it, not in a variable")
            stores.append(i)
    if len(stores) != 1:
        raise PkeyError(f"{len(stores) or 'no'} variables hold it")
    var, end = stores[0].rip_ref, stores[0].rip_ref + 8
    seg = a.image.segment_for(var)
    if seg is None or not seg.writable or seg.executable or a.image.read(var, 8) != bytes(8):
        raise PkeyError(f"its variable at {var:#x} is not zero in the file")
    if any(r.offset < end and var < r.offset + 8 or var <= r.addend < end for r in a.image.relocations):
        raise PkeyError(f"a relocation refers to its variable at {var:#x}")
    if any(s.defined and s.value < end and var < s.value + max(s.size, 1) for s in a.image.dynamic_symbols):
        raise PkeyError(f"its variable at {var:#x} is exported")

    loads, calls = [], set()
    absolute = not a.image.is_position_independent
    for i in insns:
        m, near = i.mem, False
        if m is not None:
            at = i.rip_ref if i.rip_ref is not None else m.disp if m.base is None and m.segment is None else None
            near = at is not None and at < end and var < at + max(m.size, 1)
            near = near or (absolute and m.base != "rip" and var <= m.disp < end)
        if absolute and any(var <= v < end for v in i.imms):
            near = True
        if not near or i is stores[0] or i.addr not in reachable:
            continue
        if i.rip_ref != var or m.size != 8 or i.mnemonic == "lea":
            raise PkeyError(f"{i.addr:#x} uses its variable in another way")
        if i.indirect and i.flow is Flow.CALL:
            calls.add(i.end)
        elif i.mnemonic == "mov" and not _writes_memory(i) and i.reg_ops[0] in GPR:
            loads.append(i)
        elif i.mnemonic not in ("cmp", "test"):
            raise PkeyError(f"{i.addr:#x} uses its variable in another way")
    for fn in {function_of(a, i.addr) for i in loads}:
        own = {i.addr: i.reg_ops[0] for i in loads if fn[0] <= i.addr < fn[1]}
        for x, (every, some) in holding(fn[0], lambda i, own=own: own.get(i.addr)).items():
            i = a.dis.at(x)
            if i is None or not i.indirect or i.mem is not None or i.reg_ops[0] not in some:
                continue
            if i.reg_ops[0] not in every or i.flow is not Flow.CALL:
                raise PkeyError(f"{x:#x} may call it, or something else" if i.flow is Flow.CALL else f"{x:#x} may jump to it")
            calls.add(i.end)
    if not calls:
        raise PkeyError("no call to it")
    return tuple(sorted(calls))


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
