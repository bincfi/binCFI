# SPDX-License-Identifier: BSD-2-Clause
"""V8's calls to `pkey_mprotect` in Node.js 18 and 20 (docs/cases.md JIT-30).

On CPUs with memory protection keys, V8 in these versions makes the memory of WebAssembly code
executable with `pkey_mprotect`, which it finds with `dlsym` and calls through a variable. The
general scan for requests of executable memory (jit/core.py `exec_requests`) does not see such a
call, so `pkey_calls` proves from the code which calls they are, and engines/v8.py `facts` adds
them to the engine's allocation sites.

Only Node 18 and 20 need this: Node 22 and later call `pkey_mprotect` through the PLT, and Node
gives V8 no key to use. Remove this file, its use in engines/v8.py `facts` and
tests/unit/test_v8_pkey.py when binCFI no longer supports Node 18 and 20 (distributions ship them
past their upstream end of life: Ubuntu 24.04 and Amazon Linux 2023 have 18, Debian 13 has 20).
"""

from __future__ import annotations

import re

from bincfi.analysis.module import Analysis
from bincfi.analysis.noreturn import callee_key, noreturn_callees
from bincfi.analysis.registers import CALLER_SAVED, GPR, reg64
from bincfi.analysis.targets import TargetClass
from bincfi.disasm import Flow, Insn
from bincfi.disasm.insn import TERMINATORS
from bincfi.jit.core import function_of, plt_entries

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
