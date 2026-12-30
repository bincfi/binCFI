# SPDX-License-Identifier: BSD-2-Clause
"""Computed code pointers (CC): jump tables and similar target arithmetic (paper §4.3).

For every indirect jump, walk backwards over the control-flow graph (fall-through and direct
branches, all paths, at most 50 instructions per path) and build a symbolic expression for
the jump target. The analysis succeeds on a path when the expression takes one of these
forms, where Ind is the one unknown (the index) and CE1, CE2 are constants:

    CE2 + *(CE1 + s*Ind)    PIE relative table (4-byte signed entries; CE2 is usually CE1)
    *(CE1 + s*Ind)          absolute table (8-byte entries, non-PIE)
    CE2 + s*Ind             computed jump into equally sized blocks (hand-written assembly)
    CE2                     a constant

Index values are then enumerated from 0. With a `cmp $n` / `ja` bound on the path, all n+1
entries are read and every entry that is an instruction boundary is kept. Without one,
reading stops at the first entry that is not an instruction boundary in code, or where
another referenced address begins (the next table). One such entry does not end the table:
the end of the jump's own function, which clang writes for a case that cannot happen (JT-25).
"""

from __future__ import annotations

import bisect
import math
from collections.abc import Callable, Iterable, Set
from dataclasses import dataclass, field, replace

from bincfi.analysis import adjacent
from bincfi.analysis.clobbers import CalleeEffects, Effect
from bincfi.analysis.noreturn import callee_key
from bincfi.analysis.registers import CALLEE_SAVED, GPR, STRING_WRITES, implicit_writes, reg64
from bincfi.disasm import Disassembly, Flow, Insn
from bincfi.elf import ElfImage
from bincfi.elf import constants as C

MASK = (1 << 64) - 1
MAX_PATH = 50  # instructions per backward path (the paper's window)
LONG_PATH = 150  # the same for a target that is a sum the first window could not take apart (JT-24)
MAX_STEPS = 4000  # total backward steps per jump site
# Both limits only keep a mistake from running on: LLVM has a table of 30,196 entries, and one whose base is
# found only after more than 4,000 steps, in a function of 5,114 instructions (JT-26).
CONST_SEARCH = 1 << 16  # backward steps when looking up a register's constant value long-range
MAX_ENTRIES = 1 << 16
MAX_BLOCKS = 256  # entries for the CE2 + s*Ind form
# Instructions that do not write the flags, which may separate a bound check from its jcc.
FLAG_NEUTRAL = frozenset({"mov", "movzx", "movsx", "movsxd", "movabs", "lea", "nop", "endbr64"})
FLAG_NEUTRAL_GAP = 4
BOUND_SEARCH = 16  # instructions to keep walking back for a bound once a form resolves
CALL_SEARCH = 32  # instructions between the sum that makes a call's target and the call (JT-23)
SPILL_SEARCH = 16  # instructions to walk back from a reload to its store (JT-20)

PADDING = frozenset({"nop", "int3"})  # before an aligned label
EPILOGUE = frozenset({"pop", "add", "lea", "leave", "endbr64"})  # between a callee-saved restore and its return

# -- symbolic linear expressions ---------------------------------------------------------


@dataclass(frozen=True)
class Mem:
    addr: Lin
    size: int
    signed: bool


@dataclass(frozen=True)
class Lin:
    """const + sum(coeff * var) + mem, with at most one memory term (coefficient 1)."""

    const: int = 0
    terms: frozenset[tuple[str, int]] = frozenset()
    mem: Mem | None = None

    @staticmethod
    def var(name: str) -> Lin:
        return Lin(0, frozenset({(name, 1)}))

    def vars(self) -> set[str]:
        return {v for v, _ in self.terms}

    def all_vars(self) -> set[str]:
        out = self.vars()
        if self.mem is not None:
            out |= self.mem.addr.vars()
        return out

    def plus(self, other: Lin) -> Lin | None:
        if self.mem is not None and other.mem is not None:
            return None
        coeffs: dict[str, int] = dict(self.terms)
        for v, k in other.terms:
            coeffs[v] = coeffs.get(v, 0) + k
        terms = frozenset((v, k) for v, k in coeffs.items() if k)
        return Lin((self.const + other.const) & MASK, terms, self.mem or other.mem)

    def times(self, k: int) -> Lin | None:
        if self.mem is not None and k != 1:
            return None
        return Lin((self.const * k) & MASK, frozenset((v, c * k) for v, c in self.terms), self.mem)

    def subst(self, name: str, value: Lin) -> Lin | None:
        out: Lin | None = Lin(self.const, frozenset(t for t in self.terms if t[0] != name), None)
        for v, k in self.terms:
            if v == name:
                scaled = value.times(k)
                out = out.plus(scaled) if (out is not None and scaled is not None) else None
        if out is None:
            return None
        if self.mem is not None:
            addr = self.mem.addr.subst(name, value) if name in self.mem.addr.vars() else self.mem.addr
            if addr is None or addr.mem is not None:
                return None  # pointer chasing: not a table
            out = out.plus(Lin(0, frozenset(), Mem(addr, self.mem.size, self.mem.signed)))
        return out


def _signed(v: int) -> int:
    return v - (1 << 64) if v & (1 << 63) else v


# -- instruction semantics, backwards ----------------------------------------------------


def _operands(insn: Insn) -> list[str]:
    return [o.strip() for o in insn.op_str.split(", ")] if insn.op_str else []


def _mem_lin(insn: Insn) -> Lin | None:
    m = insn.mem
    if m is None:
        return None
    if m.base == "rip":
        return Lin(insn.rip_ref or 0)
    if m.base and reg64(m.base) not in GPR:
        return None  # segment-relative or unusual base
    out = Lin(m.disp & MASK)
    if m.base:
        out = out.plus(Lin.var(reg64(m.base)))
    if m.index:
        idx = Lin.var(reg64(m.index)).times(m.scale)
        out = out.plus(idx) if (out is not None and idx is not None) else None
    return out


# A stack slot as a variable of the walk: `slot:rsp+0x18`. A table base the compiler spilled
# and reloads before the dispatch (`lea table(%rip),%rax; mov %rax,0x18(%rsp); ...; mov
# 0x18(%rsp),%rsi`) is used twice, as the addend and in the entry's address, and an
# expression holds one memory term: the reload stands for the slot until the walk reaches
# the store (docs/cases.md JT-20).
SLOT = "slot:"


def _slot_name(addr: Lin | None) -> str | None:
    """The variable for an 8-byte stack slot at `addr`: %rsp or %rbp plus a constant."""
    if addr is None or addr.mem is not None or len(addr.terms) != 1:
        return None
    ((v, k),) = addr.terms
    return f"{SLOT}{v}{_signed(addr.const):+#x}" if v in ("rsp", "rbp") and k == 1 else None


def _slot_base(name: str) -> str:
    return name[len(SLOT) : len(SLOT) + 3]


# Instructions whose first operand, memory or not, is only read.
_READS_FIRST = ("cmp", "test", "bt", "push", "ucomiss", "ucomisd", "comiss", "comisd", "vucomiss", "vucomisd", "vcomiss", "vcomisd", "ptest", "vptest", "nop", "lea")


def _may_write_slot(insn: Insn, name: str, escaped: bool) -> bool:
    """`insn` may write some byte of the 8-byte slot `name` (JT-20), short of the store of a
    register that defines it: a write through the slot's base register plus a constant that
    overlaps it (`movq %xmm0,0x18(%rsp)`, `movl $0,0x1c(%rsp)`, `addq`), through the other
    frame register, or, when the function takes an address in its frame (`escaped`), a call,
    a system call, a string store or a write through any other register."""
    if insn.flow in (Flow.CALL, Flow.SYSCALL):
        return escaped
    m = insn.mnemonic
    ops = _operands(insn)
    if insn.mem is None or m.startswith(("prefetch", "cmps", "scas", "lods")):
        return False
    if m in ("xchg", "xadd", "cmpxchg"):
        writes = True
    else:
        writes = bool(ops) and "[" in ops[0] and m not in _READS_FIRST
    if not writes:
        return False
    if m[:4] in STRING_WRITES:
        return escaped  # rep stos/movs: through %rdi, any length
    addr = _mem_lin(insn)
    if addr is None or addr.mem is not None:
        return True
    frame = {v for v, _ in addr.terms} & {"rsp", "rbp"}
    if not frame:
        return escaped
    if len(addr.terms) != 1 or frame != {_slot_base(name)} or insn.mem.size <= 0:
        return True
    lo, at = _signed(addr.const), int(name[len(SLOT) + 3 :], 16)
    return lo < at + 8 and at < lo + insn.mem.size


def _takes_frame_address(insn: Insn) -> bool:
    """`insn` puts an address in the stack frame somewhere it can be passed on (JT-20)."""
    m, ops = insn.mnemonic, _operands(insn)
    if m == "lea" and insn.mem is not None and insn.mem.base and reg64(insn.mem.base) in ("rsp", "rbp"):
        return True
    if m == "push" and ops and ops[0] in insn.reg_ops and reg64(ops[0]) == "rsp":
        return True
    if m in ("mov", "xchg") and len(ops) == 2 and all(o in insn.reg_ops for o in ops):
        dst, src = reg64(ops[0]), reg64(ops[1])
        if src in ("rsp", "rbp") and not (dst == "rbp" and src == "rsp") and not (dst == "rsp" and src == "rbp"):
            return True
        if m == "xchg" and dst in ("rsp", "rbp"):
            return True
    return "[" in (ops[0] if ops else "") and any(o in insn.reg_ops and reg64(o) in ("rsp", "rbp") for o in ops[1:])


def _dest(insn: Insn) -> str | None:
    if insn.mnemonic in ("cmp", "test", "push", ".byte", "bt") or insn.mnemonic.startswith("scas") or insn.flow is not Flow.NONE:
        return None
    if insn.mnemonic in ("cdqe", "cltq"):
        return "rax"
    ops = _operands(insn)
    if ops and ops[0] in insn.reg_ops:
        r = reg64(ops[0])
        return r if r in GPR else None
    return None


def _dest_value(insn: Insn, dest: str) -> Lin | None:
    """The value written to `dest` by `insn`, in terms of register values before it, or None
    if it cannot be modelled (the register then becomes an unknown)."""
    m = insn.mnemonic
    ops = _operands(insn)
    src = ops[1] if len(ops) > 1 else None
    src_reg = reg64(src) if src in insn.reg_ops else None
    if m == "lea":
        return _mem_lin(insn)
    if m in ("mov", "movsxd", "movsx", "movabs"):
        if insn.mem is not None and src is not None and "[" in src:
            addr = _mem_lin(insn)
            if addr is None or insn.mem.size not in (4, 8):
                return None
            return Lin(0, frozenset(), Mem(addr, insn.mem.size, m != "mov"))
        if src_reg is not None:
            return Lin.var(src_reg)
        if insn.imms:
            return Lin(insn.imms[0] & MASK)
        return None
    if m == "movzx" and src_reg is not None:
        return Lin.var(src_reg)
    if m in ("cdqe", "cltq"):
        return Lin.var("rax")
    if m in ("add", "sub"):
        sign = 1 if m == "add" else -1
        if src_reg is not None:
            other = Lin.var(src_reg)
        elif insn.imms and insn.mem is None:
            other = Lin(insn.imms[0] & MASK)
        elif m == "add" and insn.mem is not None and src is not None and "[" in src and insn.mem.size in (4, 8):
            addr = _mem_lin(insn)
            other = Lin(0, frozenset(), Mem(addr, insn.mem.size, False)) if addr is not None else None
        else:
            return None
        if other is None:
            return None
        scaled = other.times(sign)
        return Lin.var(dest).plus(scaled) if scaled is not None else None
    if m == "xor" and src_reg is not None and src_reg == dest:
        return Lin(0)
    if m == "shl" and insn.imms and insn.mem is None:
        return Lin.var(dest).times(1 << insn.imms[0])
    if m == "imul" and len(ops) == 3 and src_reg is not None and insn.imms:
        return Lin.var(src_reg).times(insn.imms[0])
    return None


def _small_entry(insn: Insn, dest: str, expr: Lin) -> Lin | None:
    """A 1- or 2-byte entry loaded into `dest` (`movzbl T(%r15,%rbp,2),%ebp`), when the target is
    `dest` plus a base: a compact relative table (docs/cases.md JT-23). Any other load of that
    size is an index or a flag."""
    if insn.mnemonic not in ("movzx", "movsx") or insn.mem is None or insn.mem.size not in (1, 2):
        return None
    others = [k for v, k in expr.terms if v != dest]
    if expr.mem is not None or dict(expr.terms).get(dest) != 1 or not (others == [1] or (not others and expr.const)):
        return None
    addr = _mem_lin(insn)
    return Lin(0, frozenset(), Mem(addr, insn.mem.size, insn.mnemonic == "movsx")) if addr is not None else None


# -- the backward walk -------------------------------------------------------------------


@dataclass(frozen=True)
class Form:
    base: int  # CE2
    table: int | None  # CE1 (None for CE2 + s*Ind and for constants)
    scale: int  # s
    size: int  # entry size (1, 2, 4 or 8); 0 without a table
    signed: bool
    indexed: bool
    bound: int | None  # number of valid index values, from a cmp/ja check


@dataclass
class _State:
    pos: int  # index into dis.insns: the instruction *before which* `expr` holds
    expr: Lin
    depth: int
    unknowns: frozenset[str]
    aliases: frozenset[str]  # operand texts that hold the index
    bound: int | None
    pending: Form | None = None  # resolved; still looking for its cmp/ja bound
    search_left: int = 0
    sext: frozenset[str] = frozenset()  # registers sign-extended from 32 bits further on (cdqe)
    # cmp/ja checks further on of a register not (yet) known to hold the index, as
    # (register, bound): `mov %ebx,%r8d; cmp $16,%ebx; ja; ... (%rdx,%r8,4)` bounds the index
    # once the walk reaches the copy that links the two.
    candidates: frozenset[tuple[str, int]] = frozenset()
    # the depth by which the store of a reloaded slot must be found (JT-20): a path that
    # reloads a register far from where it is defined ends there, as it did before, rather
    # than spend the site's steps (a dispatch whose base is reloaded on many paths: JT-20)
    slot_until: int | None = None
    # the path went through a reload: its states are kept apart from the others in the walk's
    # deduplication, so one that reaches a point deeper cannot stand in for a path that never
    # reloaded (whose window then ends further back; a table lost that way is in JT-20)
    spilled: bool = False


@dataclass
class Walker:
    image: ElfImage
    dis: Disassembly
    # Where callers the walk cannot see come in (direct call targets, exported and
    # address-taken code): a path back ends there. Following only the direct jumps into such
    # an entry would take a tail caller's check for the function's own (std::format's
    # _M_visit: one tail caller checks %dl < 9, the others call it with any of 21 values).
    # Cold parts are entered by jumps only, so the walk still crosses into the hot part.
    entries: frozenset[int] = frozenset()
    # Callees that never return (noreturn.noreturn_callees): a call to one does not fall
    # through, so a path back does not cross it (JT-13: perl's lexer reuses its table base
    # register on paths that end in `call croak`, and the fall-through made those reach the
    # dispatch).
    noreturn: frozenset[int] = frozenset()
    # Function bounds (FDE ranges, sorted): where a register's function-wide constant is
    # looked for (JT-18).
    frames: tuple[tuple[int, int], ...] = ()
    preds: dict[int, list[int]] = field(default_factory=dict)
    # TLS descriptor calls, `lea slot(%rip),%rax; call *(%rax)` with an R_X86_64_TLSDESC
    # slot: the resolver preserves every register but %rax, and compilers keep values live
    # across the call (JT-15: Python 3.15 built by GCC 16 keeps a table base and index).
    tlsdesc: frozenset[int] = field(default=frozenset(), init=False)
    # Resolved tables as edges (JT-11): target address -> the indices of the jumps to it.
    table_edges: dict[int, set[int]] = field(default_factory=dict, init=False)
    function_constants: dict[tuple, int | None] = field(default_factory=dict, init=False)
    escapes: dict[tuple[int, int] | None, bool] = field(default_factory=dict, init=False)
    calls: CalleeEffects | None = None  # what direct calls leave alone (JT-21)
    sums: dict[tuple[int, str], bool] = field(default_factory=dict, init=False)  # _made_by_a_sum
    # The last resolve() followed every path to a form, and each had a bound: what it found is
    # all the jump can do.
    whole: bool = field(default=False, init=False)
    # The last resolve() left a path at the end of its window with the target still a sum of
    # registers, base + entry: a computed code pointer, whose parts are set further back.
    cut: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        insns = self.dis.insns
        if self.calls is None:
            self.calls = CalleeEffects(self.image, self.dis)
        for k, insn in enumerate(insns):
            if insn.target is not None and insn.flow in (Flow.JMP, Flow.JCC):
                self.preds.setdefault(insn.target, []).append(k)
        slots = {r.offset for r in self.image.relocations if r.type == C.R_X86_64_TLSDESC}
        calls = set()
        for k, insn in enumerate(insns if slots else ()):
            if insn.flow is Flow.CALL and insn.mem is not None and (insn.mem.base, insn.mem.index, insn.mem.disp) == ("rax", None, 0):
                if self._tlsdesc_lea(k, slots):
                    calls.add(insn.addr)
        self.tlsdesc = frozenset(calls)

    def _tlsdesc_lea(self, k: int, slots: set[int]) -> bool:
        """The %rax that `call *(%rax)` at `k` uses comes from `lea slot(%rip),%rax`, a TLS
        descriptor, in the straight-line code before it (the compiler may schedule other
        instructions in between: GCC 16)."""
        insns = self.dis.insns
        for j in range(k - 1, max(k - 9, -1), -1):
            prev, nxt = insns[j], insns[j + 1]
            if prev.addr + prev.size != nxt.addr or nxt.addr in self.preds or prev.flow is not Flow.NONE:
                return False
            if _dest(prev) == "rax" or "rax" in implicit_writes(prev):
                return prev.mnemonic == "lea" and prev.rip_ref in slots
        return False

    def _writes(self, insn: Insn, wanted: Callable[[str], bool]) -> Set[str]:
        """The registers `insn` may write besides its first operand. A direct call's callee is
        looked into for the registers that are `wanted` (JT-21): those that the target depends on,
        when it is a computed pointer. An ordinary one (`call f; jmp *%rax`) asks nothing."""
        if insn.addr in self.tlsdesc:
            return {"rax"}
        writes = implicit_writes(insn)
        if insn.flow is Flow.CALL and insn.target is not None:
            for r in [r for r in writes if wanted(r)]:
                if self.calls.preserved_by_callee(insn.target, r) is Effect.PRESERVED:
                    writes.discard(r)
        return writes

    def _computed(self, expr: Lin) -> bool:
        """`expr` is made by address arithmetic: a sum of registers, a scaled one, a base in the
        code, an entry read through an index or added to something. A register alone, or what a
        pointer points to, is an ordinary pointer as far as `expr` shows."""
        if expr.mem is not None:
            if expr.terms or expr.const or expr.mem.size != 8:
                return True
            terms = expr.mem.addr.terms
        else:
            terms = expr.terms
            if terms and self.image.in_code(expr.const):
                return True
        return len(terms) > 1 or any(k != 1 for _, k in terms)

    def _made_by_a_sum(self, pos: int, reg: str) -> bool:
        """`reg` holds a computed pointer at the call `pos`, on some path back to it. The walk
        meets a call before it has seen how the target was made (dav1d: `add %r9,%r8; ...; call
        helper; jmp *%r8`), so it looks for that first. Calls on the way are passed over: what they
        do is the question that follows. Bounded as a path of the walk is."""
        key = (pos, reg)
        if key not in self.sums:
            self.sums[key] = self._search_sum(pos, reg)
        return self.sums[key]

    def _search_sum(self, pos: int, reg: str) -> bool:
        work, seen, steps = [(pos, reg)], set(), 0
        while work and steps < MAX_PATH:
            here, r = work.pop()
            for p in self._predecessors(here):
                if (p, r) in seen:
                    continue
                seen.add((p, r))
                steps += 1
                insn, source = self.dis.insns[p], r
                if insn.flow is Flow.CALL:
                    if insn.target is None and r in self._writes(insn, lambda r: False):
                        continue
                elif _dest(insn) == r:
                    value = _dest_value(insn, r)
                    if value is None:
                        continue
                    if self._computed(value):
                        return True
                    if value.mem is not None or value.const or len(value.terms) != 1:
                        continue  # loaded, or a constant
                    ((source, _),) = value.terms  # a copy
                elif r in implicit_writes(insn):
                    continue
                work.append((p, source))
        return False

    def add_table_edges(self, site: int, targets: list[int]) -> None:
        """A resolved table's jump is a predecessor of each of its targets: a case block
        reached only through the table has no other way back to its function's start
        (docs/cases.md JT-11)."""
        k = bisect.bisect_left(self.dis._addrs, site)
        for t in set(targets):
            self.preds.setdefault(t, []).append(k)
            self.table_edges.setdefault(t, set()).add(k)

    def _across_table_edge(self, insn: Insn, p: int, st: _State) -> _State | None:
        """Step back from a table's target to its jump: when the jump is `jmp *%reg`, that
        register holds the target itself on this edge. glibc 2.28 to 2.35's
        __memmove_ssse3 enters each shl_N block with %r9 = its own address and later jumps
        through %r9 + 0x27 or %r9 + 0x20 to one of the block's two loops (docs/cases.md JT-16):
        with the target known, each jump resolves to its own block's loops, where the table's
        form, enumerated without a bound, gave the first loops of a few blocks only."""
        here = self.dis.insns[st.pos].addr
        if p not in self.table_edges.get(here, ()) or insn.mem is not None or len(insn.reg_ops) != 1:
            return None
        expr = st.expr.subst(reg64(insn.reg_ops[0]), Lin(here))
        return None if expr is None else replace(st, expr=expr, depth=st.depth + 1)

    def _predecessors(self, pos: int) -> list[int]:
        insns = self.dis.insns
        here = insns[pos]
        if here.addr in self.entries:
            return []
        out = list(self.preds.get(here.addr, ()))
        if pos > 0 and self.falls_through(pos - 1):
            out.append(pos - 1)
        return out

    def ways_in(self, site: int) -> set[int]:
        """Where the code that leads to `site` begins: the instructions before it on any path that
        nothing known goes to."""
        work = [self.dis.index_of(site)]
        seen, out = set(work), set()
        while work:
            pos = work.pop()
            before = self._predecessors(pos)
            if not before:
                out.add(self.dis.insns[pos].addr)
            work += (new := set(before) - seen)
            seen |= new
        return out

    def falls_through(self, pos: int) -> bool:
        """Instruction `pos` may be followed by the one after it in `dis.insns`."""
        insn, nxt = self.dis.insns[pos], self.dis.insns[pos + 1]
        return insn.end == nxt.addr and insn.flow not in (Flow.JMP, Flow.RET, Flow.HALT) and not (
            insn.flow is Flow.CALL and self.noreturn and callee_key(insn) in self.noreturn
        )

    def _form(self, st: _State, at_end: bool) -> Form | None:
        e = st.expr
        free = e.all_vars()
        if any(v not in st.unknowns for v in free) and not at_end:
            return None  # registers that may still be defined further back
        if e.terms:
            if e.mem is not None or len(e.terms) != 1:
                return None
            ((_, s),) = e.terms
            return Form(e.const, None, s, 0, False, True, st.bound)
        if e.mem is None:
            return Form(e.const, None, 0, 0, False, False, None)
        a = e.mem.addr
        if len(a.terms) > 1:
            return self._several_indices(e)
        s = next(iter(a.terms))[1] if a.terms else 0
        return Form(e.const, a.const, s, e.mem.size, e.mem.signed, bool(a.terms), st.bound)

    @staticmethod
    def _several_indices(e: Lin) -> Form | None:
        """base + signext(mem32[base + small + 4*i + 8*j]): a relative table read through more
        than one index (docs/cases.md JT-23). Its entries count from the base, as every site reads
        a part of its own (`small`), and no single check bounds them."""
        a, step = e.mem.addr, math.gcd(*(k for _, k in e.mem.addr.terms))
        near = 0 <= a.const - e.const <= adjacent.MAX_LEAD * 4
        if e.const == 0 or e.mem.size != 4 or not e.mem.signed or step % 4 or not near:
            return None
        return Form(e.const, e.const, 4, 4, True, True, None)

    def _bound_check(self, jcc: Insn, pos: int) -> tuple[str, int] | None:
        """(operand, number of valid index values) for a `cmp $n, op` / unsigned jcc pair.
        Instructions that leave the flags alone may sit in between (`cmp $15,%cl; movzbl
        %cl,%r10d; lea stubs(%rip),%r11; ja`), if none of them writes the operand."""
        if jcc.mnemonic not in ("ja", "jae", "jbe", "jb") or pos == 0:
            return None
        k, between = pos - 1, []
        while k > 0 and len(between) < FLAG_NEUTRAL_GAP and self.dis.insns[k].mnemonic in FLAG_NEUTRAL:
            between.append(self.dis.insns[k])
            k -= 1
        cmp = self.dis.insns[k]
        chain = [cmp, *reversed(between), jcc]
        if any(x.end != y.addr for x, y in zip(chain, chain[1:])):
            return None
        if cmp.mnemonic != "cmp" or not cmp.imms:
            return None
        first = _operands(cmp)[0]
        if any(reg64(_dest(x)) == reg64(first) for x in between):
            return None
        n = cmp.imms[0]
        if not 0 <= n < MAX_ENTRIES:
            return None
        return first, (n + 1 if jcc.mnemonic in ("ja", "jbe") else n)

    def _apply_bound_check(self, jcc: Insn, pos: int, st: _State) -> None:
        """`st` is at the jcc's successor on the path. The check bounds the index only on its
        in-bounds edge: the fall-through of `ja`/`jae`, the target of `jbe`/`jb`. Through
        the other edge it is a lower bound (`cmp $1,%eax; ja dispatch`: readelf 2.38,
        docs/cases.md JT-17)."""
        check = self._bound_check(jcc, pos)
        if check is None:
            return
        succ = self.dis.insns[st.pos].addr
        taken, fall = jcc.target == succ, jcc.end == succ
        if taken == fall or taken != (jcc.mnemonic in ("jbe", "jb")):
            return
        op, n = check
        if reg64(op) in st.aliases or op in st.aliases:
            st.bound = n
        elif reg64(op) in GPR:
            st.candidates = st.candidates | {(reg64(op), n)}

    @staticmethod
    def _freeze_index(value: Lin, at: int, unknowns: frozenset[str], aliases: frozenset[str]):
        """At a table load, the scaled register is the index: make it an unknown, so that
        earlier normalisation (`sub $3, %edx`) does not move the table base. Compilers make
        the index start at 0 before the load."""
        assert value.mem is not None
        for v, k in value.mem.addr.terms:
            if abs(k) != 1 and not v.startswith("?"):
                tok = f"?idx@{at:x}"
                new = value.subst(v, Lin.var(tok))
                if new is not None:
                    return new, unknowns | {tok}, aliases | {v}
        return value, unknowns, aliases

    def _step(self, insn: Insn, st: _State) -> _State | None:
        """Move `st` from after `insn` to before it. `aliases` tracks the registers or memory
        operands that hold the index value at the current point, for the bound check."""
        expr, unknowns, aliases, sext = st.expr, st.unknowns, st.aliases, st.sext
        bound, candidates = st.bound, st.candidates
        live = expr.all_vars()

        def wanted(r: str) -> bool:
            if self._computed(st.expr):
                return r in live or r in st.aliases or r in st.sext or any(r == c for c, _ in st.candidates)
            return r in live and self._made_by_a_sum(self.dis.index_of(insn.addr), r)

        for r in self._writes(insn, wanted):
            aliases -= {r}
            sext -= {r}
            candidates = frozenset(c for c in candidates if c[0] != r)
            if r in live:
                tok = f"?{r}@{insn.addr:x}"
                expr = expr.subst(r, Lin.var(tok))
                if expr is None:
                    return None
                unknowns |= {tok}
        if expr.mem is not None and insn.mnemonic == "mov" and insn.mem is not None and expr.mem.size == 8:
            # A spill: the value loaded further on from a stack slot (`mov -0x80(%rbp),%rsi`
            # before the jump) was stored here (`mov %rax,-0x80(%rbp)` after the table load).
            # Spill slots are not aliased, so the last store on the path is the value.
            ops = _operands(insn)
            if len(ops) == 2 and "[" in ops[0] and ops[1] in insn.reg_ops and insn.mem.size == 8:
                addr, src = _mem_lin(insn), reg64(ops[1])
                if addr is not None and addr == expr.mem.addr and addr.vars() <= {"rsp", "rbp"} and src in GPR:
                    expr = Lin(expr.const, expr.terms, None).plus(Lin.var(src))
                    if expr is None:
                        return None
        slots = {v for v in expr.all_vars() if v.startswith(SLOT)}
        if slots:
            # a store of a register to the slot defines it
            ops = _operands(insn)
            if insn.mnemonic == "mov" and insn.mem is not None and insn.mem.size == 8 and len(ops) == 2 and "[" in ops[0] and ops[1] in insn.reg_ops:
                name, src = _slot_name(_mem_lin(insn)), reg64(ops[1])
                if name in slots and src in GPR:
                    expr = expr.subst(name, Lin.var(src))
                    if expr is None:
                        return None
                    slots.discard(name)
            for name in slots:
                base = _slot_base(name)
                # a write that may reach it, or a change of its base, ends it
                if _dest(insn) == base or base in implicit_writes(insn) or insn.mnemonic in ("push", "pop", "leave", "enter") or _may_write_slot(insn, name, self._frame_escapes(insn.addr)):
                    tok = f"?{name}@{insn.addr:x}"
                    expr = expr.subst(name, Lin.var(tok))
                    if expr is None:
                        return None
                    unknowns |= {tok}
        d = _dest(insn)
        if d is not None:
            ops = _operands(insn)
            src = ops[1] if len(ops) > 1 else None
            src_reg = reg64(src) if src in insn.reg_ops else None
            is_copy = insn.mnemonic in ("mov", "movzx", "movsxd", "movsx") and src is not None
            if candidates and is_copy and src_reg is not None and bound is None:
                # A copy between the index and a register checked further on: the check
                # bounds the index (neither was written in between, or it would have left
                # `aliases` / `candidates`).
                # Every such check holds on the path: the tightest bounds the index, whatever
                # the set's order (it was the last in hash order: JT-17).
                ns = [n for reg, n in candidates if (d in aliases and src_reg == reg) or (d == reg and src_reg in aliases)]
                if ns:
                    bound = min(ns)
            checked_here = candidates  # checks of d further on, before this write to d
            candidates = frozenset(c for c in candidates if c[0] != d)
            if d in aliases:
                aliases -= {d}
                if is_copy:
                    aliases |= {src_reg or src}
            widened = d in sext
            sext -= {d}
            if d in live:
                value = _dest_value(insn, d) or _small_entry(insn, d, expr)
                coeff = dict(expr.terms).get(d)
                if expr.mem is None and coeff not in (None, 1, -1) and (value is None or value.mem is not None):
                    # code base + scale * d with d loaded from memory or computed in a way
                    # we do not model: a jump into code at a fixed stride (libffi's
                    # return-type dispatch: `lea stubs(%rip),%r11; ...; lea (%r11,%r10,8)`),
                    # and d is its index from here on. A check of d further on bounds it.
                    tok = f"?idx@{insn.addr:x}"
                    value = Lin.var(tok)
                    unknowns |= {tok}
                    if bound is None:
                        bound = next((n for reg, n in checked_here if reg == d), None)
                    if src is not None and insn.mnemonic in ("movzx", "movsx", "mov"):
                        aliases |= {src_reg or src}
                elif value is None:
                    # Not modelled (movzx from memory, and, ...): from here on, an unknown.
                    tok = f"?{d}@{insn.addr:x}"
                    value = Lin.var(tok)
                    unknowns |= {tok}
                    if src is not None and insn.mnemonic in ("movzx", "movsx", "mov"):
                        aliases |= {src_reg or src}
                elif value.mem is not None and value.mem.size == 4 and widened and not value.mem.signed:
                    # mov eax, dword [table + idx*4]; cdqe: the entry is signed after all.
                    value = Lin(value.const, value.terms, Mem(value.mem.addr, 4, True))
                # The sign extension carries over to the register this one was copied from.
                if insn.mnemonic in ("cdqe", "cltq") or (insn.mnemonic == "movsxd" and src_reg):
                    sext |= {src_reg or "rax"}
                elif widened and insn.mnemonic == "mov" and src_reg:
                    sext |= {src_reg}
                new = expr.subst(d, value)
                slot = _slot_name(value.mem.addr) if value.mem is not None and value.mem.size == 8 and not value.mem.signed else None
                if new is None and slot is not None and value == Lin(0, frozenset(), value.mem):
                    new = expr.subst(d, Lin.var(slot))  # a reload of a spilled value (JT-20)
                if new is None:
                    return None
                expr = new
        if expr.mem is not None:
            # A scaled register in a load address is the index (also when the scaling was
            # done by an earlier `lea rdx, [rax*4]`): make it an unknown here.
            expr, unknowns, aliases = self._freeze_index(expr, insn.addr, unknowns, aliases)
        slot_until, spilled = None, st.spilled
        if any(v.startswith(SLOT) for v in expr.all_vars()):
            slot_until = st.slot_until if st.slot_until is not None else st.depth + 1 + SPILL_SEARCH
            spilled = True
            if st.depth + 1 > slot_until:
                return None
        return _State(st.pos, expr, st.depth + 1, unknowns, aliases, bound, st.pending, st.search_left, sext, candidates, slot_until, spilled)

    def _const_reg(self, pos: int, reg: str, computed: bool) -> int | None:
        """The constant that `reg` holds just before instruction `pos`, looked up far back
        (a table base loaded once before a loop, e.g. getopt dispatch in main). Every
        definition found on any backward path must be the same RIP-relative `lea` or
        immediate `mov`; any other definition, or a call that may write `reg`, gives None. Paths
        that reach the function entry without a definition are ignored. `computed`: `reg` is part
        of a computed pointer, so what a direct call does to it is worth asking."""
        values: set[int] = set()
        seen: set[int] = set()
        work = [pos]
        steps = 0
        while work and steps < CONST_SEARCH:
            here = work.pop()
            for p in self._predecessors(here):
                if p in seen:
                    continue
                seen.add(p)
                steps += 1
                insn = self.dis.insns[p]
                if reg in self._writes(insn, lambda r: computed and r == reg):
                    return None
                if _dest(insn) == reg:
                    if insn.mnemonic == "lea" and insn.rip_ref is not None:
                        values.add(insn.rip_ref)
                    elif insn.mnemonic in ("mov", "movabs") and insn.imms and insn.mem is None:
                        values.add(insn.imms[0] & MASK)
                    else:
                        return None
                    continue
                work.append(p)
        if not values and reg in CALLEE_SAVED:
            return self._function_constant(pos, reg)
        return values.pop() if len(values) == 1 else None

    def _function_constant(self, pos: int, reg: str) -> int | None:
        """A callee-saved `reg` that the function holding instruction `pos` (its FDE, and the
        other FDEs its direct jumps enter: GCC's cold parts) writes only with one RIP-relative
        `lea` or immediate `mov`, but for the `pop` that restores it on the way out: the value
        it holds wherever no backward path finds its definition. A block reached only through
        the function's own indirect jumps (an interpreter's handlers,
        docs/cases.md JT-18) has no path back to the `lea` that the compiler hoisted to the
        function's start."""
        first = self._frame(self.dis.insns[pos].addr)
        if first is None:
            return None
        if (first, reg) not in self.function_constants:
            self.function_constants[(first, reg)] = self._scan_function_constant(first, reg)
        return self.function_constants[(first, reg)]

    def _frame(self, addr: int) -> tuple[int, int] | None:
        """The FDE range holding `addr`."""
        k = bisect.bisect_right(self.frames, (addr, MASK)) - 1
        return self.frames[k] if k >= 0 and self.frames[k][0] <= addr < self.frames[k][1] else None

    def _function_parts(self, first: tuple[int, int]) -> set[tuple[int, int]]:
        """`first` and the FDE ranges its direct jumps enter (GCC's cold parts)."""
        todo, parts = [first], set()
        while todo:
            f = todo.pop()
            if f in parts:
                continue
            parts.add(f)
            for insn in self.dis.between(*f):
                if insn.target is not None and insn.flow in (Flow.JMP, Flow.JCC) and not f[0] <= insn.target < f[1]:
                    g = self._frame(insn.target)
                    if g is not None:
                        todo.append(g)
        return parts

    def _frame_escapes(self, addr: int) -> bool:
        """The function holding `addr` puts an address in its stack frame into a register
        (`lea 0x10(%rsp),%rdi`, `mov %rsp,%rsi`; not the `mov %rsp,%rbp` of its prologue), so
        a callee or a store through another register may write its spill slots (JT-20). A
        function without an FDE counts as one that does."""
        first = self._frame(addr)
        if first not in self.escapes:
            self.escapes[first] = first is None or any(
                _takes_frame_address(insn) for f in self._function_parts(first) for insn in self.dis.between(*f)
            )
        return self.escapes[first]

    def _scan_function_constant(self, first: tuple[int, int], reg: str) -> int | None:
        parts = self._function_parts(first)
        values: set[int] = set()
        for f in parts:
            insns = self.dis.between(*f)
            for k, insn in enumerate(insns):
                if reg in implicit_writes(insn):
                    return None
                if _dest(insn) != reg:
                    continue
                if insn.mnemonic == "lea" and insn.rip_ref is not None:
                    values.add(insn.rip_ref)
                elif insn.mnemonic in ("mov", "movabs") and insn.imms and insn.mem is None:
                    values.add(insn.imms[0] & MASK)
                elif insn.mnemonic == "pop" and self._leaves(insns, k + 1):
                    continue
                else:
                    return None
        return values.pop() if len(values) == 1 else None

    def _leaves(self, insns: list[Insn], k: int) -> bool:
        """The straight-line code from insns[k] is an epilogue: restores and stack
        adjustments, then a return or a tail jump, with nothing landing in between."""
        for insn in insns[k : k + 8]:
            if insn.flow in (Flow.RET, Flow.JMP):
                return True
            if insn.flow is not Flow.NONE or insn.mnemonic not in EPILOGUE or insn.addr in self.preds:
                return False
        return False

    def _constant_bases(self, st: _State) -> Lin:
        """At the end of the window, replace registers other than the index with their
        long-range constant values where those exist."""
        expr = st.expr
        for v in sorted(expr.all_vars() - st.unknowns):
            c = self._const_reg(st.pos, v, self._computed(expr))
            if c is not None:
                new = expr.subst(v, Lin(c))
                if new is not None:
                    expr = new
        return expr

    def resolve(self, jmp: Insn, window: int = MAX_PATH) -> list[Form]:
        if jmp.mem is not None:
            addr = _mem_lin(jmp)
            if addr is None:
                return []
            start, unknowns, aliases = self._freeze_index(
                Lin(0, frozenset(), Mem(addr, 8, False)), jmp.addr, frozenset(), frozenset()
            )
        elif len(jmp.reg_ops) == 1:
            start, unknowns, aliases = Lin.var(reg64(jmp.reg_ops[0])), frozenset(), frozenset()
        else:
            return []
        pos0 = self.dis.index_of(jmp.addr)
        stack = [_State(pos0, start, 0, unknowns, aliases, None)]
        seen: set[tuple] = set()
        found: dict[Form, int | None] = {}  # form without bound -> best bound seen

        self.calls.begin_site()
        self.whole, self.cut = True, False

        def record(form: Form, bound: int | None) -> None:
            self.whole &= bound is not None
            key = replace(form, bound=None)
            old = found.get(key, "absent")
            if old == "absent" or (bound is not None and (old is None or bound > old)):
                found[key] = bound

        steps = 0
        while stack and steps < MAX_STEPS:
            st = stack.pop()
            preds = self._predecessors(st.pos) if st.depth < window else []
            if st.depth >= window and st.expr.mem is None and len(st.expr.vars() - st.unknowns) > 1:
                self.cut = True
            if st.pending is None:
                if not preds:
                    st.expr = self._constant_bases(st)
                form = self._form(st, at_end=not preds)
                if form is not None:
                    several = st.expr.mem is not None and len(st.expr.mem.addr.terms) > 1
                    if form.bound is not None or not st.aliases or not form.indexed or several:
                        record(form, form.bound)
                        continue
                    st.pending, st.search_left = form, BOUND_SEARCH
                elif not preds:
                    self.whole = False
            if st.pending is not None:
                if st.bound is not None:
                    record(st.pending, st.bound)
                    continue
                if st.search_left <= 0 or not preds or not st.aliases:
                    record(st.pending, None)
                    continue
            for p in preds:
                steps += 1
                insn = self.dis.insns[p]
                nxt = self._across_table_edge(insn, p, st) or self._step(insn, st)
                if nxt is None:
                    self.whole = False
                    continue
                if nxt.bound is None and insn.flow is Flow.JCC:
                    self._apply_bound_check(insn, p, nxt)
                nxt.pos = p
                if nxt.pending is not None:
                    nxt.search_left -= 1
                key = (p, nxt.expr, nxt.bound, nxt.pending, nxt.aliases, nxt.sext, nxt.candidates, nxt.spilled)
                if key in seen:
                    continue
                seen.add(key)
                stack.append(nxt)
        # Leftover bound searches when the step budget ran out.
        self.whole &= not stack
        for st in stack:
            if st.pending is not None:
                record(st.pending, st.bound)
        forms = [replace(f, bound=b) for f, b in found.items()]
        return sorted(forms, key=lambda f: (f.table or 0, f.base))


# -- enumeration -------------------------------------------------------------------------


@dataclass
class JumpTable:
    site: int  # the indirect jump
    form: Form
    targets: list[int]
    # Found only with other tables' jumps as edges (JT-11): its targets are CC, but the
    # site keeps its label, as the walk may have crossed calls that do not return.
    through_tables: bool = False
    # What enumeration alone gave, where a neighbour may add and take targets (JT-22)
    read: list[int] = field(default_factory=list)


def referenced_addresses(image: ElfImage, dis: Disassembly, indexed_loads: bool = True) -> list[int]:
    """Data addresses that code refers to: where one table ends, the next object begins.

    An indexed load's displacement is only where index 0 would be. With an index that starts
    higher, nothing begins there: clang 7's lookup table for cases 1 to 12 is read with
    `mov 0x402078(,%rbp,8)`, 8 bytes before the array and on the last entry of the jump table
    before it (docs/cases.md JT-12). With `indexed_loads` False those are left out; jumps and
    calls through a table keep theirs."""
    out = set()
    for insn in dis:
        if insn.rip_ref is not None:
            out.add(insn.rip_ref)
        elif insn.mem is not None and insn.mem.base is None and insn.mem.disp > 0:
            if indexed_loads or insn.mem.index is None or insn.flow in (Flow.JMP, Flow.CALL):
                out.add(insn.mem.disp & MASK)
    return sorted(out)


def enumerate_form(
    image: ElfImage, dis: Disassembly, form: Form, refs: list[int], gap_range: tuple[int, int] | None = None,
    end: int | None = None,
) -> list[int]:
    """The form's targets. With `gap_range`, a target may also lie in a gap inside that
    range, code not decoded yet (JT-14). `end`: where the jump's function ends. An entry with
    that address is a case that cannot happen: no target, but no end of the table (JT-25)."""

    def ok(t: int) -> bool:
        return image.in_code(t) and (
            dis.is_boundary(t) or (gap_range is not None and gap_range[0] <= t < gap_range[1] and dis.in_gap(t))
        )

    if not form.indexed:
        if form.table is None:
            return [form.base] if ok(form.base) else []
        v = _read(image, form.table, form.size, form.signed)
        t = (form.base + v) & MASK if v is not None else None
        return [t] if t is not None and ok(t) else []
    if form.table is None:  # CE2 + s*Ind
        out = []
        for i in range(form.bound or MAX_BLOCKS):
            t = (form.base + i * form.scale) & MASK
            if not ok(t):
                if form.bound is None:
                    break
                continue
            out.append(t)
        return out
    stride = form.scale or form.size
    limit = form.bound if form.bound is not None else MAX_ENTRIES
    k = bisect.bisect_right(refs, form.table)
    next_ref = refs[k] if k < len(refs) else None
    out = []
    for i in range(limit):
        addr = (form.table + i * stride) & MASK
        if form.bound is None and next_ref is not None and addr >= next_ref:
            break
        v = _read(image, addr, form.size, form.signed)
        if v is None:
            break
        t = (form.base + v) & MASK
        if not ok(t):
            if form.bound is None and t != end:
                break
            continue
        out.append(t)
    return out


class _Code:
    """What adjacent.recover asks about the code (adjacent.Code)."""

    def __init__(self, walker: Walker, unused: Iterable[int] = ()) -> None:
        """`unused`: dispatches in functions that nothing refers to, so that nothing but their
        own code says where these begin."""
        self.walker, self.image, self.dis = walker, walker.image, walker.dis
        ways_in = (walker.ways_in(site) for site in unused)
        self.starts = sorted(walker.entries.union((lo for lo, _ in walker.frames), *ways_in))

    def target(self, base: int, word: int, size: int, signed: bool) -> int | None:
        v = _read(self.image, word, size, signed)
        t = (base + v) & MASK if v is not None else None
        return t if t is not None and self.image.in_code(t) and self.dis.is_boundary(t) else None

    def begins_block(self, addr: int) -> bool:
        w, k = self.walker, self.dis.index_of(addr)
        while True:
            here = self.dis.insns[k].addr
            if here in w.entries or set(w.preds.get(here, ())) - w.table_edges.get(here, set()):
                return True
            if k == 0 or not w.falls_through(k - 1):
                return True
            if self.dis.insns[k - 1].mnemonic not in PADDING:
                return False
            k -= 1

    def function(self, addr: int) -> int:
        return bisect.bisect_right(self.starts, addr)


def _read(image: ElfImage, addr: int, size: int, signed: bool) -> int | None:
    if size not in (1, 2, 4, 8) or not image.is_mapped(addr) or not image.is_mapped(addr + size - 1):
        return None
    if size == 8 and image.relocation_at(addr) is not None:
        return image.pointer_at(addr)  # RELA tables hold zeros in the file
    raw = int.from_bytes(image.read(addr, size), "little")
    if signed and raw & (1 << (size * 8 - 1)):
        raw -= 1 << (size * 8)
    return raw & MASK


def computed_calls(dis: Disassembly) -> list[Insn]:
    """The indirect calls whose target is a sum made before them (`movslq (%r11,%r14,4),%rbx; add
    %r10,%rbx; call *%rbx`): dispatches through a relative table whose cases return
    (docs/cases.md JT-23). An ordinary call through a pointer loads or copies it. The code before
    the call is searched as it lies; whether there is a table, the walk decides."""
    out = []
    insns = dis.insns
    for k, insn in enumerate(insns):
        if insn.flow is not Flow.CALL or not insn.indirect or insn.mem is not None or len(insn.reg_ops) != 1:
            continue
        reg = reg64(insn.reg_ops[0])
        for j in range(k - 1, max(k - 1 - CALL_SEARCH, -1), -1):
            prev = insns[j]
            if prev.end != insns[j + 1].addr or prev.flow in (Flow.JMP, Flow.RET, Flow.HALT):
                break
            if _dest(prev) == reg or reg in implicit_writes(prev):
                if prev.mnemonic == "add" and len(prev.reg_ops) == 2 and prev.mem is None:
                    out.append(insn)
                break
    return out


def find_jump_tables(
    image: ElfImage, dis: Disassembly, sites: list[Insn], entries: frozenset[int] = frozenset(),
    noreturn: frozenset[int] = frozenset(), frames: tuple[tuple[int, int], ...] = (), calls: CalleeEffects | None = None,
    relative: dict[tuple[int, Form], JumpTable | None] | None = None, unreached: Iterable[Insn] = (),
) -> list[JumpTable]:
    """The tables of `sites` (jumps, and calls: `computed_calls`), and of earlier sites that a new
    table completes. `relative`: every relative table without a bound seen so far (site and form ->
    its table, None while it has no target), kept by the caller from call to call: tables in it may
    gain targets (JT-22). `unreached`: dispatches in code that nothing refers to, such as the
    functions of an assembly library that a program links and does not use. They get no table, but
    where theirs begin says where their neighbours' end."""
    relative = {} if relative is None else relative
    walker = Walker(image, dis, entries, noreturn, tuple(frames), calls=calls)
    # Where an unbounded table ends: the next address code names, but an indexed load's only
    # where a resolved table starts there (clang -O0 loads the entry first: `mov
    # T(,%rax,8),%rcx; jmp *%rcx`), not a lookup array read from index 1 (JT-12).
    refs = set(referenced_addresses(image, dis, indexed_loads=False))
    loads = set(referenced_addresses(image, dis)) - refs
    # A table lies in a section. A load through a pointer register whose origin the walk
    # cannot see (`mov 0x18(%rbx),%rax` with %rbx a FILE *) otherwise looks like a table at
    # 0x18 indexed by %rbx, inside the ELF header (glibc's __overflow: libc's e_entry).
    sections = [(s.addr, s.end) for s in image.sections if s.allocated and s.size]
    out: list[JumpTable] = []
    pending = list(sites)

    def forms_of(jmp: Insn) -> list[Form]:
        forms = walker.resolve(jmp)
        if walker.cut and all(f.table is None for f in forms):
            forms = walker.resolve(jmp, LONG_PATH)  # JT-24
        return [f for f in forms if f.table is None or not sections or any(lo <= f.table < hi for lo, hi in sections)]

    code: _Code | None = None
    unused: list[tuple[int, Form]] = []  # the relative tables of `unreached`
    # Sites with no table get another pass with the tables found so far as edges (JT-11).
    # Only those, and only their targets count: a walk through more paths also crosses
    # calls that do not return (taken as falling through), so what it finds may be partial.
    later = False
    starts: set[int] = set()  # tables resolved so far
    while pending:
        left, new = [], []
        resolved = []
        for jmp in pending:
            forms = forms_of(jmp)
            resolved.append((jmp, forms, walker.whole and not later, walker.calls.waiting))
            starts |= {f.table for f in forms if f.table is not None}
        stops = sorted(refs | (loads & starts))
        for jmp, forms, whole, waiting in resolved:
            found = []
            frame = walker._frame(jmp.addr)
            for form in forms:
                targets = enumerate_form(image, dis, form, stops, end=frame[1] if frame else None)
                table = JumpTable(jmp.addr, form, targets, through_tables=later, read=targets) if targets else None
                if table is not None:
                    found.append(table)
                if adjacent.table_of(form) is not None:
                    relative[jmp.addr, form] = table
            new += found
            if not found:
                left.append(jmp)
                if waiting:
                    walker.calls.blocked.add(jmp.addr)
            elif whole and all(len(t.targets) == t.form.bound for t in found) and len(found) == len(forms):
                walker.calls.establish(jmp.addr, (t for table in found for t in table.targets))
        # Tables whose label lies inside the one before them (JT-22): both get their missing words,
        # and lose those that enumeration read from the other.
        if relative and code is None:
            unused = [(jmp.addr, f) for jmp in unreached for f in forms_of(jmp) if adjacent.table_of(f) is not None]
            code = _Code(walker, {site for site, _ in unused})
        shared = adjacent.recover([*relative, *unused], stops, code) if relative else {}
        grown = []
        for (site, form), table in relative.items():
            found = shared.get(adjacent.table_of(form))
            if found is None or not found.targets:
                continue
            if table is None:
                relative[site, form] = table = JumpTable(site, form, found.targets, through_tables=later)
                new.append(table)
                continue
            had = set(table.targets)
            table.targets = sorted((set(table.read) - found.foreign) | set(found.targets))
            if more := sorted(set(table.targets) - had):
                grown.append((site, more))
        if not new and not grown:
            break
        out += new
        for site, targets in [*((table.site, table.targets) for table in new), *grown]:
            if dis.at(site).flow is Flow.JMP:  # a called case returns: it is no way back into its caller
                walker.add_table_edges(site, targets)
        have = {table.site for table in new}
        walker.calls.blocked -= have
        pending, later = [jmp for jmp in left if jmp.addr not in have], True
    return sorted(out, key=lambda table: table.site)


def gap_table_targets(
    image: ElfImage, dis: Disassembly, sites: list[Insn], frames: list[tuple[int, int]],
    entries: frozenset[int] = frozenset(), noreturn: frozenset[int] = frozenset(),
) -> set[int]:
    """JT-14: targets of tables whose cases lie in a gap of their own function. Hand-written
    code may put a table right after its jump and reach the cases only through it (libffi
    3.1's ffi_call_unix64: `lea .Lstore_table(%rip),%r11; movslq (%r11,%r10,4),%r10; add
    %r11,%r10; jmp *%r10`, the table, then the stores), so the disassembly leaves table and
    cases as one gap and no target is an instruction. `sites` are jumps left without a table;
    `frames` the sorted (start, end) of the .eh_frame ranges. A target counts only inside
    the range that holds the jump, and an unbounded table stops at its first entry that is
    not such a target. The caller disassembles again with these as anchors."""
    walker = Walker(image, dis, entries, noreturn)
    starts = [lo for lo, _ in frames]
    refs = sorted(referenced_addresses(image, dis, indexed_loads=False))
    out: set[int] = set()
    for jmp in sites:
        k = bisect.bisect_right(starts, jmp.addr) - 1
        if k < 0 or not frames[k][0] <= jmp.addr < frames[k][1]:
            continue
        for form in walker.resolve(jmp):
            targets = enumerate_form(image, dis, form, refs, gap_range=frames[k])
            out |= {t for t in targets if dis.in_gap(t)}
    return out
