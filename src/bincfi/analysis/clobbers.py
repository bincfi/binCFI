# SPDX-License-Identifier: BSD-2-Clause
"""Which registers a direct call leaves alone (docs/cases.md JT-21).

The backward walk of a jump table assumes that a call writes every caller-saved register, as
the ABI allows. Code that knows its callee does not: GCC's `-fipa-ra` (on at -O2) keeps a
table's base in %r9 across a call of a local function that never writes %r9, and hand-written
assembly does the same with its helpers. The walk asks here, only when such a call would end
the expression it is building: can this callee write this register?

The answer comes from the callee's code, not from a convention. Every path from its entry is
followed, through direct jumps, established jump tables and direct calls, to a `ret`. If all
of them end and none writes the register, it holds the same value after the call, whoever
compiled the code. No function bounds are needed for that (assembly often has no .eh_frame
entry): a path that leaves decoded code is not a complete one. Anything else that is not
known gives UNKNOWN, which the walk treats like a write: an indirect call, a jump through the
GOT (the PLT, so every external or interposable callee), a jump table not established yet, an
instruction whose effects are not modelled, recursion, a spent budget.

Nothing is computed ahead: a callee is read when a walk first asks about it, and its answer
kept for the module. One that failed only for want of a jump table is read again once more
tables are known.
"""

from __future__ import annotations

import enum
from collections.abc import Iterable
from dataclasses import dataclass, field

import capstone

from bincfi.analysis.registers import implicit_writes, reg64
from bincfi.analysis.retpoline import stores_target
from bincfi.disasm import Disassembly, Flow, Insn
from bincfi.disasm.insn import make_decoder
from bincfi.elf import ElfImage

CALLEE_BUDGET = 256  # instructions read for one callee, those of the functions it calls included
SITE_BUDGET = 1024  # instructions read for one dispatch, over all the calls its walk crosses
MAX_DEPTH = 2  # calls inside the callee followed one inside the other


class Effect(enum.Enum):
    PRESERVED = "preserved"
    MAY_WRITE = "may write"
    UNKNOWN = "unknown"


@dataclass
class Counts:
    """What the queries did (scripts/rewrite_bench.py)."""

    queries: int = 0
    cached: int = 0
    callees: int = 0  # read, again included
    instructions: int = 0
    preserved: int = 0
    out_of_budget: int = 0


@dataclass(frozen=True)
class _Summary:
    written: frozenset[str]
    complete: bool  # every path was followed to its end
    epoch: int | None = None  # waits for jump tables: the state of `established` it was read in


# Written registers Capstone 5.0 leaves out of regs_access (tests/unit/test_clobbers.py checks
# each against the assembler's encoding).
_UNREPORTED = {
    "syscall": {"rax", "rcx", "r11"},
    "cmpxchg": {"rax"},
    "xlatb": {"rax"},
    "rdpkru": {"rax", "rdx"},
    "enter": {"rsp", "rbp"},
}
# Effects not modelled: system and virtualisation instructions, port I/O, transactions, enclaves,
# AMX set-up, VIA's string ciphers. A helper that uses one is left UNKNOWN.
_UNMODELLED = frozenset(
    "in out insb insw insd outsb outsw outsd int int1 int3 into sysenter sysexit sysret sysexitq sysretq iret iretd iretq rsm uiret"
    " senduipi ljmp lcall getsec pconfig rdmsr wrmsr wrmsrns rdpru monitor monitorx mwait mwaitx umonitor umwait tpause"
    " vmcall vmmcall vmfunc vmrun vmload vmsave vmxon vmxoff vmread vmwrite vmlaunch vmresume vmclear vmptrld vmptrst .byte invalid".split()
)
_UNMODELLED_PREFIXES = ("encl", "xbegin", "xabort", "xend", "xcrypt", "xsha", "xstore", "montmul", "tile", "ldtilecfg")
_READS_FIRST = frozenset({"cmp", "test", "push", "bt", "jmp", "call", "nop"})  # their first operand is not written


@dataclass
class CalleeEffects:
    image: ElfImage
    dis: Disassembly
    counts: Counts = field(default_factory=Counts)

    def __post_init__(self) -> None:
        self._md: capstone.Cs | None = None
        self._summaries: dict[int, _Summary] = {}
        self._written: dict[int, frozenset[str] | None] = {}
        self._tables: dict[int, tuple[int, ...]] = {}
        self._left = SITE_BUDGET
        self.waiting = False  # an answer since begin_site() was UNKNOWN for want of a table
        self.blocked: set[int] = set()  # dispatches left without a table while `waiting`

    def begin_site(self) -> None:
        """A walk for another dispatch starts, with a budget of its own."""
        self._left = SITE_BUDGET
        self.waiting = False

    def establish(self, site: int, targets: Iterable[int]) -> None:
        """The indirect jump at `site` goes to `targets` and nowhere else."""
        self._tables[site] = tuple(sorted(set(targets)))

    def preserved_by_callee(self, callee: int, register: str) -> Effect:
        """Does `register` (its 64-bit name) hold the same value after a call of `callee` as
        before it?"""
        self.counts.queries += 1
        s = self._summary(callee)
        if register in s.written:
            return Effect.MAY_WRITE
        if not s.complete:
            return Effect.UNKNOWN
        self.counts.preserved += 1
        return Effect.PRESERVED

    def _summary(self, callee: int) -> _Summary:
        known = self._summaries.get(callee)
        if known is not None and known.epoch in (None, len(self._tables)):
            self.counts.cached += 1
            self.waiting |= known.epoch is not None
            return known
        if self._left <= 0:
            self.counts.out_of_budget += 1
            return _Summary(frozenset(), False)  # not kept: another dispatch may ask with a budget left
        summary = self._read(callee)
        if summary is None:
            return _Summary(frozenset(), False)
        self._summaries[callee] = summary
        self.waiting |= summary.epoch is not None
        return summary

    def _read(self, callee: int) -> _Summary | None:
        """Follow every path of `callee`. None: this dispatch's budget ran out."""
        self.counts.callees += 1
        insns = self.dis.insns
        written: set[str] = set()
        seen: set[int] = set()
        work: list[tuple[int, tuple[int, ...]]] = [(callee, (callee,))]  # an address, the calls it lies in
        unknown = _Summary(frozenset(), False)
        while work:
            addr, chain = work.pop()
            if not self.dis.is_boundary(addr):
                return unknown
            k = self.dis.index_of(addr)
            while k not in seen:
                if len(seen) >= CALLEE_BUDGET:
                    self.counts.out_of_budget += 1
                    return unknown
                if self._left <= 0:
                    self.counts.out_of_budget += 1
                    return None
                seen.add(k)
                self._left -= 1
                self.counts.instructions += 1
                insn = insns[k]
                if insn.flow is Flow.RET and k and insns[k - 1].end == insn.addr and stores_target(insns[k - 1]):
                    return unknown  # an indirect jump (RW-11)
                if insn.flow is Flow.RET or (insn.flow is Flow.HALT and insn.mnemonic != "int3"):
                    break  # back in the caller, or never again (a debugger may continue after int3)
                writes = self._writes(insn)
                if writes is None:
                    return unknown
                written |= writes
                if insn.flow is Flow.CALL:
                    if insn.target is None or insn.target in chain or len(chain) > MAX_DEPTH:
                        return unknown
                    work.append((insn.target, (*chain, insn.target)))
                elif insn.flow is Flow.JMP:
                    if insn.target is not None:
                        work.append((insn.target, chain))
                    elif insn.addr in self._tables:
                        work += [(t, chain) for t in self._tables[insn.addr]]
                    elif insn.mem is not None and insn.mem.base == "rip":
                        return unknown  # through the GOT: another module's code, now and later
                    else:
                        return _Summary(frozenset(), False, epoch=len(self._tables))
                    break
                elif insn.flow is Flow.JCC:
                    if insn.target is None:
                        return unknown
                    work.append((insn.target, chain))
                if k + 1 >= len(insns) or insns[k + 1].addr != insn.end:
                    return unknown  # runs into bytes that are not decoded
                k += 1
        return _Summary(frozenset(written), True)

    def _writes(self, insn: Insn) -> frozenset[str] | None:
        """The 64-bit registers `insn` may write, or None when that is not known. More than one
        source, as each has gaps: Capstone's register lists, the first register operand unless
        the instruction only reads it, and the walk's own model."""
        if insn.addr not in self._written:
            self._written[insn.addr] = self._decode(insn)
        return self._written[insn.addr]

    def _decode(self, insn: Insn) -> frozenset[str] | None:
        if insn.mnemonic in _UNMODELLED or insn.mnemonic.startswith(_UNMODELLED_PREFIXES):
            return None
        out = set(_UNREPORTED.get(insn.mnemonic, ()))
        if insn.flow is not Flow.CALL:  # a call's effects are its callee's
            out |= implicit_writes(insn)
        if insn.reg_ops and insn.mnemonic not in _READS_FIRST and insn.op_str.split(",", 1)[0].strip() == insn.reg_ops[0]:
            out.add(reg64(insn.reg_ops[0]))
        if self._md is None:
            self._md = make_decoder()
        found = list(self._md.disasm(self.image.read(insn.addr, insn.size), insn.addr, 1))
        if len(found) != 1 or found[0].size != insn.size:
            return None
        try:
            _, written = found[0].regs_access()
        except capstone.CsError:
            return None
        out |= {reg64(found[0].reg_name(r)) for r in written}
        return frozenset(r for r in out if r)
