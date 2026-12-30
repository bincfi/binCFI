# SPDX-License-Identifier: BSD-2-Clause
"""Whether a module's code reads flags that were set on the other side of a call or a return
(docs/cases.md RW-10).

The ABI says nothing is in the flags at a call or a return, and compilers rely on nothing. Assembly
does: a helper that answers in ZF (x264), a `cmp` before a call whose `jge` comes after it (dav1d).
In a module with such code, calls and returns must keep the flags, which costs time in each of
them (runtime/lookup.s).

No call, return or callee has to be named, only the reader. Whatever sent the flags, they reach
an instruction that reads them from one of two places without being set again in between: the
instruction after a call, or a function's entry. So one walk forward from each of those decides
for the whole module. It ends where the flags are set, and at the next call or return, whose
other side starts a walk of its own. It goes on through jumps, indirect ones too (`call compare; jmp
*%rbx` to a case that starts with `jne`): rewritten jumps keep the flags themselves, but not
flags that the call or return before them lost. What the walk does not know, it takes for no
write: a module too many keeps the flags, never one too few.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Set
from types import MappingProxyType

from bincfi.analysis.noreturn import callee_key
from bincfi.analysis.registers import GPR
from bincfi.disasm import Disassembly, Flow, Insn

ALL = frozenset("CPAZSO")
_CONDITIONS = {
    "o": "O", "no": "O", "b": "C", "ae": "C", "e": "Z", "ne": "Z", "be": "CZ", "a": "CZ", "s": "S", "ns": "S",
    "p": "P", "np": "P", "l": "SO", "ge": "SO", "le": "ZSO", "g": "ZSO",
}
_READS = {
    **{f"{kind}{cc}": frozenset(flags) for kind in ("j", "set", "cmov") for cc, flags in _CONDITIONS.items()},
    **{f"fcmov{cc}": frozenset("CPZ") for cc in ("b", "nb", "e", "ne", "be", "nbe", "u", "nu")},
    **dict.fromkeys(("adc", "sbb", "rcl", "rcr", "cmc", "adcx"), frozenset("C")),
    "adox": frozenset("O"),
    "loope": frozenset("Z"),
    "loopne": frozenset("Z"),
    "lahf": frozenset("CPAZS"),
    **dict.fromkeys(("pushf", "pushfd", "pushfq"), ALL),
}
_WRITES = {
    **dict.fromkeys(
        ("add", "sub", "cmp", "test", "and", "or", "xor", "neg", "adc", "sbb", "cmpxchg", "xadd", "mul", "imul",
         "popcnt", "ptest", "vptest", "vtestps", "vtestpd", "comiss", "comisd", "ucomiss", "ucomisd", "vcomiss",
         "vcomisd", "vucomiss", "vucomisd", "pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm", "vpcmpistri",
         "vpcmpistrm", "vpcmpestri", "vpcmpestrm", "kortestb", "kortestw", "kortestd", "kortestq", "ktestb",
         "ktestw", "ktestd", "ktestq", "popf", "popfd", "popfq", "rdrand", "rdseed"), ALL),
    **dict.fromkeys(("inc", "dec"), ALL - {"C"}),
    **dict.fromkeys(("andn", "blsr", "blsi", "blsmsk", "bextr", "bzhi"), frozenset("CZSO")),
    **dict.fromkeys(("bt", "bts", "btr", "btc", "stc", "clc", "cmc", "adcx"), frozenset("C")),
    **dict.fromkeys(("tzcnt", "lzcnt"), frozenset("CZ")),
    **dict.fromkeys(("fcomi", "fcompi", "fcomip", "fucomi", "fucompi", "fucomip"), frozenset("CPZ")),
    **dict.fromkeys(("bsf", "bsr", "cmpxchg8b", "cmpxchg16b"), frozenset("Z")),
    "adox": frozenset("O"),
    "sahf": ALL - {"O"},
}
_SHIFTS = frozenset({"shl", "sal", "shr", "sar"})
_COMPARES = ("cmps", "scas")  # string instructions; with a rep prefix they may not run at all
_ENDS = (Flow.CALL, Flow.RET, Flow.HALT)


def _bits(flags: Iterable[str]) -> int:
    return sum(1 << "CPAZSO".index(f) for f in flags)


# The walk visits a good part of the module, so it works on sets of flags as numbers.
_ALL = _bits(ALL)
_READ_BITS = {m: _bits(flags) for m, flags in _READS.items()}
_WRITTEN_BITS = {m: _bits(flags) for m, flags in _WRITES.items()}


def _written(insn: Insn) -> int:
    """The flags an instruction outside `_WRITES` sets for certain."""
    m = insn.mnemonic
    if m in _SHIFTS:  # by a constant; a count in %cl may be 0
        if "cl" in insn.reg_ops[-1:]:
            return 0
        wide = insn.mem.size == 8 if insn.mem is not None else insn.reg_ops[0] in GPR
        return _ALL if (insn.imms[-1:] or (1,))[0] & (0x3F if wide else 0x1F) else 0
    if m[:4] in _COMPARES and m[4:] in ("b", "w", "d", "q") and not insn.reg_ops and not insn.prefixes:
        return _ALL
    return 0


def flags_read_across(
    dis: Disassembly, reachable: Set[int], entries: Iterable[int], noreturn: Set[int] = frozenset(),
    jumps: Mapping[int, Iterable[int]] = MappingProxyType({}), anywhere: Iterable[int] = (),
) -> tuple[int, int] | None:
    """(where the flags come in, the instruction that reads them) for the first place where the
    module reads flags from before a function's entry (`entries`) or a call's return; None if
    there is none. `noreturn`: callees nothing follows (noreturn.noreturn_callees).
    `jumps`: where indirect jumps go, besides `entries` and returns; one that is not listed may go
    to any of `anywhere`."""
    at = dis.at
    after_calls = (
        i.end for i in dis.insns
        if i.flow is Flow.CALL and i.addr in reachable and callee_key(i) not in noreturn
    )
    done: dict[int, int] = {}  # walked from here with these flags
    spread = 0  # `anywhere` was walked with these flags
    for start in (*sorted(entries), *after_calls):
        work = [(start, _ALL)]
        while work:
            addr, live = work.pop()
            while (insn := at(addr)) is not None:
                walked = done.get(addr, 0)
                if not live & ~walked:
                    break
                done[addr] = walked | live
                m, flow = insn.mnemonic, insn.flow
                if live & _READ_BITS.get(m, 0):
                    return start, addr
                written = _WRITTEN_BITS.get(m)
                live &= ~(_written(insn) if written is None else written)
                if not live or flow in _ENDS:
                    break
                if flow is Flow.JMP and insn.indirect:
                    goes = jumps.get(addr)
                    if goes is None:
                        goes, spread = (anywhere if live & ~spread else ()), spread | live
                    work += [(t, live) for t in goes]
                    break
                if flow is Flow.JMP:
                    addr = insn.target
                    continue
                if insn.target is not None:
                    work.append((insn.target, live))
                addr = insn.end
    return None
