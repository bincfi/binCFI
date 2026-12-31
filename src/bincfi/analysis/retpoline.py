# SPDX-License-Identifier: BSD-2-Clause
"""Callees that start by replacing or dropping their return address: the retpolines of Clang,
GCC and lld (docs/cases.md RW-11).

    call 1f; (speculation trap); 1: mov %REG, (%rsp); ret       a jump to %REG
    call 1f; (speculation trap); 1: lea 8(%rsp), %rsp; ret      a return to the caller's caller

Nothing returns to the address such a call pushes, so the call pushes nothing on the shadow
stack, and the first form's `ret` is checked as the indirect call it is (rewrite/retpoline.py).
Only the callee's two instructions matter. What is around them, the trap, its padding, the PLT0
that lld's entries share, is ordinary code.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable

from bincfi.analysis.registers import GPR
from bincfi.disasm import Disassembly, Insn


def _at_top(op: Insn, disp: int) -> bool:
    m = op.mem
    return m is not None and (m.base, m.index, m.segment, m.disp, m.size) == ("rsp", None, None, disp, 8)


def stores_target(op: Insn) -> bool:
    """`mov %REG, (%rsp)`: a `ret` right after it goes to %REG."""
    return (op.mnemonic == "mov" and _at_top(op, 0) and op.op_str.startswith("qword")  # a store, not a load
            and len(op.reg_ops) == 1 and op.reg_ops[0] in GPR - {"rsp"})


def _drops_return(op: Insn) -> bool:
    return op.mnemonic == "lea" and _at_top(op, 8) and op.reg_ops == ("rsp",)


def find_retpolines(
    dis: Disassembly, callees: Iterable[int], entered: Collection[int]
) -> tuple[frozenset[int], frozenset[int]]:
    """The `callees` of direct calls that never use their return address, and those of their
    `ret`s that go to a register's value. `entered`: where indirect transfers and other modules
    may enter the code. A `ret` with a way in that skips the store may be a return as well: its
    callee is left out."""
    out: set[int] = set()
    jumps: dict[int, int] = {}  # the `ret` -> its callee
    for callee in callees:
        op = dis.at(callee)
        ret = dis.next_insn(op) if op is not None else None
        if ret is None or ret.mnemonic != "ret" or ret.imms:
            continue
        if stores_target(op):
            jumps[ret.addr] = callee
        elif _drops_return(op):
            out.add(callee)
    if jumps:
        skipped = {i.target for i in dis.insns if i.target in jumps} | {ret for ret in jumps if ret in entered}
        jumps = {ret: callee for ret, callee in jumps.items() if ret not in skipped}
    return frozenset(out | set(jumps.values())), frozenset(jumps)
