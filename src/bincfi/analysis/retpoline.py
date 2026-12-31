# SPDX-License-Identifier: BSD-2-Clause
"""Callees that start by replacing or dropping their return address: the retpolines of Clang,
GCC and lld (docs/cases.md RW-11).

    call 1f; (speculation trap); 1: mov %REG, (%rsp); ret       a jump to %REG
    call 1f; (speculation trap); 1: lea 8(%rsp), %rsp; ret      a return to the caller's caller

Nothing returns to the address such a call pushes, so the call pushes nothing on the shadow
stack, and the first form is checked as the indirect call it is (rewrite/retpoline.py).
Only the callee's two instructions matter. What is around them, the trap, its padding, the PLT0
that lld's entries share, is ordinary code.
"""

from __future__ import annotations

from collections.abc import Iterable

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


def find_retpolines(dis: Disassembly, callees: Iterable[int]) -> frozenset[int]:
    """The `callees` of direct calls that never use their return address. Whatever else may enter
    at the `ret` does not matter: there it is translated as a return, apart from the jump."""
    out = set()
    for callee in callees:
        op = dis.at(callee)
        ret = dis.next_insn(op) if op is not None and (stores_target(op) or _drops_return(op)) else None
        if ret is not None and ret.mnemonic == "ret" and not ret.imms:
            out.add(callee)
    return frozenset(out)
