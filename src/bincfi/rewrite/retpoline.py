# SPDX-License-Identifier: BSD-2-Clause
"""Translated code of retpolines (analysis/retpoline.py finds them; docs/cases.md RW-11).

They become ordinary checked transfers. The speculation trap is never reached: the rewritten
code does not keep a retpoline's protection against branch target injection (Spectre v2).
"""

from __future__ import annotations

from bincfi.disasm import Insn


def call(insn: Insn, target: str, frames) -> list[str]:
    """A call whose callee never reads the return address: its slot, and a jump. The shadow
    stack gets no entry, as nothing returns here."""
    a = insn.addr
    return ["\tlea -8(%rsp), %rsp", *frames.save(a), *frames.move(a, 8), f"\tjmp {target}", *frames.restore(a)]


def jump(insn: Insn, lookup: list[str], frames) -> list[str]:
    """The `ret` of `mov %REG, (%rsp); ret`, after the store. The target is where an indirect call
    pushes it, so the rest of an indirect call follows: `lookup` puts its translation there, for
    the jump. The `ret`'s own label comes after it, with an ordinary return."""
    a = insn.addr
    return [*lookup, "\tlea 8(%rsp), %rsp", *frames.save(a), *frames.move(a, -8), "\tjmp *-8(%rsp)", *frames.restore(a)]
