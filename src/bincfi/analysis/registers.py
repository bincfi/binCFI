# SPDX-License-Identifier: BSD-2-Clause
"""General-purpose registers by their 64-bit names, and what instructions write to them besides
their first operand. Shared by the backward walk (jumptables.py) and the callee effects
(clobbers.py)."""

from __future__ import annotations

from bincfi.disasm import Flow, Insn

CALLER_SAVED = frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"})
CALLEE_SAVED = frozenset({"rbx", "rbp", "r12", "r13", "r14", "r15"})

_ALIASES: dict[str, str] = {}
for _r in "abcd":
    for _n in (f"e{_r}x", f"{_r}x", f"{_r}l", f"{_r}h"):
        _ALIASES[_n] = f"r{_r}x"
for _r in ("si", "di", "bp", "sp"):
    for _n in (f"e{_r}", _r, f"{_r}l"):
        _ALIASES[_n] = f"r{_r}"
for _i in range(8, 16):
    for _s in ("d", "w", "b"):
        _ALIASES[f"r{_i}{_s}"] = f"r{_i}"


def reg64(name: str | None) -> str | None:
    return _ALIASES.get(name, name) if name else name


GPR = frozenset(
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)]
)

# The registers a string instruction writes besides memory (and %rcx under a rep prefix).
STRING_WRITES = {
    "movs": {"rsi", "rdi"},
    "cmps": {"rsi", "rdi"},
    "stos": {"rdi"},
    "scas": {"rdi"},
    "lods": {"rsi", "rax"},
}


def implicit_writes(insn: Insn) -> set[str]:
    m = insn.mnemonic
    if insn.flow is Flow.CALL:
        return set(CALLER_SAVED)
    if insn.flow is Flow.SYSCALL:
        return {"rax", "rcx", "r11"}
    if m in ("div", "idiv", "mul", "cqo", "cdq", "rdtsc", "rdtscp"):
        return {"rax", "rdx"} | ({"rcx"} if m == "rdtscp" else set())
    if m == "cpuid":
        return {"rax", "rbx", "rcx", "rdx"}
    if m[:4] in STRING_WRITES and m[4:] in ("b", "w", "d", "q") and not (m[:4] in ("movs", "cmps") and insn.reg_ops):
        # A string instruction (SSE's movsd/cmpsd have register operands) steps only its own
        # pointers, and %rcx under a rep prefix: `rep movsq` between a table's base and its
        # dispatch leaves the base in %rax (docs/cases.md JT-19).
        rep = any(p.startswith("rep") for p in insn.prefixes.split())
        return STRING_WRITES[m[:4]] | ({"rcx"} if rep else set())
    if m in ("xchg", "xadd", "cmpxchg"):
        return {reg64(r) for r in insn.reg_ops} | {"rax"}
    return set()
