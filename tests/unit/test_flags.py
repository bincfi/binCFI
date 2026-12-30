# SPDX-License-Identifier: BSD-2-Clause
"""Which modules read flags from across a call or a return (docs/cases.md RW-10)."""

from __future__ import annotations

import pytest
from tests.unit.test_targets import CASES, END, FUNC, REL_TABLE, labels, sym

from bincfi.analysis.flags import _CONDITIONS, _READS, _WRITES, ALL
from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage

NAMES = "    .text\n" + labels("reads", "helper")


def function(name: str, body: str) -> str:
    return FUNC.format(name) + body + "\n    ret\n" + END


def verdict(img: ElfImage) -> bool:
    found = analyze(img).flags_read
    assert found is None or found[1] == sym(img, "reads")
    return found is not None


HELPER = function("helper", "    cmp $7, %edi")
SWITCH = function("f", """    cmp $3, %edi
    ja .Lout
    lea .Ltab(%rip), %rdx
    movslq (%rdx,%rdi,4), %rbx
    add %rdx, %rbx
{0}
    jmp *%rbx
.Lout:""")
READING_CASE = labels("case0", "case1", "case2", "case3") + CASES.replace("case0: ", "case0:\nreads: setc %cl\n    ") + REL_TABLE.format(".Ltab")


@pytest.mark.parametrize(
    "src",
    [
        # a helper answers in ZF; other instructions and jumps in between
        function("f", "    call helper\n    mov %eax, %ecx\n    jmp 1f\n2:  nop\n1:  lea 8(%rsi), %rsi\nreads: jne 2b"),
        # the flags of a compare from before a call, by its return
        function("f", "    cmp %rax, %rbx\n    call *%rbp\nreads: jge 1f\n    nop\n1:"),
        # x265: an argument in the carry flag, read on one path only
        function("f", "    stc\n    call g") + function("g", "    vmovdqu (%rdi), %ymm0\n    jrcxz 1f\n    ret\n1:\nreads: jc 1f\n1:"),
        # partly set again: inc leaves CF, a shift by %cl may leave all of them
        function("f", "    call helper\n    inc %eax\nreads: adc %rax, %rbx"),
        function("f", "    call helper\n    shl %cl, %eax\nreads: sete %al"),
        function("f", "    call helper\n    shl $32, %eax\nreads: cmovz %eax, %ecx"),  # a count of 0
        function("f", "    call helper\n    bt $1, %eax\nreads: jz 1f\n1:"),
        function("f", "    call helper\n    repz cmpsb\nreads: jz 1f\n1:"),  # %rcx may be 0
        # a case, after a return and its switch's jump
        SWITCH.format("    call helper") + READING_CASE,
        # the same cases, by a jump whose table the walk does not find (docs/cases.md JT-10)
        SWITCH.format("    test %edi, %edi") + READING_CASE
        + function("g", "    lea .Ltab(%rip), %rdx\n    lea .Lin(%rip), %rcx\n    mov %rcx, (%rdi)\n.Lin:\n    movslq (%rdx,%rsi,4), %rbx\n"
                        "    add %rdx, %rbx\n    call helper\n    sub $8, %rsp\n    .cfi_adjust_cfa_offset 8\n    call helper\n    jmp *%rbx"),
        # through a pointer: a function whose address is taken reads them at its entry
        function("f", "    lea g(%rip), %rax\n    mov %rax, (%rdi)").replace("g(", "gg(") + "gg:\nreads: setc %al\n    ret\n",
    ],
)
def test_readers(assemble, src):
    assert verdict(ElfImage.from_path(assemble(NAMES + src + HELPER)))


@pytest.mark.parametrize(
    "src",
    [
        # compiled code: set, then read, on both sides of a call
        function("f", "    test %edi, %edi\n    je 1f\n    call helper\n    test %eax, %eax\nreads: jne 1f\n1:"),
        function("f", "    call helper\n    shr $32, %rax\nreads: jne 1f\n1:"),
        function("f", "    call helper\n    fucomip %st(1), %st\nreads: ja 1f\n1:"),
        # jrcxz reads no flag
        function("f", "    call helper\nreads: jrcxz 1f\n1:"),
        # a jump table's case may read the flags its jump kept
        function("f", "    cmp $3, %edi\n    ja .Lout\n    lea .Ltab(%rip), %rdx\n    movslq (%rdx,%rdi,4), %rax\n"
                      "    add %rdx, %rax\n    jmp *%rax\n.Lout:")
        + labels("case0", "case1", "case2", "case3") + CASES.replace("case0: ", "case0:\nreads: setc %cl\n    ") + REL_TABLE.format(".Ltab"),
        # a tail call by a pointer: to a function, not to the switch's case, which reads what its jump kept
        SWITCH.format("    test %edi, %edi") + READING_CASE + function("g", "    mov 8(%rdi), %rbx\n    call helper\n    jmp *%rbx"),
        # after a call that never returns: another block. A function that ends with the call shows it.
        function("f", "    test %edi, %edi\n    je 1f\n    call never\nreads: jne 2f\n1:  nop\n2:")
        + FUNC.format("g") + "    call never\n" + END + "    .hidden never\n    .globl never\nnever: hlt\n",
    ],
)
def test_no_reader(assemble, src):
    assert not verdict(ElfImage.from_path(assemble(NAMES + src + HELPER)))


def test_every_condition_reads_what_the_processor_does():
    """SETcc for all 64 combinations of the flags, against the table: a flag that changes the
    result must be listed, or a reader would be missed."""
    formula = {
        "o": lambda f: f["O"], "b": lambda f: f["C"], "e": lambda f: f["Z"], "be": lambda f: f["C"] | f["Z"],
        "s": lambda f: f["S"], "p": lambda f: f["P"], "l": lambda f: f["S"] ^ f["O"],
        "le": lambda f: f["Z"] | (f["S"] ^ f["O"]),
    }
    opposite = {"no": "o", "ae": "b", "ne": "e", "a": "be", "ns": "s", "np": "p", "ge": "l", "g": "le"}
    order = sorted(ALL)
    for cc, listed in _CONDITIONS.items():
        value = formula[opposite.get(cc, cc)]
        needed = set()
        for bits in range(64):
            flags = {name: bits >> k & 1 for k, name in enumerate(order)}
            needed |= {n for n in order if value(flags) != value({**flags, n: 1 - flags[n]})}
        assert needed == set(listed), cc
    assert all(v <= ALL for v in (*_READS.values(), *_WRITES.values()))
