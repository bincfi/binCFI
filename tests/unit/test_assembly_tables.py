# SPDX-License-Identifier: BSD-2-Clause
"""Dispatch shapes of hand-written assembly: more than one index, 1- and 2-byte entries, tables
of cases that are called (docs/cases.md JT-23); a base set far before the jump (JT-24)."""

from __future__ import annotations

import pytest
from tests.unit.test_targets import CASES, END, FUNC, REL_TABLE, cases, labels, sym

from bincfi.analysis import jumptables
from bincfi.analysis.module import analyze
from bincfi.analysis.targets import BranchKind, TargetClass
from bincfi.elf import ElfImage

NAMES = "    .text\n" + labels("case0", "case1", "case2", "case3", "site", "code")


def found(img: ElfImage) -> set[int]:
    """The targets of the tables of `site`, all of which must be allowed targets."""
    a = analyze(img)
    got = {t for jt in a.jump_tables if jt.site == sym(img, "site") for t in jt.targets}
    assert got <= a.targets.of_class(TargetClass.CC)
    return got


def compact(kind: str, load: str) -> str:
    """Entries of 1 or 2 bytes that count from the label `code`: `load` reads one into %eax, and
    `T` in it is the table counted from there."""
    return (
        NAMES + "f_switch:\n    lea code(%rip), %r15\n    " + load.replace("T", "(.Ltab - code)")
        + "\n    add %r15, %rax\nsite: jmp *%rax\ncode:\n" + CASES
        # The table is in .text: a difference of two sections is no constant.
        + f"    .p2align 4\n.Ltab: .{kind} case0-code, case1-code, case2-code, case3-code\n    .{kind} 0x7f, 0x7f\n"
    )


@pytest.mark.parametrize(
    "kind, load",
    [
        ("byte", "movzbl T(%r15,%rsi), %eax"),
        ("byte", "movsbq T(%r15,%rsi), %rax"),
        ("2byte", "movzwl T(%r15,%rsi,2), %eax"),
    ],
)
def test_compact_entries(assemble, kind, load):
    img = ElfImage.from_path(assemble(compact(kind, load)))
    assert cases(img) <= found(img)


def test_a_byte_that_is_an_index_is_no_entry(assemble):
    """`movzbl (%rdi),%eax` before a 4-byte table: the byte picks the entry, as before."""
    src = (
        NAMES + FUNC.format("f_switch") + "    movzbl (%rdi), %eax\n    lea .Ltab(%rip), %rdx\n    cmp $3, %al\n    ja .Ldef\n"
        "    movslq (%rdx,%rax,4), %rax\n    add %rdx, %rax\nsite: notrack jmp *%rax\n.Ldef: ret\ncode:\n"
        + CASES + END + REL_TABLE.format(".Ltab")
    )
    img = ElfImage.from_path(assemble(src))
    assert found(img) == cases(img)


def test_two_indices(assemble):
    """The table of a 2 x 2 choice: `lea (T,i,8)`, then `(…,j,4)`."""
    src = (
        NAMES + "f_switch:\n    lea .Ltab(%rip), %r9\n    lea (%r9,%rsi,8), %r10\n    movslq (%r10,%rdi,4), %rax\n"
        "    add %r9, %rax\nsite: jmp *%rax\ncode:\n" + CASES + REL_TABLE.format(".Ltab")
    )
    img = ElfImage.from_path(assemble(src))
    assert found(img) == cases(img)


CALLED = """
f_switch:
    push %rbx
    lea .Ltab(%rip), %r10
    movslq (%r10,%rsi,4), %rbx
    {0}
site: call *%rbx
    pop %rbx
    ret
code:
"""


def test_called_cases(assemble):
    """The cases return to the dispatch. The site stays an indirect call; only its targets are new."""
    img = ElfImage.from_path(assemble(NAMES + CALLED.format("add %r10, %rbx") + CASES + REL_TABLE.format(".Ltab")))
    assert found(img) == cases(img)
    assert analyze(img).branches[sym(img, "site")] is not BranchKind.JTAB


def test_ordinary_indirect_calls_are_not_searched(assemble):
    src = NAMES + CALLED.format("mov 8(%rdi), %rbx") + CASES + REL_TABLE.format(".Ltab")
    img = ElfImage.from_path(assemble(src))
    assert jumptables.computed_calls(analyze(img).dis) == []
    assert found(img) == set()


FILL = "    paddw %xmm0, %xmm1\n"

@pytest.mark.parametrize("distance, ok", [(40, True), (60, True), (140, True), (160, False)])
def test_base_set_far_before_the_jump(assemble, distance, ok):
    """The target is computed, then up to 150 instructions of the common work run."""
    src = NAMES + "f_switch:\n    lea .Ltab(%rip), %rdx\n    movslq (%rdx,%rsi,4), %rax\n" + FILL * distance
    src += "    add %rdx, %rax\nsite: jmp *%rax\ncode:\n" + CASES + REL_TABLE.format(".Ltab")
    img = ElfImage.from_path(assemble(src))
    assert found(img) == (cases(img) if ok else set())


def test_the_long_window_is_for_sums_only(assemble, monkeypatch):
    """A pointer loaded far back is an ordinary tail call: walked once."""
    windows = []
    resolve = jumptables.Walker.resolve
    monkeypatch.setattr(
        jumptables.Walker, "resolve",
        lambda self, jmp, window=jumptables.MAX_PATH: windows.append(window) or resolve(self, jmp, window),
    )
    src = NAMES + "f_switch:\n    mov (%rdi), %rax\n" + FILL * 60 + "site: jmp *%rax\ncode:\n" + CASES
    analyze(ElfImage.from_path(assemble(src)))
    assert set(windows) == {jumptables.MAX_PATH}


def test_nothing_is_taken_from_before_an_address_taken_label(assemble):
    """The walk ends where callers it cannot see may come in (JT-10), however plain the code
    before it looks. dav1d falls into such labels, and resolves none of its tables that way only."""
    src = (
        NAMES + "f_switch:\n    lea .Ltab(%rip), %rdx\n    lea code(%rip), %r11\n    mov %r11, (%rdi)\n"
        "code: movslq (%rdx,%rsi,4), %rax\n    add %rdx, %rax\nsite: jmp *%rax\n" + CASES + REL_TABLE.format(".Ltab")
    )
    assert found(ElfImage.from_path(assemble(src))) == set()


def test_callback_of_a_tail_caller_is_no_target(assemble):
    """glibc's twalk_r: one tail caller passes a known callback, the others are not seen
    (JT-10). The callback is a target because its address is taken, not because of the jump."""
    src = (
        NAMES + "    lea case0(%rip), %rsi\n    jmp code\n"
        + "    .globl f_user\n    .type f_user,@function\nf_user: lea code(%rip), %rax\n    mov %rax, (%rdi)\n    ret\ncode: nop\nsite: jmp *%rsi\n" + CASES
    )
    img = ElfImage.from_path(assemble(src))
    assert sym(img, "code") in analyze(img).targets.of_class(TargetClass.CK)
    assert found(img) == set()
