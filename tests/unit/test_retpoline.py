# SPDX-License-Identifier: BSD-2-Clause
"""RW-11: retpolines become ordinary checked transfers, whatever their speculation trap looks like."""

import pytest
from tests.unit.test_clobbers import dispatch, func, resolved
from tests.unit.test_rewrite_shapes import check_same, check_violation

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import BranchKind, TargetClass
from bincfi.disasm import Flow
from bincfi.disasm.insn import decode, make_decoder
from bincfi.elf import ElfImage
from bincfi.rewrite import ehframe
from bincfi.rewrite.sites import RewrittenModule

KINDS = ["exec", "static-pie"]
PROGRAM = """
    .globl _start
_start:
    lea target(%rip), %r11
    call thunk
    call tail
    EXIT 0
tail:
    jmp thunk
target:
    lea target(%rip), %rcx
    cmp %rcx, %r11
    jne fail
    jmp return_thunk
fail:
    EXIT 1
thunk:
    .cfi_startproc
    call 2f
1:  pause
    lfence
    jmp 1b
    .p2align 4
2:  mov %r11,(%rsp)
    ret
    .cfi_endproc
return_thunk:
    .cfi_startproc
    call 2f
1:  pause
    lfence
    jmp 1b
2:  lea 8(%rsp),%rsp
    ret
    .cfi_endproc
"""
TRAP = "pause\n    lfence\n    jmp 1b"


@pytest.mark.parametrize("trap", [TRAP, "pause\n    jmp 1b", "int3", "ud2"])
@pytest.mark.parametrize("reg", ["rax", "r11", "r12"])
@pytest.mark.parametrize("kind", KINDS)
def test_checked_transfers(assemble, tmp_path, kind, reg, trap):
    r = check_same(assemble, tmp_path, PROGRAM.replace("%r11", "%" + reg).replace(TRAP, trap), kind)
    a, module = r.analysis, RewrittenModule.from_path(r.output)
    assert len(a.retpolines) == 2 and not r.fdes_skipped
    # Only the two ordinary calls have return addresses: no trap is a target of returns.
    assert a.targets.count(TargetClass.RA) == 2
    fdes = ehframe.parse_eh_frame(module.image.read, (s := module.image.section(".bincfi.eh_frame")).addr, s.end)

    def translated(insn):
        start = r.translation[insn.addr]
        return decode(make_decoder(), module.image.read(start, 48), start)

    def cfa_offsets(at):
        fde = next(f for f in fdes if f.start <= at < f.end)
        return {start: state[0][2] for start, state in ehframe.rows(fde.cie, fde.start, fde.program)}

    for call in (i for i in a.dis if i.flow is Flow.CALL and i.target in a.retpolines):
        lea, jmp = translated(call)[:2]
        assert (lea.mnemonic, lea.mem.disp, jmp.mnemonic, jmp.target) == ("lea", -8, "jmp", r.translation[call.target])
        assert cfa_offsets(lea.addr)[jmp.addr] == 16
    jumps = [i for i in a.dis if i.flow is Flow.RET and a.branches[i.addr] is BranchKind.IC]
    assert len(jumps) == 1
    code = translated(jumps[0])[:4]
    assert [i.mnemonic for i in code] == ["call", "nop", "lea", "jmp"]
    assert code[0].target == module.routine_entry("icall") and (code[3].mem.base, code[3].mem.disp) == ("rsp", -8)
    assert cfa_offsets(code[0].addr)[code[3].addr] == 0  # the target is popped: %rsp is the caller's frame
    assert module.site(jumps[0].addr).kind is BranchKind.IC


@pytest.mark.parametrize("kind", KINDS)
def test_bad_target_is_refused(assemble, tmp_path, kind):
    """The address of an instruction that is no target, computed where the analysis does not see it."""
    body = PROGRAM.replace("lea target(%rip), %r11", "lea inside(%rip), %r11\n    dec %r11", 1)
    body = body.replace("fail:\n    EXIT 1", "fail:\n    EXIT 1\n    nop\ninside:\n    nop\n    ret")
    body = body.replace("    call tail\n", "").replace("cmp %rcx, %r11\n    jne fail", "")
    check_violation(assemble, tmp_path, body, kind, "icall")


@pytest.mark.parametrize("kind", KINDS)
def test_return_thunk_keeps_strict_returns(assemble, tmp_path, kind):
    """A return address overwritten with another call's: a target of returns, but not this one's."""
    body = PROGRAM.replace("    call tail\n    EXIT 0", "    call smash\n    EXIT 1\nother:\n    call tail\nafter:\n    EXIT 0\n"
                           "smash:\n    lea other(%rip), %rcx\n    add $5, %rcx\n    mov %rcx, (%rsp)\n    jmp return_thunk")
    check_violation(assemble, tmp_path, body, kind, "ret (return address changed; shadow stack)")


CALLEE = """
    .globl _start
_start:
    {before}
    call core
trap:
    int3
core:
    {op}
last:
    ret
"""


@pytest.mark.parametrize("before,op", [
    ("je last", "mov %rax,(%rsp)"),  # a way to the `ret` that skips the store
    ("lea last(%rip),%rsi", "mov %rax,(%rsp)"),
    ("", "mov %rax,8(%rsp)"),
    ("", "mov (%rsp),%rax"),
    ("", "mov %rsp,(%rsp)"),
    ("", "mov %eax,(%rsp)"),
    ("", "mov %rax,%fs:(%rsp)"),
    ("", "mov %rax,(%rsp,%rcx)"),
    ("", "lea 16(%rsp),%rsp"),
    ("", "lea 8(%rsp),%rbp"),
    ("", "mov %rax,(%rsp); nop"),
    ("", "mov %rax,(%rsp); ret $8"),
])
def test_other_callees_keep_the_return_check(assemble, before, op):
    a = analyze(ElfImage.from_path(assemble(CALLEE.format(before=before, op=op), kind="exec")))
    assert not a.retpolines and BranchKind.IC not in a.branches.values()
    trap = next(i for i in a.dis if i.mnemonic == "int3")
    assert a.targets.classes[trap.addr] & TargetClass.RA


@pytest.mark.parametrize("op,jump", [
    ("{disp32} mov %rbx,0(%rsp)", True), ("mov %rbx,(%rsp); rep", True), ("lea 8(%rsp),%rsp", False),
])
def test_encodings_and_shared_callees(assemble, op, jump):
    """Several calls of one callee, as in lld's PLT."""
    a = analyze(ElfImage.from_path(assemble(CALLEE.format(before="call core", op=op).replace("last:\n", ""), kind="exec")))
    assert len(a.retpolines) == 1 and (BranchKind.IC in a.branches.values()) == jump
    assert not a.targets.count(TargetClass.RA)


def test_a_call_through_a_thunk_may_write_registers(assemble):
    """JT-21 follows a callee to its `ret`; this one goes to another function."""
    thunk = f"thunk:\n    call 2f\n1:  {TRAP}\n2:  mov %r11, (%rsp)\n    ret\n"
    assert resolved(ElfImage.from_path(assemble(dispatch(func("helper", "    call other")) + func("other", "    nop"))))
    assert not resolved(ElfImage.from_path(assemble(dispatch(func("helper", "    call thunk")) + thunk)))
