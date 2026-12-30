# SPDX-License-Identifier: BSD-2-Clause
"""Jump-table bases kept in caller-saved registers across direct calls (docs/cases.md JT-21)."""

from __future__ import annotations

import pytest
from tests.unit.test_targets import CASES, END, FUNC, REL_TABLE, cases, labels, sym

from bincfi.analysis import clobbers
from bincfi.analysis.clobbers import CalleeEffects, Effect
from bincfi.analysis.module import analyze
from bincfi.analysis.registers import CALLER_SAVED, reg64
from bincfi.analysis.targets import BranchKind, TargetClass
from bincfi.disasm import disassemble
from bincfi.elf import ElfImage

NAMES = labels("case0", "case1", "case2", "case3", "helper", "site")


def dispatch(helper: str, call: str = "call helper", more: str = "") -> str:
    """A switch whose base is in %r9 across a call, as GCC's -fipa-ra keeps it: libXi 1.8.1."""
    return (
        "    .text\n" + NAMES + FUNC.format("f_switch") + f"""
    lea .Ltab(%rip), %r9
    {call}
    test %eax, %eax
    js .Ldef
    movzwl (%rdi), %eax
    cmp $3, %eax
    ja .Ldef
    movslq (%r9,%rax,4), %rax
    add %r9, %rax
site: notrack jmp *%rax
.Ldef: xor %eax, %eax
    ret
""" + CASES + END + REL_TABLE.format(".Ltab") + helper + more
    )


def func(name: str, body: str) -> str:
    """A local function (hidden: calls to it bind here)."""
    return f"    .hidden {name}\n    .type {name},@function\n{name}:\n    .cfi_startproc\n{body}\n    ret\n    .cfi_endproc\n"


def resolved(img: ElfImage) -> bool:
    a = analyze(img)
    site = sym(img, "site")
    found = {t for jt in a.jump_tables if jt.site == site for t in jt.targets}
    assert found in (set(), cases(img))
    if found:
        assert cases(img) <= a.targets.of_class(TargetClass.CC)
    else:
        assert a.branches[site] is not BranchKind.JTAB
    return bool(found)


INNER = """
    .section .rodata
    .p2align 2
.Linner: .long .Li0-.Linner, .Li1-.Linner
    .text
"""
SWITCH = """
    mov (%rsi), %ecx
    cmp $1, %ecx
    ja .Li1
    lea .Linner(%rip), %rdx
    movslq (%rdx,%rcx,4), %rcx
    add %rdx, %rcx
    notrack jmp *%rcx
.Li0: {0}
    xor %eax, %eax
    ret
.Li1: mov $1, %eax"""


@pytest.mark.parametrize(
    "helper, found",
    [
        (func("helper", "    mov (%rdi), %eax\n    mov %r9, %rcx\n    cmp %r9, (%r9)"), True),  # read, never written
        (func("helper", "    xor %eax, %eax\n    test %edi, %edi\n    je .Lx\n    mov $1, %eax\n.Lx:"), True),
        (func("helper", "    mov %rdi, %r9"), False),
        (func("helper", "    test %edi, %edi\n    je .Lx\n    mov $1, %r9d\n.Lx:"), False),  # on one path
        (func("helper", "    sete %r9b"), False),  # a part of the register
        (func("helper", "    mov %ax, %r9w"), False),
        (func("helper", "    xchg %r9, %rcx"), False),
        (func("helper", "    push %r9\n    pop %r9"), False),  # saved and restored: not worth telling apart
        (func("helper", "    mulx %rdi, %rcx, %r9"), False),
        (func("helper", "    mulx %rdi, %r9, %rcx"), False),
        (func("helper", "    rdsspq %r9"), False),  # Capstone reports no write
        (func("helper", "    vmovd %xmm0, %r9d"), False),
        (func("helper", "    call other") + func("other", "    mov $1, %eax"), True),
        (func("helper", "    call other") + func("other", "    mov $1, %r9d"), False),
        (func("helper", "    jmp other") + func("other", "    mov $1, %eax"), True),  # a tail call
        (func("helper", "    jmp other") + func("other", "    mov $1, %r9d"), False),
        (func("helper", SWITCH.format("nop")) + INNER, True),  # libXi's helper has a switch of its own
        (func("helper", SWITCH.format("mov $1, %r9d")) + INNER, False),  # one case writes it
        (func("helper", SWITCH.format("nop").replace("cmp $1, %ecx\n    ja .Li1", "")) + INNER, False),  # cases not all known
        (func("helper", "    call *%rsi"), False),
        (func("helper", "    call *(%rsi)"), False),
        (func("helper", "    call other@PLT") + func("other", "    nop"), True),  # bound here by the linker
        (func("helper", "    call external@PLT"), False),
        (func("helper", "    jmp *external@GOTPCREL(%rip)"), False),
        (func("helper", "    mov $1, %eax\n    jmp *%rcx"), False),
        (func("helper", "    dec %edi\n    je .Lx\n    call helper\n.Lx:"), False),  # recursion
        (func("helper", "    call other") + func("other", "    call helper"), False),
        (func("helper", "    nop\n" * 200), True),
        (func("helper", "    nop\n" * (clobbers.CALLEE_BUDGET + 1)), False),
        # assembly without unwind information: the paths, all of which end in ret, are the evidence
        ("helper:\n    mov $1, %eax\n    test %edi, %edi\n    je .Lx\n    ret\n.Lx: xor %eax, %eax\n    ret\n", True),
        ("helper:\n    mov $1, %eax\n    test %edi, %edi\n    je .Lx\n    ret\n.Lx: xor %r9d, %r9d\n    ret\n", False),
        ("helper:\n    mov $1, %eax\n    int3\n    ret\n", False),
    ],
)
def test_base_kept_across_a_call(assemble, helper, found):
    assert resolved(ElfImage.from_path(assemble(dispatch(helper)))) is found


def test_calls_followed_to_a_fixed_depth(assemble):
    """MAX_DEPTH calls inside the callee, one inside the other, are followed; not one more."""

    def chain(n: int) -> str:
        fs = [func("helper", "    call l1" if n else "    nop")]
        fs += [func(f"l{i}", f"    call l{i + 1}" if i < n else "    xor %eax, %eax") for i in range(1, n + 1)]
        return "".join(fs)

    assert resolved(ElfImage.from_path(assemble(dispatch(chain(clobbers.MAX_DEPTH)))))
    assert not resolved(ElfImage.from_path(assemble(dispatch(chain(clobbers.MAX_DEPTH + 1)))))


def test_indirect_and_external_calls_still_end_the_walk(assemble):
    ok = func("helper", "    nop")
    assert resolved(ElfImage.from_path(assemble(dispatch(ok))))
    for call in ("call *%rsi", "call external@PLT", "call *external@GOTPCREL(%rip)"):
        assert not resolved(ElfImage.from_path(assemble(dispatch(ok, call)))), call


def test_bound_checked_before_the_call(assemble):
    """The index, too, survives the call, with the bound checked on it before."""
    src = (
        "    .text\n" + NAMES + FUNC.format("f_switch") + """
    lea .Ltab(%rip), %r9
    mov %esi, %r8d
    cmp $3, %esi
    ja .Ldef
    call helper
    movslq (%r9,%r8,4), %rax
    add %r9, %rax
site: notrack jmp *%rax
.Ldef: xor %eax, %eax
    ret
""" + CASES + END + REL_TABLE.format(".Ltab") + func("helper", "{0}")
    )
    for body, bound in (("    xor %eax, %eax", 4), ("    xor %r8d, %r8d", None)):
        img = ElfImage.from_path(assemble(src.format(body)))
        (jt,) = [jt for jt in analyze(img).jump_tables if jt.site == sym(img, "site")]
        assert jt.form.bound == bound


def test_callee_table_found_in_a_later_pass(assemble):
    """The callee's second switch is reached only through its first, in code without unwind
    information: its table is known one pass after the dispatch was first tried."""
    helper = """
helper:
    mov (%rsi), %ecx
    cmp $1, %ecx
    ja .Li1
    lea .Linner(%rip), %rdx
    movslq (%rdx,%rcx,4), %rcx
    add %rdx, %rcx
    notrack jmp *%rcx
.Li1: ret
    .byte 0x0f, 0x1f, 0x00
.Li0:
    mov 8(%rsi), %ecx
    cmp $1, %ecx
    ja .Li1
    lea .Lsecond(%rip), %rdx
    movslq (%rdx,%rcx,4), %rcx
    add %rdx, %rcx
    notrack jmp *%rcx
    .byte 0x0f, 0x1f, 0x00
.Ls0: mov $3, %eax
    ret
.Ls1: mov $4, %eax
    ret
"""
    second = "    .section .rodata\n.Lsecond: .long .Ls0-.Lsecond, .Ls1-.Lsecond\n    .text\n"
    assert resolved(ElfImage.from_path(assemble(dispatch(helper + INNER + second))))


FAR = "    paddw %xmm0, %xmm1\n" * 60  # past the walk's window


@pytest.mark.parametrize(
    "code",
    [  # ordinary pointers: returned by the callee, loaded, kept across the call, from an object it returned
        "    call helper\n    jmp *%rax",
        "    call helper\n" + FAR + "    jmp *%rax",
        "    call helper\n    mov 8(%rax), %rax\n    jmp *%rax",
        "    call helper\n    jmp *0x18(%rax)",
        "    mov 8(%rdi), %r8\n    call helper\n    jmp *%r8",
        "    mov %rsi, %r8\n    call helper\n" + FAR + "    jmp *%r8",
        "    lea 8(%rdi), %r8\n    call helper\n    jmp *%r8",
    ],
)
def test_ordinary_pointers_ask_nothing(assemble, code):
    """No callee is read before something shows that the target is computed."""
    src = "    .text\n" + labels("helper") + FUNC.format("f") + code + "\n" + END + func("helper", "    mov (%rdi), %rax")
    a = analyze(ElfImage.from_path(assemble(src)))
    assert (a.counts.queries, a.counts.callees) == (0, 0)


@pytest.mark.parametrize(
    "target",
    [
        "    movslq (%r9,%rax,4), %r8\n    add %r9, %r8\n    call helper\n    jmp .Lgo\n.Lgo:",  # dav1d: made before the call
        "    movslq (%r9,%rax,4), %rcx\n    add %r9, %rcx\n    mov %rcx, %r8\n    call helper\n    call helper",
        "    call helper\n    movslq (%r9,%rax,4), %r8\n    add %r9, %r8",
    ],
)
def test_a_target_computed_before_the_call(assemble, target):
    src = (
        "    .text\n" + NAMES + FUNC.format("f_switch") + "    movzwl (%rdi), %eax\n    lea .Ltab(%rip), %r9\n    cmp $3, %eax\n    ja .Ldef\n"
        + target + "\nsite: notrack jmp *%r8\n.Ldef: ret\n" + CASES + END + REL_TABLE.format(".Ltab") + func("helper", "    xor %esi, %esi")
    )
    assert resolved(ElfImage.from_path(assemble(src)))


def test_budget_of_one_dispatch(assemble, monkeypatch):
    """A dispatch whose walk crosses many calls stops reading callees at its own budget, and
    the answers it did not get are not kept."""
    src = dispatch(func("helper", "    nop\n" * 20), "call helper\n    call other") + func("other", "    nop\n" * 20)
    img = ElfImage.from_path(assemble(src))
    assert resolved(img)
    monkeypatch.setattr(clobbers, "SITE_BUDGET", 30)
    assert not resolved(img)
    dis = disassemble(img, frozenset({sym(img, "helper"), sym(img, "other")}), frozenset())
    calls = CalleeEffects(img, dis)
    calls.begin_site()
    answers = [calls.preserved_by_callee(sym(img, f), "r9") for f in ("helper", "other")]
    assert answers == [Effect.PRESERVED, Effect.UNKNOWN]
    calls.begin_site()
    assert calls.preserved_by_callee(sym(img, "other"), "r9") is Effect.PRESERVED
    assert calls.counts.cached == 0
    assert calls.preserved_by_callee(sym(img, "other"), "r8") is Effect.PRESERVED
    assert calls.counts.cached == 1


# What each instruction writes, from the architecture manuals: destinations in every operand
# position, parts of registers, implicit registers. %r9 stands for "an explicit destination".
WRITES = {
    "mulx %rdx, %r8, %r9": "r8 r9",
    "cmpxchg16b (%rdi)": "rax rdx",
    "cmpxchg8b (%rdi)": "rax rdx",
    "cmpxchg %r8, (%rdi)": "rax",
    "cmpxchg %r8, %r9": "rax r9",
    "xadd %r8, %r9": "r8 r9",
    "xadd %r8, (%rdi)": "r8",
    "xchg %r8, %r9": "r8 r9",
    "xchg %r8, (%rdi)": "r8",
    "xgetbv": "rax rdx",
    "cpuid": "rax rcx rdx rbx",
    "rdtsc": "rax rdx",
    "rdtscp": "rax rcx rdx",
    "rdpmc": "rax rdx",
    "rdpkru": "rax rdx",
    "mul %rcx": "rax rdx",
    "imul %rcx": "rax rdx",
    "imul %rcx, %r9": "r9",
    "div %rcx": "rax rdx",
    "idiv %rcx": "rax rdx",
    "cwtd": "rdx",
    "cltd": "rdx",
    "cqto": "rdx",
    "cwtl": "rax",
    "cltq": "rax",
    "cbtw": "rax",
    "lahf": "rax",
    "xlat": "rax",
    "lodsb": "rax rsi",
    "rep movsb": "rcx rsi rdi",
    "rep stosq": "rcx rdi",
    "repne scasb": "rcx rdi",
    "repe cmpsb": "rcx rsi rdi",
    "pcmpestri $0, %xmm0, %xmm1": "rcx",
    "pcmpistri $0, %xmm0, %xmm1": "rcx",
    "vpcmpistri $0, %xmm0, %xmm1": "rcx",
    "rdrand %r9": "r9",
    "rdsspq %r9": "r9",
    "rdpid %r9": "r9",
    "rdfsbase %r9": "r9",
    "setb %r9b": "r9",
    "cmovb %r8, %r9": "r9",
    "bts $1, %r9": "r9",
    "tzcnt %r8, %r9": "r9",
    "vmovd %xmm0, %r9d": "r9",
    "vpmovmskb %ymm0, %r9d": "r9",
    "kmovq %k1, %r9": "r9",
    "vpextrq $1, %xmm0, %r9": "r9",
    "cvttsd2si %xmm0, %r9": "r9",
    "vcvttss2usi %xmm0, %r9": "r9",
    "andn %rcx, %r8, %r9": "r9",
    "shld $1, %r8, %r9": "r9",
    "bswap %r9": "r9",
    "crc32b %cl, %r9d": "r9",
    "movbe (%rdi), %r9": "r9",
    "lsl %r8d, %r9d": "r9",
    "fnstsw %ax": "rax",
    "mov %ch, %ah": "rax",
    "syscall": "rax rcx r11",
}


def test_every_written_register_is_seen(assemble):
    """The sources of `_writes` together miss no written register (Capstone alone misses rdssp's,
    cmpxchg's, xlatb's, rdpkru's and syscall's)."""
    src = "    .text\n" + FUNC.format("f") + "".join(f"    {i}\n" for i in WRITES) + "    ret\n" + END
    img = ElfImage.from_path(assemble(src))
    dis = disassemble(img, frozenset({sym(img, "f")}), frozenset())
    calls = CalleeEffects(img, dis)
    insns = dis.between(sym(img, "f"), sym(img, "f") + 1000)
    assert len(insns) >= len(WRITES)
    for insn, (text, regs) in zip(insns, WRITES.items()):
        got = calls._writes(insn) & (CALLER_SAVED | {"rbx"})
        assert set(regs.split()) <= got, f"{text}: {got}"
        assert "r9" not in got or "r9" in regs, text  # precise where it matters


@pytest.mark.parametrize("insn", ["xbegin .", "rdmsr", "vmcall", "in %dx, %al", "int $0x80", "int3"])
def test_unmodelled_instructions_are_unknown(assemble, insn):
    img = ElfImage.from_path(assemble("    .text\n" + FUNC.format("f") + f"    {insn}\n    ret\n" + END))
    dis = disassemble(img, frozenset({sym(img, "f")}), frozenset())
    assert CalleeEffects(img, dis).preserved_by_callee(sym(img, "f"), "r9") is not Effect.PRESERVED


def test_register_parts():
    assert {reg64(r) for r in ("r9d", "r9w", "r9b", "ah", "sil")} == {"r9", "rax", "rsi"}
