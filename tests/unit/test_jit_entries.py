# SPDX-License-Identifier: BSD-2-Clause
"""The entry rule (jit/core.py plan_entries; docs/design.md "JIT engines" item 2): which
way each member of an engine module's allowed set is entered, on assembled shapes, one per
case (docs/cases.md JIT-8 to JIT-12, JIT-15, JIT-21 to JIT-23). Every member gets an entry, or
the module is refused."""

from __future__ import annotations

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.targets import scanned_code_pointers
from bincfi.elf import ElfImage
from bincfi.jit import core

# Each function is aligned (as GCC does at -O2), so the padding after a short one is nops.
SHAPES = r"""
    .text
    .globl f_tiny, f_loop, f_fwd, f_target, f_plain, f_vm, f_cramped, f_next, f_lone, f_after
    .globl f_trap, f_falls, f_hint, f_user, f_peek, f_peeker, f_one, f_two, f_hop, f_hop2, f_end
    .p2align 4
    .type f_tiny, @function
f_tiny:                         # 3 bytes, then padding (JIT-8)
    .cfi_startproc
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_tiny, .-f_tiny

    .p2align 4
    .type f_loop, @function
f_loop:                         # a direct branch target 2 bytes in (JIT-9)
    .cfi_startproc
    xor %eax, %eax
1:  inc %eax
    cmp $3, %eax
    jb 1b
    ret
    .cfi_endproc
    .size f_loop, .-f_loop

    .p2align 4
    .type f_fwd, @function
f_fwd:                          # a 2-byte jmp, the next FDE right after it (JIT-11)
    .cfi_startproc
    jmp .Ltarget
    .cfi_endproc
    .size f_fwd, .-f_fwd
    .type f_target, @function
f_target:
.Ltarget:
    .cfi_startproc
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_target, .-f_target

    .p2align 4
    .type f_plain, @function
f_plain:                        # a word in the data equals f_plain+4 (JIT-10)
    .cfi_startproc
    endbr64
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_plain, .-f_plain

    .p2align 4
    .type f_vm, @function
f_vm:                           # computed-goto labels 4 bytes apart (JIT-12)
    .cfi_startproc
    lea .Lh1(%rip), %rax
    lea .Lh2(%rip), %rcx
    jmp *%rax
.Lh1:
    add $1, %rbx
.Lh2:
    mov %rbx, %rsi
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_vm, .-f_vm

    .p2align 4
    .type f_cramped, @function
f_cramped:                      # 3 bytes, and the next FDE right after (JIT-21)
    .cfi_startproc
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_cramped, .-f_cramped
    .type f_next, @function
f_next:
    .cfi_startproc
    endbr64
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_next, .-f_next

    .p2align 4
    .type f_lone, @function
f_lone:                         # a lone ret, the next FDE right after it (JIT-15)
    .cfi_startproc
    ret
    .cfi_endproc
    .size f_lone, .-f_lone
    .type f_after, @function
f_after:
    .cfi_startproc
    push %rbx
    .cfi_adjust_cfa_offset 8
    pop %rbx
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_after, .-f_after

    .p2align 4
    .type f_trap, @function
f_trap:                         # 2 bytes, and the next FDE right after (JIT-21)
    .cfi_startproc
    ud2
    .cfi_endproc
    .size f_trap, .-f_trap
    .type f_falls, @function
f_falls:                        # 4 bytes that fall through into the padding (JIT-22)
    .cfi_startproc
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    .cfi_endproc
    .size f_falls, .-f_falls

    .p2align 4
    .type f_hint, @function
f_hint:                         # another function computes f_hint+1 (JIT-23)
.Lhint:
    .cfi_startproc
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_hint, .-f_hint

    .p2align 4
    .type f_user, @function
f_user:
    .cfi_startproc
    lea .Lhint+1(%rip), %rax
    and $-4096, %rax
    ret
    .cfi_endproc
    .size f_user, .-f_user

    .p2align 4
    .type f_peek, @function
f_peek:                         # f_peeker reads f_peek+1 through a pointer
.Lpeek:
    .cfi_startproc
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f_peek, .-f_peek

    .p2align 4
    .type f_peeker, @function
f_peeker:
    .cfi_startproc
    lea .Lpeek+1(%rip), %rax
    movzbl (%rax), %eax
    ret
    .cfi_endproc
    .size f_peeker, .-f_peeker

    .p2align 4
    .type f_one, @function
f_one:                          # 1 byte that is no `ret`, and the next FDE right after
    .cfi_startproc
    hlt
    .cfi_endproc
    .size f_one, .-f_one
    .type f_two, @function
f_two:
    .cfi_startproc
    endbr64
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_two, .-f_two

    .p2align 4
    .type f_hop, @function
f_hop:                          # a 2-byte jmp to a 2-byte jmp
    .cfi_startproc
    jmp .Lhop2
    .cfi_endproc
    .size f_hop, .-f_hop
    .type f_hop2, @function
f_hop2:
.Lhop2:
    .cfi_startproc
    jmp .Lend
    .cfi_endproc
    .size f_hop2, .-f_hop2
    .type f_end, @function
f_end:
.Lend:
    .cfi_startproc
    endbr64
    xor %eax, %eax
    ret
    .cfi_endproc
    .size f_end, .-f_end

    .data
    .globl word
word:
    .quad {word}
    .section .data.rel.ro, "aw"
    .quad .Lh1                  # the labels are code pointers the module materializes
    .quad .Lh2
"""


@pytest.fixture(scope="module")
def shapes(tmp_path_factory):
    """The library, its analysis and its symbols. `word` holds f_plain+4 (an instruction
    boundary, as binCFI's word scan requires) as a plain number: the library is linked twice,
    the second time with the address the first one gave."""
    import subprocess

    work = tmp_path_factory.mktemp("entries")

    def build(word: int):
        src, obj, out = work / "s.s", work / "s.o", work / "s.so"
        src.write_text(SHAPES.replace("{word}", f"{word:#x}"))
        subprocess.run(["as", "--64", "-o", obj, src], check=True)
        subprocess.run(["ld", "-shared", "--eh-frame-hdr", "-z", "noexecstack", "-o", out, obj], check=True)
        return out

    path = build(0)
    syms = {s.name: s.value for s in ElfImage.from_path(path).dynamic_symbols if s.defined}
    path = build(syms["f_plain"] + 4)
    image = ElfImage.from_path(path)
    syms = {s.name: s.value for s in image.dynamic_symbols if s.defined}
    assert syms["f_plain"] + 4 == int.from_bytes(image.read(syms["word"], 8), "little")
    a = analyze(image)
    assert syms["f_plain"] + 4 in scanned_code_pointers(image, a.dis)  # what v1 counted as a pointer
    lea = sorted(i.rip_ref for i in a.dis.insns if i.mnemonic == "lea" and syms["f_vm"] <= i.addr < syms["f_cramped"])
    return a, syms, lea


def plan(a, functions=(), labels=()):
    return core.plan_entries(a, core.Allowed((), tuple(functions), tuple(labels)))


def written(a, ep, stub=None):
    """The library's code with ep's entries written, all to `stub` (default: far away)."""
    stub = stub or max(r.end for r in a.image.code_ranges) + 0x10000
    data = a.image.data
    out = core.with_entries(a.image, data, {t: stub for t in (*ep.functions, *ep.labels)}, dict(ep.islands))
    changed = {i for i, (x, y) in enumerate(zip(data, out, strict=True)) if x != y}
    return out, changed, stub


def lands(a, code, t):
    """Where a jump to t ends up when the written bytes run: follows direct jumps."""
    for _ in range(4):
        off = a.image.vaddr_to_offset(t)
        if code[off] == 0xEB:
            t += 2 + int.from_bytes(code[off + 1 : off + 2], "little", signed=True)
        elif code[off] == 0xE9:
            t += 5 + int.from_bytes(code[off + 1 : off + 5], "little", signed=True)
        else:
            break
        if a.image.vaddr_to_offset(t) is None or not a.image.in_code(t):
            break
    return t


def test_tiny_function_takes_the_padding_after_it(shapes):
    """docs/cases.md JIT-8"""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_tiny"]])
    assert ep.functions == (syms["f_tiny"],) and not ep.labels and not ep.forwarded and not ep.islands


def test_direct_branch_target_inside_the_entry_does_not_matter(shapes):
    """docs/cases.md JIT-9"""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_loop"]])
    assert ep.functions == (syms["f_loop"],) and not ep.islands


def test_number_in_the_data_of_a_pic_module_is_no_pointer(shapes):
    """docs/cases.md JIT-10: `word` equals f_plain+4 but has no relocation."""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_plain"]])
    assert ep.functions == (syms["f_plain"],) and not ep.islands


@pytest.mark.parametrize("offset", [1, 4])
def test_number_in_the_data_of_a_fixed_address_program(assemble, offset):
    """docs/cases.md JIT-10: nodejs.org's Node 18, whose ICU tables hold the number f+1."""
    source = """
    .text
    .globl _start
    .p2align 4
    .type f, @function
f:
    .cfi_startproc
    push %rbp
    .cfi_adjust_cfa_offset 8
    mov %rsp, %rbp
    pop %rbp
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size f, .-f
    .p2align 4
    .type _start, @function
_start:
    .cfi_startproc
    mov $f, %eax
    call *%rax
    ret
    .cfi_endproc
    .size _start, .-_start
    .section .rodata
    .byte 0
    .quad f+{offset}
""".replace("{offset}", str(offset))
    image = ElfImage.from_path(assemble(source, kind="exec"))
    a = analyze(image)
    (f,) = (s.value for s in image.static_symbols if s.name == "f")
    assert not image.is_position_independent and f + offset in scanned_code_pointers(image, a.dis)
    ep = plan(a, [f])
    assert ep.functions == (f,) and not ep.islands


def test_two_byte_jump_forwards_to_its_target(shapes):
    """docs/cases.md JIT-11"""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_fwd"]])
    assert ep.forwarded == ((syms["f_fwd"], syms["f_target"]),) and ep.functions == (syms["f_target"],)
    jm = core.JitModule(None, (), ep.functions, (), ep.forwarded)
    assert syms["f_fwd"] in jm.opened  # its own jump runs natively: its page is opened


def test_two_byte_jump_to_a_two_byte_jump(shapes):
    """docs/cases.md JIT-21: the first forwards, the second gets an entry of its own."""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_hop"], syms["f_hop2"]])
    assert ep.forwarded == ((syms["f_hop"], syms["f_hop2"]),) and ep.functions == (syms["f_hop2"],)
    assert [t for t, _ in ep.islands] == [syms["f_hop2"]]
    code, _, stub = written(a, ep)
    assert lands(a, code, syms["f_hop"]) == lands(a, code, syms["f_hop2"]) == stub


def test_labels_too_close_for_two_entries(shapes):
    """docs/cases.md JIT-12, JIT-21: the first of two labels 4 bytes apart gets a 2-byte jump."""
    a, syms, (h1, h2) = shapes
    assert h2 == h1 + 4
    ep = plan(a, [], [h1, h2])
    assert ep.labels == (h1, h2) and not ep.functions and [t for t, _ in ep.islands] == [h1]
    code, _, stub = written(a, ep)
    assert lands(a, code, h1) == lands(a, code, h2) == stub


def test_lone_return_runs_natively(shapes):
    """docs/cases.md JIT-15"""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_lone"]])
    assert ep.native == (syms["f_lone"],) and not ep.functions
    jm = core.JitModule(None, (), ep.functions, ep.labels, ep.forwarded, ep.native)
    assert syms["f_lone"] in jm.opened


@pytest.mark.parametrize("name", ["f_trap", "f_cramped"])
def test_function_with_room_for_a_short_jump_only(shapes, name):
    """docs/cases.md JIT-21: 2 or 3 bytes, the next FDE right after them. The 2-byte jump goes to
    an island in padding; the function after it, itself entered, keeps its bytes."""
    a, syms, _ = shapes
    after = syms["f_falls" if name == "f_trap" else "f_next"]
    ep = plan(a, [syms[name], after])
    assert ep.functions == tuple(sorted((syms[name], after))) and [t for t, _ in ep.islands] == [syms[name]]
    ((t, i),) = ep.islands
    covering = [a.dis.containing(x) for x in range(i, i + 5)]
    assert {insn.mnemonic for insn in covering} <= core.PADDING
    code, changed, stub = written(a, ep)
    assert lands(a, code, t) == lands(a, code, after) == stub
    at = a.image.vaddr_to_offset
    allowed = {*range(at(t), at(t) + 2), *range(at(i), at(i) + 5), *range(at(after), at(after) + 5)}
    assert changed <= allowed
    jm = core.JitModule(None, (), ep.functions, ep.labels, ep.forwarded, ep.native, (), ep.islands)
    assert i in jm.opened  # the island runs natively: its page is opened


def test_islands_do_not_overlap(shapes):
    """Every function of the library at once: no byte belongs to two entries."""
    a, syms, labels = shapes
    # older linkers also export __bss_start, _edata and _end
    functions = [v for n, v in syms.items() if n.startswith("f_") and n not in ("f_one", "f_peek")]
    ep = plan(a, functions, labels)
    near, taken = dict(ep.islands), []
    for t in (*ep.functions, *ep.labels):
        taken += range(t, t + (2 if t in near else 5))
    taken += [x for i in near.values() for x in range(i, i + 5)] + [x for t, _ in ep.forwarded for x in (t, t + 1)] + list(ep.native)
    assert len(near) >= 3 and len(taken) == len(set(taken))
    code, _, stub = written(a, ep)
    entered = [v for v in functions if v not in ep.native] + list(labels)
    assert {lands(a, code, t) for t in entered} == {stub}


def test_an_island_stays_out_of_static_zones(shapes):
    """A static zone's original code runs natively: an island there would change it."""
    a, syms, _ = shapes
    t = syms["f_trap"]
    ((_, i),) = plan(a, [t]).islands
    ep = core.plan_entries(a, core.Allowed((), (t,), zones=((i, i + 1),)))
    ((_, other),) = ep.islands
    assert not other <= i < other + 5


def test_function_that_falls_through_into_padding(shapes):
    """docs/cases.md JIT-22: the analysis reaches the padding; it is padding all the same."""
    a, syms, _ = shapes
    t = syms["f_falls"]
    assert t + 4 in a.reachable and a.dis.at(t + 4).mnemonic == "nop"
    ep = plan(a, [t])
    assert ep.functions == (t,) and not ep.islands


def test_an_address_computed_from_the_entry_reads_nothing(shapes):
    """docs/cases.md JIT-23: f_user computes f_hint+1 and rounds it."""
    a, syms, _ = shapes
    ep = plan(a, [syms["f_hint"]])
    assert ep.functions == (syms["f_hint"],) and not ep.islands


def test_bytes_read_through_a_pointer_make_the_module_unsupported(shapes):
    a, syms, _ = shapes
    with pytest.raises(core.JitError, match="reads its first 2 bytes through a pointer"):
        plan(a, [syms["f_peek"]])


def test_one_byte_function_makes_the_module_unsupported(shapes):
    """One byte that is no `ret`, and the next FDE right after: no jump fits, and an int3 there
    would trap on every call. No engine module has one."""
    a, syms, _ = shapes
    with pytest.raises(core.JitError, match="its first 2 bytes leave its FDE"):
        plan(a, [syms["f_one"]])


def test_relocated_pointer_into_the_entry(shapes):
    """A relocated pointer to h2 lies in h1's first 5 bytes, past its first 2."""
    a, _, (h1, h2) = shapes
    ep = plan(a, [], [h1])
    assert ep.labels == (h1,) and [t for t, _ in ep.islands] == [h1]
    assert not set(range(ep.islands[0][1], ep.islands[0][1] + 5)) & {h2}


def test_not_a_code_pointer(shapes):
    a, syms, _ = shapes
    with pytest.raises(core.JitError, match="no code-pointer constant"):
        plan(a, [syms["f_tiny"] + 1])
