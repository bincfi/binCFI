# SPDX-License-Identifier: BSD-2-Clause
"""V8's embedded blob (jit/engines/v8.py, docs/cases.md JIT-7), found through V8's exported
accessors and checked against the binary. The shapes are stand-ins of
libnode: the accessors as libnode 18 compiles them, a blob without FDE in the text, its
start in a relocated pointer and its size in a constant."""

from __future__ import annotations

import pytest

from bincfi.analysis.module import analyze
from bincfi.analysis.report import summary, to_json
from bincfi.jit.engines.v8 import V8_BLOB_CODE, V8_BLOB_CODE_SIZE, find_v8_blob
from bincfi.elf import ElfImage
from bincfi.rewrite.rewriter import rewrite

CODE_ACCESSOR = """
    endbr64
    lea blob_code(%rip), %rax
    mov (%rax), %rax
    ret
"""
SIZE_ACCESSOR = """
    endbr64
    lea blob_size(%rip), %rax
    mov (%rax), %eax
    ret
"""
# the same in a frame (builds that keep frame pointers)
FRAME = "    push %rbp\n    mov %rsp, %rbp\n{}\n    pop %rbp\n    ret\n"
# the blob: V8's builtins, reached at computed addresses (an internal call, int3 padding), no FDE
BLOB = """
    push %rbp
    mov %rsp, %rbp
    call 1f
    pop %rbp
    ret
    .balign 32, 0xcc
1:  xor %eax, %eax
    ret
    .balign 32, 0xcc
"""
LIBNODE = r"""
    .text
    .globl {code}
    .type {code}, @function
{code}:
    .cfi_startproc
{code_accessor}
    .cfi_endproc
    .size {code}, .-{code}

    .globl {size}
    .type {size}, @function
{size}:
    .cfi_startproc
{size_accessor}
    .cfi_endproc
    .size {size}, .-{size}

    .type uses_v8, @function
uses_v8:
    .cfi_startproc
    endbr64
{caller}
    ret
    .cfi_endproc
    .size uses_v8, .-uses_v8
{stub}

    .balign 64, 0xcc
blob:
{blob_cfi_start}
{blob}
blob_end:
    int3
{blob_cfi_end}

    .section .data.rel.ro, "aw"
    .balign 8
blob_code:
    .quad blob
    .section .rodata
    .balign 4
blob_size:
    .long blob_end - blob
"""


def libnode(
    assemble,
    code_accessor=CODE_ACCESSOR,
    size_accessor=SIZE_ACCESSOR,
    caller="",
    blob=BLOB,
    blob_cfi=False,
    code=V8_BLOB_CODE,
    size=V8_BLOB_CODE_SIZE,
    stub="",
):
    source = LIBNODE.format(
        code=code,
        size=size,
        code_accessor=code_accessor,
        size_accessor=size_accessor,
        caller=caller,
        stub=stub,
        blob=blob,
        blob_cfi_start=".cfi_startproc" if blob_cfi else "",
        blob_cfi_end=".cfi_endproc" if blob_cfi else "",
    )
    return assemble(source, ldflags=("-soname", "libnode.so.109"))


def symbol(path, name: str) -> int:
    return next(s.value for s in ElfImage.from_path(path).static_symbols if s.name == name)


def blob_of(path):
    return find_v8_blob(analyze(ElfImage.from_path(path)))


def test_v8_blob_is_found(assemble):
    path = libnode(assemble)
    found, why = blob_of(path)
    assert found is not None, why
    blob = symbol(path, "blob")
    assert (found.start, found.end) == (blob, symbol(path, "blob_end"))
    assert found.pointers == (blob,)  # its start, a relocated pointer: the only code pointer to it
    assert found.exits == ()


def test_accessor_loading_its_variable_directly(assemble):
    path = libnode(
        assemble,
        code_accessor="    mov blob_code(%rip), %rax\n    ret\n",
        size_accessor="    mov blob_size(%rip), %eax\n    ret\n",
    )
    found, why = blob_of(path)
    assert found is not None and found.start == symbol(path, "blob"), why


def test_direct_branch_out_of_the_blob_is_an_exit(assemble):
    # V8's builtins reach C++ through the isolate's tables; a direct branch out is a transfer
    # to static code the blob takes itself
    path = libnode(assemble, blob=BLOB.replace("call 1f", "call uses_v8"))
    found, why = blob_of(path)
    assert found is not None, why
    assert found.exits == (symbol(path, "uses_v8"),)


def test_module_without_the_accessors(assemble):
    assert blob_of(libnode(assemble, size="other_function")) == (None, None)
    assert blob_of(libnode(assemble, code="other_function")) == (None, None)


@pytest.mark.parametrize(
    "kwargs, why",
    [
        ({"code_accessor": "    xor %eax, %eax\n    ret\n"}, f"{V8_BLOB_CODE} is no load of a variable"),
        ({"size_accessor": "    mov blob_size(%rip), %rax\n    ret\n"}, f"{V8_BLOB_CODE_SIZE} is no load of a variable"),
        ({"blob_cfi": True}, "and code outside the blob"),
        ({"caller": "    call blob"}, "branches to"),
        # a target inside one of the blob's instructions: the disassembler leaves a gap there
        ({"caller": "    jmp blob+5"}, "is not decoded (branch into an instruction"),
    ],
)
def test_facts_that_do_not_hold(assemble, kwargs, why):
    found, problem = blob_of(libnode(assemble, **kwargs))
    assert found is None and problem.startswith("V8 embedded blob not found (") and why in problem


def test_reported_by_analyze_and_rewrite(assemble, tmp_path):
    path = libnode(assemble)
    a = analyze(ElfImage.from_path(path))
    blob = symbol(path, "blob")
    assert f"V8            V8 embedded blob at {blob:#x}-" in summary(a)
    assert to_json(a)["v8_blob"]["start"] == f"{blob:#x}"
    r = rewrite(path, tmp_path / "libnode.cfi")
    assert "binCFI finds none of V8's entry points in it, so a call into it is a violation (docs/cases.md JIT-7)" in r.summary()


def test_accessor_returning_the_blob_address(assemble):
    # Node 20 and later: V8 links the blob as a symbol of its own and returns its address
    path = libnode(assemble, code_accessor="    lea blob(%rip), %rax\n    ret\n")
    found, why = blob_of(path)
    assert found is not None and (found.start, found.end) == (symbol(path, "blob"), symbol(path, "blob_end")), why


def test_unreachable_direct_branch_into_the_blob(assemble):
    # static `node` builds: an `int3; jmp blob` stub outside any function, a page before the
    # blob, that no code reaches
    path = libnode(assemble, stub="    int3\n    jmp blob")
    found, why = blob_of(path)
    assert found is not None and found.start == symbol(path, "blob"), why
    reached = libnode(assemble, stub="    int3\n    jmp blob", caller="    jmp 1f\n    ret\n1:  jmp blob")
    found, why = blob_of(reached)
    assert found is None and "branches to" in why


def test_v8_engine_module(assemble):
    # libnode: A is the functions it takes the address of, outside the blob (not its exports:
    # docs/cases.md JIT-16); the blob is its static zone
    from bincfi import jit

    path = libnode(assemble, caller="    lea uses_v8(%rip), %rax")
    jm, report = jit.identify(analyze(ElfImage.from_path(path)))
    assert jm is not None and jm.engine.name == "v8", report
    blob, blob_end = symbol(path, "blob"), symbol(path, "blob_end")
    assert jm.zones == ((blob, blob_end),)
    assert symbol(path, "uses_v8") in jm.entries and not jm.labels
    assert not {symbol(path, V8_BLOB_CODE), symbol(path, V8_BLOB_CODE_SIZE)} & set(jm.entries)
    assert not [t for t in jm.entries if blob <= t < blob_end]
    assert f"static zone {blob:#x}-{blob_end:#x} (64 bytes, runs natively)" in report


def test_v8_engine_without_blob(assemble):
    from bincfi import jit

    path = libnode(assemble, caller="    lea uses_v8(%rip), %rax", code_accessor="    xor %eax, %eax\n    ret\n")
    jm, report = jit.identify(analyze(ElfImage.from_path(path)))
    assert jm is None and report.startswith("v8 engine not supported here (V8 embedded blob not found ("), report


def test_v8_engine_with_a_blob_exit(assemble):
    # docs/cases.md JIT-20: a direct branch out of the blob would land on original code outside
    # the static zone, which is not executable: the engine is refused at rewrite time
    from bincfi import jit

    path = libnode(assemble, caller="    lea uses_v8(%rip), %rax", blob=BLOB.replace("call 1f", "call uses_v8"))
    jm, report = jit.identify(analyze(ElfImage.from_path(path)))
    assert jm is None, report
    assert report.startswith("v8 engine not supported here (the V8 blob branches directly to"), report
    assert f"{symbol(path, 'uses_v8'):#x} outside it (1 target(s))" in report


def test_fde_inside_the_blob(assemble):
    """docs/cases.md JIT-24: V8 15 gives JSEntry and its variants FDEs of their own."""
    entry = "    .cfi_startproc\n    push %rbx\n    pop %rbx\n    ret\n    .cfi_endproc\n    .balign 32, 0xcc\n"
    path = libnode(assemble, blob=BLOB + entry + BLOB.replace("1f", "2f").replace("1:", "2:"))
    found, why = blob_of(path)
    assert found is not None and (found.start, found.end) == (symbol(path, "blob"), symbol(path, "blob_end")), why


def test_accessors_with_a_frame(assemble):
    """docs/cases.md JIT-24: nodejs.org's builds since Node 25 keep frame pointers."""
    path = libnode(
        assemble,
        code_accessor=FRAME.format("    lea blob(%rip), %rax"),
        size_accessor=FRAME.format("    lea blob_size(%rip), %rax\n    mov (%rax), %eax"),
    )
    found, why = blob_of(path)
    assert found is not None and (found.start, found.end) == (symbol(path, "blob"), symbol(path, "blob_end")), why


@pytest.mark.parametrize("frame", [False, True])
def test_fixed_address_program_with_hidden_accessors(assemble, frame):
    """docs/cases.md JIT-24: nodejs.org's Node 20 to 25 return `mov $blob,%eax`; since 24 V8's
    functions are named in .symtab only."""
    load, size = "    mov $blob, %eax", "    mov blob_size(%rip), %eax"
    source = LIBNODE.format(
        code=V8_BLOB_CODE,
        size=V8_BLOB_CODE_SIZE,
        code_accessor=FRAME.format(load) if frame else load + "\n    ret\n",
        size_accessor=FRAME.format(size) if frame else size + "\n    ret\n",
        caller="",
        stub="",
        blob=BLOB,
        blob_cfi_start="",
        blob_cfi_end="",
    )
    path = assemble(source + "\n    .text\n    .globl _start\n_start:\n    ret\n", kind="exec")
    image = ElfImage.from_path(path)
    assert not image.is_position_independent and not [s for s in image.dynamic_symbols if s.name == V8_BLOB_CODE]
    found, why = blob_of(path)
    assert found is not None and (found.start, found.end) == (symbol(path, "blob"), symbol(path, "blob_end")), why


def test_labels_are_not_in_the_allowed_set(assemble):
    """docs/cases.md JIT-25: V8's code reaches C++ by calling functions only."""
    from bincfi import jit
    from bincfi.jit.core import code_labels

    path = libnode(assemble, caller="    lea uses_v8(%rip), %rax\n    lea 1f(%rip), %rcx\n    jmp *%rcx\n1:  nop")
    a = analyze(ElfImage.from_path(path))
    jm, report = jit.identify(a)
    assert jm is not None, report
    assert code_labels(a) and jm.labels == () and symbol(path, "uses_v8") in jm.entries
