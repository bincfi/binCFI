# SPDX-License-Identifier: BSD-2-Clause
"""V8's calls to pkey_mprotect in Node 18 and 20 (jit/engines/v8_pkey.py, docs/cases.md JIT-30),
on test_v8's stand-in of libnode."""

from __future__ import annotations

import pytest
from tests.unit.test_v8 import libnode, symbol

from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage

# V8 of Node 18 and 20 (docs/cases.md JIT-30): pkey_mprotect looked up with dlsym, kept in a
# variable, and called through it: directly, or from a register loaded far from the call, with a
# call that does not return in between
LOOKUP = """
    xor %edi, %edi
    lea pkey_name(%rip), %rsi
    call dlsym@PLT
    test %rax, %rax
    je 9f
    mov %rax, %r13
    xor %edi, %edi
    lea other_name(%rip), %rsi
    call dlsym@PLT
    mov %r13, pkey_var(%rip)
    mov %rax, other_var(%rip)
9:
"""
SET_PERMISSIONS = """
    .type set_permissions, @function
set_permissions:
    .cfi_startproc
{0}
    .cfi_endproc
    .size set_permissions, .-set_permissions
    .section .rodata
pkey_name:
    .string "{1}"
other_name:
    .string "pkey_get"
    .text
{2}
    .local pkey_var, other_var
    .comm pkey_var, 8, 8
    .comm other_var, 8, 8
"""
DIRECT = """
    cmpq $0, pkey_var(%rip)
    je 1f
    call *pkey_var(%rip)
call_1:
1:  ret
"""
REGISTER = """
    mov pkey_var(%rip), %rax
    test %rax, %rax
    je 3f
    cmp $3, %ebx
    je 2f
    test %ebx, %ebx
    je 1f
    call abort@PLT
1:  xor %edx, %edx
4:  mov %r13, %rsi
    call *%rax
call_1:
    mov (%r14), %rax
    call *%rax
    ret
2:  mov $7, %edx
    jmp 4b
3:  call abort@PLT
"""
# the compiler moved the null check's failure to a cold part
COLD_CHECK = """
    mov pkey_var(%rip), %rax
    test %rax, %rax
    je set_permissions_cold
    call *%rax
call_1:
    ret
"""
COLD_CHECK_PART = """
set_permissions_cold:
    .cfi_startproc
    movl $0, 0
    ud2
    .cfi_endproc
"""
TWO_CALLS = """
    mov pkey_var(%rip), %r8
    test %r8, %r8
    je 1f
    cmp $3, %eax
    je 2f
    call *%r8
call_1:
    ret
2:  mov $7, %edx
    call *%r8
call_2:
1:  ret
"""


def pkey_libnode(assemble, body, lookup=LOOKUP, name="pkey_mprotect", more=""):
    return libnode(assemble, caller=lookup, stub=SET_PERMISSIONS.format(body, name, more))


@pytest.mark.parametrize(
    "body, calls, more",
    [(DIRECT, 1, ""), (REGISTER, 1, ""), (TWO_CALLS, 2, ""), (COLD_CHECK, 1, COLD_CHECK_PART)],
    ids=["direct", "register", "two-calls", "cold-part"],
)
def test_pkey_mprotect_looked_up_by_name(assemble, body, calls, more):
    """docs/cases.md JIT-30: the calls through the variable are allocation sites, and no other."""
    from bincfi import jit

    path = pkey_libnode(assemble, body, more=more)
    jm, report = jit.identify(analyze(ElfImage.from_path(path)))
    assert jm is not None, report
    assert jm.requesters == tuple(symbol(path, f"call_{i + 1}") for i in range(calls)), report
    assert f"{calls} of them pkey_mprotect, looked up by name" in report


def test_other_functions_looked_up_by_name(assemble):
    """Only pkey_mprotect: a module that looks up and calls anything else gains no site."""
    from bincfi import jit

    jm, report = jit.identify(analyze(ElfImage.from_path(pkey_libnode(assemble, DIRECT, name="mprotect"))))
    assert jm is not None and jm.requesters == () and "looked up by name" not in report, report


MAYBE = """
    lea set_permissions(%rip), %rax
    test %edi, %edi
    je 1f
    mov pkey_var(%rip), %rax
1:  call *%rax
    ret
"""
FUNCTION = "    .type extra, @function\nextra:\n    .cfi_startproc\n{}\n    ret\n    .cfi_endproc\n"


@pytest.mark.parametrize(
    "kwargs, why",
    [
        ({"lookup": LOOKUP + LOOKUP}, "2 lookups of it"),
        ({"lookup": LOOKUP.replace("mov %r13, pkey_var(%rip)", "nop")}, "no variables hold it"),
        ({"lookup": LOOKUP.replace("mov %r13, pkey_var(%rip)", "push %r13\n    mov %r13, (%rsp)\n    pop %rcx")}, "stores it, not in a variable"),
        ({"lookup": LOOKUP.replace("mov %rax, other_var", "mov %r13, other_var")}, "2 variables hold it"),
        # a path that comes to the lookup with another name
        ({"lookup": "    lea other_name(%rip), %rsi\n    test %ebx, %ebx\n    je 7f\n" + LOOKUP.replace("    call dlsym@PLT\n    test", "7:  call dlsym@PLT\n    test")}, "a branch enters its lookup"),
        # the value is not the lookup's on one path
        ({"lookup": LOOKUP.replace("    je 9f\n    mov %rax, %r13", "    je 8f\n    mov %rax, %r13\n8:")}, "stores it, not in a variable"),
        ({"more": FUNCTION.format("    mov %rdi, pkey_var(%rip)")}, "uses its variable in another way"),
        ({"more": FUNCTION.format("    movl $1, 4+pkey_var(%rip)")}, "uses its variable in another way"),
        ({"more": FUNCTION.format("    movups %xmm0, pkey_var-8(%rip)")}, "uses its variable in another way"),
        ({"more": FUNCTION.format("    lea pkey_var(%rip), %rax")}, "uses its variable in another way"),
        ({"more": "    .data\n    .quad pkey_var\n    .text"}, "a relocation refers to its variable"),
        ({"body": MAYBE}, "may call it, or something else"),
        ({"body": "    mov pkey_var(%rip), %rax\n    jmp *%rax\n"}, "may jump to it"),
        ({"body": "    jmp *pkey_var(%rip)\n"}, "uses its variable in another way"),
        ({"body": "    mov pkey_var(%rip), %rax\n    jmp extra\n", "more": FUNCTION.format("    call *%rax")}, "may call it, or something else"),
        ({"body": "    mov pkey_var(%rip), %rax\n    call uses_v8\n    call *%rax\n    ret\n"}, "no call to it"),
    ],
)
def test_pkey_mprotect_not_proved(assemble, kwargs, why):
    """docs/cases.md JIT-30: with any fact missing no call becomes a site, the summary says why,
    and the rest of the engine stays."""
    from bincfi import jit

    path = pkey_libnode(assemble, **{"body": DIRECT, **kwargs})
    jm, report = jit.identify(analyze(ElfImage.from_path(path)))
    assert jm is not None and jm.requesters == (), report
    assert "pkey_mprotect, looked up by name, stays denied (" in report and why in report, report
