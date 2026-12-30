# SPDX-License-Identifier: BSD-2-Clause
"""Jump tables whose label lies inside the table before them (docs/cases.md JT-22)."""

from __future__ import annotations

import pytest
from tests.unit.test_targets import labels, sym

from bincfi.analysis import adjacent
from bincfi.analysis.jumptables import Form
from bincfi.analysis.module import analyze
from bincfi.analysis.targets import BranchKind, TargetClass
from bincfi.elf import ElfImage


def form(base: int, table: int | None = None, bound: int | None = None, scale: int = 4, size: int = 4) -> Form:
    return Form(base, base if table is None else table, scale, size, True, True, bound)


class Words:
    """`Code` for adjacent.recover. `layout` maps a word's address to the bases it is a target
    from; the target is named after both, `at(base, word)`. `blocks`: the targets that begin a
    block; `functions`: the function of a target or a dispatch, 0 unless given."""

    def __init__(self, layout, blocks=(), functions=()):
        self.layout, self.blocks, self.functions = layout, set(blocks), dict(functions)

    def target(self, base, word, size, signed):
        return at(base, word) if base in self.layout.get(word, ()) else None

    def begins_block(self, addr):
        return addr in self.blocks

    def function(self, addr):
        return self.functions.get(addr, 0)


def at(base: int, word: int) -> int:
    return base * 1000 + word


A, B, C = 100, 116, 132
# Three tables of four entries, each label two words before its table: the shape of dav1d's.
CHAIN = {
    100: set(), 104: set(), 108: {A}, 112: {A}, 116: {A}, 120: {A},
    124: {B}, 128: {B}, 132: {B}, 136: {B}, 140: {C}, 144: {C}, 148: {C}, 152: {C}, 156: set(),
}
FULL = {A: [108, 112, 116, 120], B: [124, 128, 132, 136], C: [140, 144, 148, 152]}


def recover(layout, forms, stops, blocks=(), functions=()):
    """Base -> the words that gave its targets. The dispatches are 1, 2, 3... in the order of `forms`."""
    got = adjacent.recover(enumerate(forms, 1), sorted(stops), Words(layout, blocks, functions))
    for t, shared in got.items():
        assert not set(shared.targets) & shared.foreign
    return {t.base: [x - t.base * 1000 for x in shared.targets] for t, shared in got.items()}


def test_every_table_of_a_chain_is_complete():
    assert recover(CHAIN, [form(A), form(B), form(C)], [A, B, C, 200]) == FULL


def test_labels_nobody_references():
    """A base computed from another one (`lea a(%rip),%rax; lea b-a(%rax),%rcx`) is no object
    boundary, so the table before it runs on into it by itself."""
    assert recover(CHAIN, [form(A), form(B), form(C)], [A, 200]) == FULL


# By chance B reads A's last word as an instruction too, and A reads B's first one.
BOTH = {**CHAIN, 120: {A, B}, 124: {A, B}}


def test_words_that_are_targets_of_both_tables_need_evidence():
    """That both readings are instructions says nothing about whose word it is: neither table gets
    it, and each keeps the words that are certain."""
    got = recover(BOTH, [form(A), form(B), form(C)], [A, B, C, 200])
    assert got == {A: [108, 112, 116], B: [128, 132, 136], C: FULL[C]}


@pytest.mark.parametrize("both", [BOTH, {**CHAIN, 116: {A, B}, 120: {A, B}, 124: {A, B}}])
def test_a_case_begins_a_block(both):
    """One word that is decided decides those on its side: A's come first. In the second layout all
    of B's leading words are instructions counted from B as well, and its neighbour shows that it
    starts later."""
    forms, stops = [form(A), form(B), form(C)], [A, B, C, 200]
    assert recover(both, forms, stops, blocks=[at(A, 120), at(B, 124)]) == FULL
    got = recover(both, forms, stops, blocks=[at(A, 120)])  # nothing about 124
    assert got == {**FULL, B: [128, 132, 136]}
    got = recover(both, forms, stops, blocks=[at(B, 120)])  # so 124 is B's as well
    assert got[A] == [w for w in FULL[A] if w < 120 and both[w] == {A}] and got[B] == [120, *FULL[B]]


def test_two_readings_that_begin_a_block():
    """Each has evidence of its own, and nothing tells them apart: each table gets its reading."""
    got = recover(BOTH, [form(A), form(B), form(C)], [A, B, C, 200], blocks=[at(A, 120), at(A, 124), at(B, 124)])
    assert got == {A: [*FULL[A], 124], B: FULL[B], C: FULL[C]}


def test_a_case_lies_in_the_function_of_its_dispatch():
    """A's reading of a word of B lies a few bytes from B's, so in B's function, not in A's."""
    of_a = [1, *(at(A, w) for w in FULL[A]), at(B, 120)]
    of_b = [2, *(at(B, w) for w in FULL[B]), at(A, 124)]
    functions = {**dict.fromkeys(of_a, "a"), **dict.fromkeys(of_b, "b")}
    forms, stops = [form(A), form(B), form(C)], [A, B, C, 200]
    assert recover(BOTH, forms, stops, functions=functions) == FULL
    # B's dispatch sends to a's code as well, as its certain cases show: no evidence any more
    functions |= dict.fromkeys((at(B, w) for w in (128, 132, 136)), "a")
    functions[at(B, 124)] = functions[at(A, 124)] = "a"
    assert recover(BOTH, forms, stops, functions=functions) == {A: [108, 112, 116], B: [128, 132, 136], C: FULL[C]}


def test_a_case_looks_like_the_other_cases_of_its_table():
    """dav1d's ipred_cfl: every case of A begins a block, B's are entered from the code before
    them as well. Neither reading begins one, so the word is B's."""
    got = recover(BOTH, [form(A), form(B), form(C)], [A, B, C, 200], blocks=[at(A, w) for w in FULL[A]])
    assert got == FULL


def test_what_enumeration_read_from_a_neighbour():
    """The words before a table's first are named, for the caller to drop."""
    got = adjacent.recover(enumerate([form(A), form(B)], 1), [A, B, C], Words({**CHAIN, 116: {A, B}}))
    assert got[adjacent.table_of(form(B))].foreign == {at(B, 116)}


def test_constant_between_a_label_and_its_table():
    """Another object, which code names, in the words the first table skips."""
    assert recover(CHAIN, [form(A), form(B)], [A, 104, B, C]) == {A: FULL[A], B: FULL[B][:2]}


def test_base_before_the_first_entry_read():
    """`movslq 0xc(%r9,%r11,4)`: the code names the base, the reads start three words later."""
    layout = {**CHAIN, 116: {A}, 120: {A}, 124: {A}, 128: {B}}
    got = recover(layout, [form(A), form(B, table=128)], [A, B, 144])
    assert got[A] == [108, 112, 116, 120, 124]
    assert got[B] == [128, 132, 136]


def test_entries_before_the_first_one_a_site_reads():
    """Another site reads the word at 124: a table's entries count from its base."""
    layout = {**CHAIN, 116: {A}, 120: {A}, 124: {B}, 128: {B}}
    assert recover(layout, [form(A), form(B, table=128)], [A, B, 144])[B] == [124, 128, 132, 136]


def code_form(table: int, base: int, signed: bool = False) -> Form:
    """A table of 2-byte entries that count from the code label `base`."""
    return Form(base, table, 2, 2, signed, True, None)


def test_signed_and_unsigned_entries_are_different_tables():
    t = adjacent.table_of(code_form(100, 1000)), adjacent.table_of(code_form(100, 1000, signed=True))
    assert [x.signed for x in t] == [False, True] and t[0] != t[1]


def test_two_byte_entries_from_code_labels():
    """Three tables of three entries, each label one word before its table; two of them count
    from the same code label, so their shared words are targets of both."""
    x, y = 1000, 2000
    layout = {100: set(), 102: {x}, 104: {x}, 106: {x}, 108: {x}, 110: {x}, 112: {x}, 114: {y}, 116: {y}, 118: {y}, 120: set()}
    forms = [code_form(100, x), code_form(106, x), code_form(112, y)]
    got = adjacent.recover(enumerate(forms), [100, 106, 112, 130], Words(layout))
    assert {(t.label, t.base): [x - t.base * 1000 for x in shared.targets] for t, shared in got.items()} == {
        (100, x): [102, 104, 106, 108, 110, 112], (106, x): [106, 108, 110, 112], (112, y): [114, 116, 118],
    }


def test_what_enumeration_reads_past_a_table():
    """One table read from two labels, 100 and 104, and another after it. Nothing names the last
    label, so enumeration from 100 runs on into its words, far from the first two labels."""
    x, y = 1000, 2000
    layout = {100: set(), **{w: {x} for w in range(102, 122, 2)}, 122: {x, y}, 124: {x, y}, 126: {y}, 128: set()}
    forms = [code_form(100, x), code_form(104, x), code_form(120, y)]
    got = adjacent.recover(enumerate(forms), [100], Words(layout, blocks=[at(y, 122)]))
    for f, first in zip(forms[:2], (102, 104)):
        shared = got[adjacent.table_of(f)]
        assert shared.targets == [at(x, w) for w in range(first, 122, 2)] and shared.foreign == {at(x, 122), at(x, 124)}
    assert got[adjacent.table_of(forms[2])].targets == [at(y, w) for w in (122, 124, 126)]


def test_neighbours_with_entries_of_different_sizes():
    """dav1d's 0x17d63a: a table of 2-byte entries runs on into the two leading words (four of
    its own) of a table of 4-byte ones, whose label the code names."""
    x, t = 1000, 0x642
    layout = {**{w: {x} for w in range(0x63A, 0x64A, 2)}, **{w: {t} for w in range(0x64A, 0x662, 4)}, 0x662: set()}
    a, b = code_form(0x63A, x), form(t)
    got = adjacent.recover([(1, a), (2, b)], [0x63A, t, 0x700], Words(layout))
    assert [w - x * 1000 for w in got[adjacent.table_of(a)].targets] == list(range(0x63A, 0x64A, 2))
    assert [w - t * 1000 for w in got[adjacent.table_of(b)].targets] == list(range(0x64A, 0x662, 4))


@pytest.mark.parametrize(
    "layout, forms, stops",
    [
        # compiled tables: each starts at index 0, also when a word is a target of the one before
        ({100: {A}, 104: {A}, 108: {A}, 112: {A}, 116: {B}, 120: {B}, 124: {B}}, [form(A), form(B)], [A, B, 128]),
        ({100: {A}, 104: {A}, 108: {A}, 112: {A}, 116: {A, B}, 120: {B}, 124: {B}}, [form(A), form(B)], [A, B, 128]),
        # the words between are nobody's
        ({**CHAIN, 116: set(), 120: set()}, [form(A), form(B)], [A, B, C]),
        # no neighbour, or one that another object separates
        (CHAIN, [form(A)], [A, B, C]),
        (CHAIN, [form(A), form(B)], [A, 112, B, C]),
        # nothing after the shared words
        ({k: v - {B} for k, v in CHAIN.items()}, [form(A), form(B)], [A, B, C]),
        # a checked index, absolute entries, another entry size: not such tables
        (CHAIN, [form(A, bound=6), form(B)], [A, B, C]),
        (CHAIN, [form(A, scale=8, size=8), form(B)], [A, B, C]),
        # the first entry too far from the label
        ({**{k: {A} for k in range(60, 180, 4)}, **{180: {60}, 184: {60}}}, [form(A), form(60)], [60, 188]),
    ],
)
def test_left_alone(layout, forms, stops):
    got = recover(layout, forms, stops)
    for base, found in got.items():  # nothing beyond what enumeration from index 0 gives
        run = []
        word = base
        while base in layout.get(word, ()) and (word == base or word not in stops):
            run.append(word)
            word += 4
        assert set(found) <= set(run)


NAMES = [f"{t}{i}" for t in "abc" for i in range(4)]
CASES = "".join(f"{n}: mov ${k}, %eax\n    jmp .Lout\n" for k, n in enumerate(NAMES))


def dispatch(name: str, base: str) -> str:
    return f"""
    .globl f_{name}
    .type f_{name},@function
f_{name}:
    lea {base}(%rip), %rdx
    tzcnt %esi, %esi
    movslq (%rdx,%rsi,4), %rsi
    add %rdx, %rsi
site_{name}: jmp *%rsi
"""


def asm(offset: int = 8) -> str:
    """Three functions as dav1d has them, each with a table of four entries, `offset` bytes
    after the label its code loads."""
    tables = "".join(
        f".L{t}: .long " + ", ".join(f"{t}{i} - (.L{t} - {offset})" for i in range(4)) + "\n" for t in "abc"
    )
    return (
        "    .text\n" + labels(*NAMES, *(f"site_{t}" for t in "abc"))
        + "".join(dispatch(t, f".L{t} - {offset}") for t in "abc") + CASES + ".Lout: ret\n"
        + f"    .section .rodata\n    .p2align 2\n    .long 0x7f000001, 0x7f000002\n{tables}    .long 0x7f000003\n    .text\n"
    )


@pytest.mark.parametrize("offset", [0, 4, 8])
def test_assembled_chain(assemble, offset):
    a = analyze(ElfImage.from_path(assemble(asm(offset))))
    cc = a.targets.of_class(TargetClass.CC)
    for t in "abc":
        site = sym(a.image, f"site_{t}")
        (jt,) = [jt for jt in a.jump_tables if jt.site == site]
        assert {sym(a.image, f"{t}{i}") for i in range(4)} <= set(jt.targets) <= cc
        assert a.branches[site] is BranchKind.JTAB


def test_table_completed_in_a_later_pass(assemble):
    """The third table's dispatch is reached only through a case of the second: the second is
    complete once the third is known, a pass later."""
    src = asm().replace("    .globl f_c\n    .type f_c,@function\n", "").replace("b0: mov $4, %eax\n    jmp .Lout\n", "b0: jmp f_c\n")
    a = analyze(ElfImage.from_path(assemble(src)))
    cc = a.targets.of_class(TargetClass.CC)
    assert {sym(a.image, n) for n in NAMES} <= cc


@pytest.mark.parametrize("unused", ["a", "b", "c", "bc"])
def test_neighbours_that_belong_to_unused_functions(assemble, unused):
    """librav1e links dav1d's assembly and calls a part of it. A function that nothing refers to
    gets no table, but its table still stands between the others."""
    src = asm().replace("    .text\n", "    .text\n    ret\n    .p2align 4\n", 1)  # the ELF entry is the first code
    for t in unused:
        src = src.replace(f"    .globl f_{t}\n    .type f_{t},@function\n", "")
    a = analyze(ElfImage.from_path(assemble(src)))
    cc = a.targets.of_class(TargetClass.CC)
    assert {n for n in NAMES if sym(a.image, n) in cc} == {n for n in NAMES if n[0] not in unused}
    assert {jt.site for jt in a.jump_tables} == {sym(a.image, f"site_{t}") for t in "abc" if t not in unused}


def test_where_an_unused_function_begins(assemble):
    """The word of `a3` is an instruction from both bases, in the middle of one loop. Only that
    the second dispatch is not in the loop's function tells the readings apart, and nothing names
    the place where the second function begins."""
    src = "    .text\n" + labels(*NAMES[:8], "site_a", "site_b", "other") + dispatch("a", ".La - 8") + """
a0: mov $1, %eax
    ret
a1: mov $2, %eax
    ret
a2: mov $3, %eax
    ret
1:  lea 1(%rax), %rax
a3: .rept 8                       # 4 bytes each
    lea 1(%rax), %rax
    .endr
    .set other, a3 + 16
    dec %edi
    jg 1b
    ret
    .p2align 4
""" + dispatch("b", ".Lb - 8").replace(".globl f_b", "").replace(".type f_b,@function", "") + "".join(
        f"b{i}: mov ${i}, %ecx\n    ret\n" for i in range(4)
    ) + "    .section .rodata\n    .p2align 2\n    .long 0x7f000001, 0x7f000002\n" + "".join(
        f".L{t}: .long " + ", ".join(f"{t}{i} - (.L{t} - 8)" for i in range(4)) + "\n" for t in "ab"
    ) + "    .long 0x7f000003\n    .text\n"
    a = analyze(ElfImage.from_path(assemble(src)))
    cc = a.targets.of_class(TargetClass.CC)
    assert {n for n in (*NAMES[:8], "other") if sym(a.image, n) in cc} == {"a0", "a1", "a2", "a3"}


def test_a_word_valid_from_both_bases_adds_nothing(assemble):
    """Two dispatches of one function, whose cases are entry points into one run of code. The word
    at 1b leads to `a5` from the first base, and 16 bytes further, to another instruction, from the
    second. Nothing tells which is meant: neither becomes a target. A jump to `a5` does."""
    src = """    .text
""" + labels("a5", "other", "a4", "b2", "b3") + """
    .globl f
    .type f,@function
f:  test %edi, %edi
    js .Lsecond
    lea .La(%rip), %rdx
    movslq (%rdx,%rsi,4), %rax
    add %rdx, %rax
    jmp *%rax
.Lsecond:
    lea .La+16(%rip), %rdx
    movslq (%rdx,%rsi,4), %rax
    add %rdx, %rax
    jmp *%rax
run:
    .rept 10                      # offsets 0 to 36, 4 bytes each
    lea 1(%rax), %rax
    .endr
    movabs $0x1122334455667788, %rax  # 40 to 49
    .rept 6
    lea 1(%rax), %rax
    .endr
    ret
{0}
    .set a5, run + 8
    .set other, run + 24
    .set a4, run + 28
    .set b2, run + 58
    .set b3, run + 62
    .section .rodata
    .p2align 2
.La: .long 0x7f000001, 0x7f000002, run + 12 - .La, run + 16 - .La
    .long a4 - .La
1:  .long a5 - .La, b2 - .La - 16, b3 - .La - 16, 0x7f000003
    .text
"""
    for more, found in (("", set()), ("jumps: js a5\n    ret\n", {"a5"})):
        a = analyze(ElfImage.from_path(assemble(src.replace("{0}", more))))
        cc = a.targets.of_class(TargetClass.CC)
        assert {sym(a.image, n) for n in ("a4", "b2", "b3")} <= cc
        assert {n for n in ("a5", "other") if sym(a.image, n) in cc} == found


def test_negative_two_byte_entries(assemble):
    """`movswq` entries that count from a label after their cases: 0xfff0 is 16 bytes back, not
    65,520 on. The first table's last word is under the second one's label."""

    def f(t: str) -> str:
        return f"""
{t}0: mov $1, %eax
    ret
{t}1: mov $2, %eax
    ret
{t}2: mov $3, %eax
    ret
    .globl f_{t}
    .type f_{t},@function
f_{t}: lea F{t}(%rip), %r10
    movswq .L{t} - 2 - F{t}(%r10,%rsi,2), %rax
    add %r10, %rax
site_{t}: jmp *%rax
F{t}: ret
"""

    # The table lies in .text: a difference of two sections is no constant.
    src = "    .text\n" + labels(*(f"{t}{i}" for t in "ab" for i in range(3)), "site_a", "site_b") + f("a") + f("b") + (
        "    .p2align 4\n    .2byte 0x7fff\n.La: .2byte a0-Fa, a1-Fa, a2-Fa\n.Lb: .2byte b0-Fb, b1-Fb, b2-Fb\n    .2byte 0x7fff\n"
    )
    a = analyze(ElfImage.from_path(assemble(src)))
    for t in "ab":
        want = {sym(a.image, f"{t}{i}") for i in range(3)}
        assert want <= {x for jt in a.jump_tables if jt.site == sym(a.image, f"site_{t}") for x in jt.targets}
        assert want <= a.targets.of_class(TargetClass.CC)
