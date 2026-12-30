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


def words(layout: dict[int, set[int]]):
    """`target` for adjacent.recover: layout maps a word's address to the bases it is a target
    from; the target is named after both."""
    return lambda base, word, size: base * 1000 + word if base in layout.get(word, ()) else None


A, B, C = 100, 116, 132
# Three tables of four entries, each label two words before its table: the shape of dav1d's.
CHAIN = {
    100: set(), 104: set(), 108: {A}, 112: {A}, 116: {A}, 120: {A},
    124: {B}, 128: {B}, 132: {B}, 136: {B}, 140: {C}, 144: {C}, 148: {C}, 152: {C}, 156: set(),
}
FULL = {A: [108, 112, 116, 120], B: [124, 128, 132, 136], C: [140, 144, 148, 152]}


def recover(layout, forms, stops):
    """Base -> the words that gave its targets."""
    got = adjacent.recover(forms, sorted(stops), words(layout))
    return {base: [t - base * 1000 for t in ts] for (_, base, _), ts in got.items()}


def test_every_table_of_a_chain_is_complete():
    assert recover(CHAIN, [form(A), form(B), form(C)], [A, B, C, 200]) == FULL


def test_labels_nobody_references():
    """A base computed from another one (`lea a(%rip),%rax; lea b-a(%rax),%rcx`) is no object
    boundary, so the table before it runs on into it by itself."""
    assert recover(CHAIN, [form(A), form(B), form(C)], [A, 200]) == FULL


def test_words_that_are_targets_of_both_tables():
    """By chance an entry of A is an instruction counted from B's base too. B's first word then
    looks like its own, and its table seems to end after it; both tables stay complete, and
    each may get a word of the other."""
    layout = {**CHAIN, 116: {A, B}, 124: {A, B}}
    got = recover(layout, [form(A), form(B), form(C)], [A, B, C, 200])
    assert set(FULL[A]) <= set(got[A]) <= {*FULL[A], 124}
    assert set(FULL[B]) <= set(got[B])
    assert got[C] == FULL[C]


def test_overlap_hidden_by_chance_shows_through_the_chain():
    """All of B's leading words are instructions counted from B as well: nothing about B alone
    says that it starts later. Its neighbour does."""
    layout = {**CHAIN, 116: {A, B}, 120: {A, B}}
    got = recover(layout, [form(A), form(B), form(C)], [A, B, C, 200])
    assert set(FULL[A]) <= set(got[A]) and set(FULL[B]) <= set(got[B]) and got[C] == FULL[C]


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


def code_form(table: int, base: int) -> Form:
    """A table of 2-byte entries that count from the code label `base`."""
    return Form(base, table, 2, 2, False, True, None)


def test_two_byte_entries_from_code_labels():
    """Three tables of three entries, each label one word before its table; two of them count
    from the same code label, so their shared words are targets of both."""
    x, y = 1000, 2000
    layout = {100: set(), 102: {x}, 104: {x}, 106: {x}, 108: {x}, 110: {x}, 112: {x}, 114: {y}, 116: {y}, 118: {y}, 120: set()}
    forms = [code_form(100, x), code_form(106, x), code_form(112, y)]
    got = adjacent.recover(forms, [100, 106, 112, 130], words(layout))
    assert {(label, base): [t - base * 1000 for t in ts] for (label, base, _), ts in got.items()} == {
        (100, x): [102, 104, 106, 108, 110, 112], (106, x): [106, 108, 110, 112], (112, y): [114, 116, 118],
    }


def test_neighbours_with_entries_of_different_sizes():
    """dav1d's 0x17d63a: a table of 2-byte entries runs on into the two leading words (four of
    its own) of a table of 4-byte ones, whose label the code names."""
    x, t = 1000, 0x642
    layout = {**{w: {x} for w in range(0x63A, 0x64A, 2)}, **{w: {t} for w in range(0x64A, 0x662, 4)}, 0x662: set()}
    got = adjacent.recover([code_form(0x63A, x), form(t)], [0x63A, t, 0x700], words(layout))
    assert [w - x * 1000 for w in got[0x63A, x, 2]] == list(range(0x63A, 0x64A, 2))
    assert [w - t * 1000 for w in got[t, t, 4]] == list(range(0x64A, 0x662, 4))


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
