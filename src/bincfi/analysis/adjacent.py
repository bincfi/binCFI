# SPDX-License-Identifier: BSD-2-Clause
"""Jump tables whose label lies inside the table before them (docs/cases.md JT-22).

Hand-written assembly offsets a table's label back by its lowest index: dav1d switches on
`tzcnt` of a block width, which starts at 2 for a width of 4, so the label it loads (the
*base*, also what entries are relative to) is `table - 2*4`. Such tables stand one after the
other, so each base lies on the last entries of the table before it:

    base A                 base B
      |                      |
      a a A A A A A          |          words of table A (a: of the table before A)
                         b b B B B B    b b are A's last two entries, and B's index is never 0 or 1

Read from index 0 and up to the next address the code names, as `enumerate_form` reads a
table without a bound check, B fails at its first word, or stops after a word that is an
instruction by chance, and A ends too early at B's base, which looks like the next object.

Which word belongs to which table shows in the words themselves, as an entry is an offset from
its own table's base: b b are targets counted from A's base. So the two tables confirm each
other, and each gets the words it was missing. A word that is a target from both bases may
belong to either and is given to both: choosing would leave a real case without its target,
and the other reading is an instruction of the same code, never the middle of one.

Only relative tables without a bound take part, and only in a chain where some table provably
starts after its base. Compilers index from 0, so their tables never do. Nothing here removes a
target that `enumerate_form` found.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable, Iterable, Sequence
from typing import Protocol

# Words between a base and its table's first entry. An index that is tzcnt or bsr of a power of
# two up to 128 starts at 7 at most.
MAX_LEAD = 8
ENTRY = 4
MAX_RUN = 4096


class RelativeForm(Protocol):
    base: int
    table: int | None
    scale: int
    size: int
    signed: bool
    indexed: bool
    bound: int | None


def takes_part(form: RelativeForm) -> bool:
    """`base + signext(mem32[table + 4*index])` with an unchecked index, the first word read at
    most `MAX_LEAD` words after the base: `movslq 0xc(%r9,%r11,4)`."""
    return (
        form.indexed and form.bound is None and form.signed and form.size == form.scale == ENTRY
        and form.table is not None and 0 <= form.table - form.base <= MAX_LEAD * ENTRY
    )


def recover(forms: Iterable[RelativeForm], stops: Sequence[int], target: Callable[[int, int], int | None]) -> dict[int, list[int]]:
    """Base -> targets, for every table that shares words with a neighbour. `stops`: the sorted
    addresses where an object may begin. `target(base, word)`: the instruction that the entry at
    address `word` leads to from `base`, or None.

    A table is its base here, whatever word of it a site reads first: sites that share a table
    may each skip some entries (dav1d's cfl_ac_444 loads the same base twice, and reads from
    its third or its fourth word)."""
    read = {}
    for f in forms:
        if takes_part(f):
            read[f.base] = min(f.table, read.get(f.base, f.table))
    if all(target(base, word) is not None for base, word in read.items()):
        return {}  # every table starts where it is first read: compiled code, and nothing more to do
    bases = sorted(read)
    following = dict(zip(bases, bases[1:]))
    objects = [s for s in stops if s not in read]
    runs = {base: _runs(base, following.get(base), objects, target) for base in bases}
    # Tables that do not start at their base: the first word of their own comes later, or a word
    # that is no target follows one that is by chance.
    late = {base for base, r in runs.items() if r and (r[0][0] > 0 or len(r) > 1)}

    pairs = []  # (A, A's run, B): the run ends inside B's leading words, and B has entries right after it
    for a, b in following.items():
        for first, last in runs[a]:
            end = a + last * ENTRY
            if a + first * ENTRY < b < end and any(b + own * ENTRY <= end for own, _ in runs[b]):
                pairs.append((a, (first, last), b))

    out: dict[int, set[int | None]] = {}
    accepted: set[int] = set()
    changed = bool(late)
    while changed:  # a table shown to share words with its neighbour is an offset one too
        changed = False
        for pair in list(pairs):
            a, (first, last), b = pair
            if not {a, b} & (late | accepted):
                continue
            pairs.remove(pair)
            changed = True
            accepted |= {a, b}
            out.setdefault(a, set()).update(target(a, a + ENTRY * i) for i in range(first, last))
            end, limit = a + last * ENTRY, following.get(b)
            for own, last_own in runs[b]:
                if b + own * ENTRY <= end:  # all words before it are A's
                    entries = (b + ENTRY * i for i in range(own, last_own))
                    out.setdefault(b, set()).update(target(b, w) for w in entries if limit is None or w < limit)
    return {base: sorted(t for t in found if t is not None) for base, found in out.items()}


def _runs(
    base: int, following: int | None, objects: Sequence[int], target: Callable[[int, int], int | None]
) -> list[tuple[int, int]]:
    """The runs [first, last) of words, counted from the base, that are targets of the table and
    start among its first `MAX_LEAD` words. A run crosses the next base by at most as many
    words, and ends where another object begins; objects before its start are not its concern (a
    constant may lie between a base and its table)."""
    k = bisect.bisect_right(objects, base)
    runs = []
    i = 0
    while i <= MAX_LEAD and (following is None or base + i * ENTRY < following):
        if target(base, base + i * ENTRY) is None:
            i += 1
            continue
        first = i
        while k < len(objects) and objects[k] <= base + first * ENTRY:
            k += 1
        limit = objects[k] if k < len(objects) else None
        if following is not None and (limit is None or limit > following + MAX_LEAD * ENTRY):
            limit = following + MAX_LEAD * ENTRY
        while i < MAX_RUN and (limit is None or base + i * ENTRY < limit) and target(base, base + i * ENTRY) is not None:
            i += 1
        runs.append((first, i))
        if limit is not None and base + i * ENTRY >= limit:
            break
    return runs
