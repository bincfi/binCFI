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

Entries are 4 bytes and count from the label itself, or 2 bytes and count from a label in the
code (`table_of`); neighbours may differ in that, and are told apart in the same way.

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
MAX_RUN = 4096


class RelativeForm(Protocol):
    base: int
    table: int | None
    scale: int
    size: int
    signed: bool
    indexed: bool
    bound: int | None


Table = tuple[int, int, int]  # label, base (what entries count from), entry size


def table_of(form: RelativeForm) -> Table | None:
    """The table a relative form with an unchecked index reads, or None for other forms. Two kinds:

    - 4-byte signed entries that count from the table's own label, `movslq 0xc(%r9,%r11,4)`: the
      label is the base, wherever a site starts to read (at most `MAX_LEAD` words later);
    - 2-byte entries that count from a code label, `movzwl T-F(%r10,%r8,2),%r8d; add %r10,%r8`
      with F in %r10: the label is where index 0 is read."""
    if not form.indexed or form.bound is not None or form.table is None or form.size != form.scale:
        return None
    if form.size == 4 and form.signed and 0 <= form.table - form.base <= MAX_LEAD * 4:
        return form.base, form.base, 4
    if form.size == 2:
        return form.table, form.base, 2
    return None


def recover(
    forms: Iterable[RelativeForm], stops: Sequence[int], target: Callable[[int, int, int], int | None]
) -> dict[Table, list[int]]:
    """The targets of every table that shares words with a neighbour. `stops`: the sorted
    addresses where an object may begin. `target(base, word, size)`: the instruction that the
    entry at address `word` leads to from `base`, or None."""
    first_read: dict[Table, int] = {}
    for f in forms:
        if (t := table_of(f)) is not None:
            first_read[t] = min(f.table, first_read.get(t, f.table))
    if all(target(base, word, size) is not None for (_, base, size), word in first_read.items()):
        return {}  # every table starts where it is first read: compiled code, and nothing more to do

    by_label: dict[int, list[Table]] = {}
    for t in sorted(first_read):
        by_label.setdefault(t[0], []).append(t)
    labels = list(by_label)
    following = dict(zip(labels, labels[1:]))
    # How far a table's words may reach past the next label: the words that label leads with.
    lead = {label: MAX_LEAD * max(size for _, _, size in there) for label, there in by_label.items()}
    objects = [s for s in stops if s not in by_label]
    runs = {}
    for t in first_read:
        n = following.get(t[0])
        runs[t] = _runs(t, n, 0 if n is None else n + lead[n], objects, target)
    # Tables that do not start at their label: the first word of their own comes later, or a
    # word that is no target follows one that is by chance.
    late = {t for t, r in runs.items() if r and (r[0][0] > t[0] or len(r) > 1)}

    pairs = []  # (A, A's run, B): the run ends inside B's leading words, and B has entries right after it
    for a in first_read:
        for b in by_label.get(following.get(a[0]), ()):
            for first, end in runs[a]:
                if first < b[0] < end and any(own <= end for own, _ in runs[b]):
                    pairs.append((a, (first, end), b))

    out: dict[Table, set[int | None]] = {}
    accepted: set[Table] = set()
    changed = bool(late)
    while changed:  # a table shown to share words with its neighbour is an offset one too
        changed = False
        for pair in list(pairs):
            a, (first, end), b = pair
            if not {a, b} & (late | accepted):
                continue
            pairs.remove(pair)
            changed = True
            accepted |= {a, b}
            out.setdefault(a, set()).update(target(a[1], w, a[2]) for w in range(first, end, a[2]))
            limit = following.get(b[0])
            for own, last in runs[b]:
                if own <= end:  # all words before it are A's
                    entries = range(own, last if limit is None else min(last, limit), b[2])
                    out.setdefault(b, set()).update(target(b[1], w, b[2]) for w in entries)
    return {t: sorted(x for x in found if x is not None) for t, found in out.items()}


def _runs(
    table: Table, following: int | None, reach: int, objects: Sequence[int],
    target: Callable[[int, int, int], int | None],
) -> list[tuple[int, int]]:
    """The runs [first, end) of consecutive words that are targets of the table and start among
    its first `MAX_LEAD` words. A run crosses the next label (`following`) up to `reach`, and ends
    where another object begins; objects before its start are not its concern (a constant may lie
    between a label and its table)."""
    label, base, size = table
    k = bisect.bisect_right(objects, label)
    runs = []
    word = label
    while word <= label + MAX_LEAD * size and (following is None or word < following):
        if target(base, word, size) is None:
            word += size
            continue
        first = word
        while k < len(objects) and objects[k] <= first:
            k += 1
        limit = objects[k] if k < len(objects) else None
        if following is not None and (limit is None or limit > reach):
            limit = reach
        while (word - first) // size < MAX_RUN and (limit is None or word < limit) and target(base, word, size) is not None:
            word += size
        runs.append((first, word))
        if limit is not None and word >= limit:
            break
    return runs
