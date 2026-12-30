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
other, and each gets the words it was missing.

A word may be an instruction from both bases, one of them by chance. It is one table's entry all
the same, and A's words all come before B's, so what is asked is where B starts. An instruction
boundary is no answer. What counts, in this order (`_border`):

1. A case begins a block: a jump goes there, or the code before it does not fall through. The
   other reading of the word lies as far from the case as the labels from each other, in the
   middle of some block.
2. A case lies in a function of the dispatch, or of the table's certain cases.
3. A reading that begins no block, of a table whose certain cases all do, is not its case, if the
   other table has cases that begin none.

One word decides for those before it (A's) or after it (B's). A word that nothing decides is
given to neither table: both keep what `enumerate_form` found.

Entries are 4 bytes and count from the label itself, or 2 bytes and count from a label in the
code (`table_of`); neighbours may differ in that, and are told apart in the same way.

Only relative tables without a bound take part, and only in a chain where some table provably
starts after its base. Compilers index from 0, so their tables never do. Nothing here removes a
target that `enumerate_form` found.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import NamedTuple, Protocol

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


class Table(NamedTuple):
    label: int
    base: int  # what entries count from
    size: int  # of an entry
    signed: bool

    @property
    def kind(self) -> tuple[int, int, bool]:
        """Tables of one kind read a word alike."""
        return self[1:]


class Code(Protocol):
    """What is known about the instructions that entries lead to."""

    def target(self, base: int, word: int, size: int, signed: bool) -> int | None:
        """The instruction that the entry at address `word` leads to from `base`, or None."""

    def begins_block(self, addr: int) -> bool:
        """A direct jump goes to `addr`, or the code before it does not fall through."""

    def function(self, addr: int) -> int:
        """The function that holds `addr`, by any name of its own."""


def table_of(form: RelativeForm) -> Table | None:
    """The table a relative form with an unchecked index reads, or None for other forms. Two kinds:

    - 4-byte signed entries that count from the table's own label, `movslq 0xc(%r9,%r11,4)`: the
      label is the base, wherever a site starts to read (at most `MAX_LEAD` words later);
    - 2-byte entries that count from a code label, `movzwl T-F(%r10,%r8,2),%r8d; add %r10,%r8`
      with F in %r10: the label is where index 0 is read. `movswq` reads them as signed."""
    if not form.indexed or form.bound is not None or form.table is None or form.size != form.scale:
        return None
    if form.size == 4 and form.signed and 0 <= form.table - form.base <= MAX_LEAD * 4:
        return Table(form.base, form.base, 4, True)
    if form.size == 2:
        return Table(form.table, form.base, 2, form.signed)
    return None


Run = tuple[int, int]  # addresses of a table's words, [first, end)


@dataclass
class _Border:
    """Between A's words and B's. The words from B's first possible one to A's last are
    instructions from both bases: A's words are those up to `low`, B's those from `high`, and
    the ones between are not decided."""

    a: Table
    run_a: Run
    b: Table
    run_b: Run
    low: int = field(init=False)
    high: int = field(init=False)

    def __post_init__(self) -> None:
        self.low, self.high = self.run_b[0], min(self.run_a[1], self.run_b[1])
        if self.same:  # one table read from two labels: B's words are A's as well
            self.low = self.run_a[1]
            self.high = self.run_b[0]

    @property
    def same(self) -> bool:
        return self.a.kind == self.b.kind

    @property
    def open(self) -> bool:
        return not self.same and self.low < self.high

    def words(self, t: Table) -> list[int]:
        """The words of `t` that reach into the undecided part (sizes may differ)."""
        first, end = self.run_a if t is self.a else self.run_b
        return [w for w in range(first, end, t.size) if w + t.size > self.low and w < self.high]

    def narrow(self, holds: Callable[[Table, int], bool]) -> bool:
        """The words that `holds` for one table only: the last of A's and the first of B's bound
        the border. If they contradict each other, they say nothing."""
        a, b = self.a, self.b
        ours = {t: [w for w in self.words(t) if holds(t, w)] for t in (a, b)}
        alone = {
            t: [w for w in ours[t] if not any(v < w + t.size and w < v + o.size for v in ours[o])]
            for t, o in ((a, b), (b, a))
        }
        low = max(self.low, max((w + a.size for w in alone[a]), default=0))
        high = min(self.high, min(alone[b], default=self.high))
        if low > high or (low, high) == (self.low, self.high):
            return False
        self.low, self.high = low, high
        return True


@dataclass
class Shared:
    """What `recover` says about a table."""

    targets: list[int]  # of its own words
    foreign: set[int]  # where the words before and after them lead, which are a neighbour's


def recover(
    dispatches: Iterable[tuple[int, RelativeForm]], stops: Sequence[int], code: Code
) -> dict[Table, Shared]:
    """The targets of every table that shares words with a neighbour. `dispatches`: sites and the
    forms they resolve to; `stops`: the sorted addresses where an object may begin."""
    first_read: dict[Table, int] = {}
    sites: dict[Table, set[int]] = {}
    for site, f in dispatches:
        if (t := table_of(f)) is not None:
            first_read[t] = min(f.table, first_read.get(t, f.table))
            sites.setdefault(t, set()).add(site)
    if all(code.target(t.base, word, t.size, t.signed) is not None for t, word in first_read.items()):
        return {}  # every table starts where it is first read: compiled code, and nothing more to do

    by_label: dict[int, list[Table]] = {}
    for t in sorted(first_read):
        by_label.setdefault(t.label, []).append(t)
    labels = list(by_label)
    following = dict(zip(labels, labels[1:]))
    # How far a table's words may reach past the next label: the words that label leads with.
    lead = {label: MAX_LEAD * max(t.size for t in there) for label, there in by_label.items()}
    objects = [s for s in stops if s not in by_label]
    runs = {}
    for t in first_read:
        n = following.get(t.label)
        runs[t] = _runs(t, n, 0 if n is None else n + lead[n], objects, code)
    # Tables that do not start at their label: the first word of their own comes later, or a
    # word that is no target follows one that is by chance.
    late = {t for t, r in runs.items() if r and (r[0][0] > t.label or len(r) > 1)}

    pairs = []  # A's run ends inside B's leading words, and B's goes on from there
    for a in sorted(first_read):
        for b in by_label.get(following.get(a.label), ()):
            for first, end in runs[a]:
                if first < b.label < end and (own := [r for r in runs[b] if r[0] <= end]):
                    pairs.append(_Border(a, (first, end), b, own[0] if a.kind == b.kind else own[-1]))
    accepted: set[Table] = set()
    more = late
    while more:  # a table shown to share words with its neighbour is an offset one too
        more = {t for p in pairs if {p.a, p.b} & (late | accepted) for t in (p.a, p.b)} - accepted
        accepted |= more
    borders = [p for p in pairs if p.a in accepted]
    _settle(borders, sites, code)

    own = _own_words(borders)
    ended = {p.a for p in borders}
    out = {}
    for t, words in own.items():
        read = words.union(*(range(*run, t.size) for run in runs[t]))
        goes = {w: code.target(t.base, w, t.size, t.signed) for w in read}
        if t in ended:  # what enumeration, which knows no border, may read on from there
            word, k = runs[t][-1][1], bisect.bisect_right(objects, t.label)
            stop = objects[k] if k < len(objects) else word + MAX_RUN * t.size
            while word < stop and (x := code.target(t.base, word, t.size, t.signed)) is not None:
                goes[word] = x
                word += t.size
        undecided = {w for p in borders if p.open and t in (p.a, p.b) for w in p.words(t)}
        # Of an undecided word, a reading that begins a block has evidence of its own.
        words = words | {w for w in undecided if code.begins_block(goes[w])}
        targets = {goes[w] for w in words}
        out[t] = Shared(sorted(targets), {goes[w] for w in goes.keys() - words - undecided} - targets)
    return out


def _own_words(borders: list[_Border]) -> dict[Table, set[int]]:
    """The words of each table, as far as the borders are decided."""
    start: dict[Table, int] = {}
    stop: dict[Table, int] = {}
    for p in borders:
        start[p.b] = min(p.high, start.get(p.b, p.high))
        stop[p.a] = max(p.low, stop.get(p.a, p.low))
    out: dict[Table, set[int]] = {}
    for p in borders:
        for t, (first, end) in ((p.a, p.run_a), (p.b, p.run_b)):
            here = range(first, end, t.size)
            out.setdefault(t, set()).update(w for w in here if w >= start.get(t, w) and w + t.size <= stop.get(t, w + t.size))
    for p in reversed(borders):
        if p.same:  # one table read from two labels: the first reads all that the second does
            out[p.a] = {w for w in out[p.a] if w <= max(out[p.b], default=w)} | out[p.b]
    return out


def _settle(borders: list[_Border], sites: dict[Table, set[int]], code: Code) -> None:
    """Decide the borders, by the module docstring's three questions. A table's certain words are
    those between its two borders, so each decision may help the next one."""

    def goes(t: Table, word: int) -> int:
        return code.target(t.base, word, t.size, t.signed)

    def begins(t: Table, word: int) -> bool:
        return code.begins_block(goes(t, word))

    for p in borders:
        if p.open:
            p.narrow(begins)
    changed = True
    while changed:
        changed = False
        certain = _own_words(borders)
        functions = {t: {code.function(x) for x in (*sites[t], *(goes(t, w) for w in ws))} for t, ws in certain.items()}
        for p in borders:
            if p.open and certain[p.a] and certain[p.b]:
                changed |= p.narrow(lambda t, w: code.function(goes(t, w)) in functions[t])
        if changed:
            continue
        for p in borders:
            if p.open:
                inside = {t for t in (p.a, p.b) if any(not begins(t, w) for w in certain[t])}
                if len(inside) == 1 and all(t in inside or len(certain[t]) > 1 for t in (p.a, p.b)):
                    changed |= p.narrow(lambda t, w: t in inside or begins(t, w))


def _runs(table: Table, following: int | None, reach: int, objects: Sequence[int], code: Code) -> list[Run]:
    """The runs of consecutive words that are targets of the table and start among its first
    `MAX_LEAD` words. A run crosses the next label (`following`) up to `reach`, and ends
    where another object begins; objects before its start are not its concern (a constant may lie
    between a label and its table)."""
    label, base, size, signed = table
    k = bisect.bisect_right(objects, label)
    runs = []
    word = label
    while word <= label + MAX_LEAD * size and (following is None or word < following):
        if code.target(base, word, size, signed) is None:
            word += size
            continue
        first = word
        while k < len(objects) and objects[k] <= first:
            k += 1
        limit = objects[k] if k < len(objects) else None
        if following is not None and (limit is None or limit > reach):
            limit = reach
        while (word - first) // size < MAX_RUN and (limit is None or word < limit) and code.target(base, word, size, signed) is not None:
            word += size
        runs.append((first, word))
        if limit is not None and word >= limit:
            break
    return runs
