# SPDX-License-Identifier: BSD-2-Clause
"""Whole-module analysis: disassembly, indirect targets by class, and indirect branch sites."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from bincfi.analysis.eh import EhInfo
from bincfi.analysis.clobbers import CalleeEffects, Counts
from bincfi.analysis.flags import flags_read_across
from bincfi.analysis.jumptables import JumpTable, computed_calls, find_jump_tables, gap_table_targets
from bincfi.analysis.kcfi import find_kcfi_checks
from bincfi.analysis.noreturn import noreturn_callees
from bincfi.analysis.retpoline import find_retpolines
from bincfi.analysis.targets import (
    CALL_CLASS,
    BranchKind,
    JumpEvidence,
    Targets,
    TargetClass,
    classify_branches,
    instruction_code_pointers,
    label_jumps,
    relocation_code_pointers,
    scanned_code_pointers,
)
from bincfi.disasm import Disassembly, Flow, disassemble
from bincfi.elf import ElfImage


@dataclass
class Analysis:
    image: ElfImage
    eh: EhInfo
    dis: Disassembly
    reachable: set[int]  # instructions reachable from anchors and indirect targets
    targets: Targets
    branches: dict[int, BranchKind]
    jump_tables: list[JumpTable]
    seconds: float
    kcfi_checks: list[int]  # clang kCFI check sites; such binaries are not supported
    jump_evidence: dict[int, JumpEvidence]  # per indirect jump (IJ, TAIL, JTAB): why it got its label
    counts: Counts = field(default_factory=Counts)  # work of the callee queries (scripts/rewrite_bench.py)
    # Where flags come in from another function, and the instruction that reads them (RW-10)
    flags_read: tuple[int, int] | None = None
    retpolines: frozenset[int] = frozenset()  # callees that never use their return address (RW-11)


def _first_at_or_after(dis: Disassembly, addr: int) -> int:
    import bisect

    return bisect.bisect_left(dis._addrs, addr)


def entry_points(image: ElfImage) -> set[int]:
    """Code that the kernel or the dynamic loader enters directly: the entry point, DT_INIT,
    DT_FINI, the init/fini arrays, and DT_TLSDESC_PLT, the stub that glibc before 2.35 puts
    in every TLS descriptor until its first use (lazy binding; docs/cases.md TGT-9). They are
    code-pointer constants (CK) whether or not they also start an .eh_frame range."""
    out = set(image.init_array) | set(image.fini_array) | set(image.preinit_array)
    if image.entry:
        out.add(image.entry)
    for tag in ("DT_INIT", "DT_FINI", "DT_TLSDESC_PLT"):
        v = image.dynamic_value(tag)
        if v:
            out.add(v)
    return {a for a in out if image.in_code(a)}


def strong_anchors(image: ElfImage, eh: EhInfo) -> set[int]:
    """Addresses known to start an instruction."""
    out = set(eh.function_starts) | {s.value for s in image.exported_functions} | entry_points(image)
    return {a for a in out if image.in_code(a)}


def analyze(
    image: ElfImage, extra_anchors: frozenset[int] = frozenset(), report: Callable[[float], None] | None = None
) -> Analysis:
    """`extra_anchors`: case code found through a table in a gap (JT-14), from a first pass.
    `report` is told the share of the analysis done (progress.py)."""
    tell = report or (lambda share: None)
    t0 = time.monotonic()
    eh = EhInfo(image)
    anchors = strong_anchors(image, eh) | extra_anchors
    reloc_ptrs = relocation_code_pointers(image)
    tell(0.08)  # the shares are measured (libc, libstdc++, libcrypto): decoding is most of it
    dis = disassemble(image, anchors, reloc_ptrs, lambda share: tell(0.08 + 0.8 * share))

    targets = Targets()
    exported = [*image.exported_functions, *image.canonical_plt_entries]
    targets.add(dis, (s.value for s in exported if image.in_code(s.value)), TargetClass.ES)
    targets.add(dis, eh.landing_pads, TargetClass.EH)
    ck = reloc_ptrs | entry_points(image) | eh.personality_routines
    scanned = scanned_code_pointers(image, dis) - ck if not image.is_position_independent else set()
    ck |= scanned
    targets.add(dis, ck, TargetClass.CK)

    branches = classify_branches(image, dis)
    ij_sites = [i for i in dis if branches.get(i.addr) is BranchKind.IJ]
    table_sites = sorted([*ij_sites, *computed_calls(dis)], key=lambda i: i.addr)
    tell(0.91)

    call_targets = {i.target for i in dis if i.flow is Flow.CALL and i.target is not None}
    # New code pointers make more code reachable, which may hold more `lea`s and tables.
    tables: list[JumpTable] = []
    relative: dict = {}  # relative tables without a bound: a later pass may complete them (JT-22)
    done: set[int] = set()
    # Dispatches that no pass has reached yet. One that a later pass does not reach any more stays
    # out, so that what the passes know only grows, and they end.
    unreached = list(table_sites)
    reachable: set[int] = set()
    code_ptrs: set[int] = set()
    entries: frozenset[int] = frozenset()
    # Everything inside an .eh_frame range is code (compilers emit no data inside
    # functions; measured: no gap byte falls inside an FDE). Treating it as reachable keeps
    # one missed jump table from hiding the code behind it.
    fde_code = {
        i.addr
        for f in eh.frame_entries
        if f.end > f.code_start
        for i in dis.insns[_first_at_or_after(dis, f.code_start) : _first_at_or_after(dis, f.end)]
    }
    noreturn = noreturn_callees(dis, eh.frame_entries)
    frames = tuple(sorted((f.code_start, f.end) for f in eh.frame_entries if f.end > f.code_start))
    calls = CalleeEffects(image, dis)
    while True:
        roots = set(dis.anchors) | set(targets.classes) | fde_code
        new_reach = dis.reachable_from(roots)
        if new_reach == reachable:
            break
        reachable = new_reach
        code_ptrs, data_ptrs = instruction_code_pointers(image, dis, reachable)
        targets.add(dis, code_ptrs, TargetClass.CK)
        targets.data_refs |= data_ptrs
        todo = [i for i in table_sites if i.addr in reachable and i.addr not in done]
        done.update(i.addr for i in todo)
        entries = frozenset(call_targets | targets.of_class(TargetClass.ES | TargetClass.CK))
        unreached = [i for i in unreached if i.addr not in reachable]
        new_tables = find_jump_tables(image, dis, todo, entries, noreturn, frames, calls, relative, unreached)
        tables += new_tables
        done -= calls.blocked - {jt.site for jt in new_tables}  # a callee's table may still be found (JT-21)
        calls.blocked.clear()
        # All tables again: a new one may add targets to its neighbours and take some (JT-22).
        targets.replace(dis, (t for jt in tables for t in jt.targets), TargetClass.CC)

    tell(0.96)
    if not extra_anchors:
        resolved = {jt.site for jt in tables}
        left = [i for i in ij_sites if i.addr in reachable and i.addr not in resolved]
        more = gap_table_targets(image, dis, left, frames, entries, noreturn) if left else set()
        if more:
            return analyze(image, frozenset(more), report)

    retpolines, retpoline_jumps = find_retpolines(dis, call_targets, targets.classes)
    branches.update(dict.fromkeys(retpoline_jumps, BranchKind.IC))
    call_sites = (i for i in dis if i.flow is Flow.CALL and i.addr in reachable and i.target not in retpolines)
    targets.add(dis, (i.end for i in call_sites), TargetClass.RA)
    kcfi = find_kcfi_checks(dis, reachable)
    evidence = label_jumps(dis, eh, branches, tables)
    # Where a call may enter code, for the flags that come with it. A word of data that looks like
    # an address inside a function is no such place (gdb: bytes of a string), nor is a case of a
    # switch (python3.12: one in a function's cold part), unless flags reach it through its jump.
    called = {t for jt in tables if dis.at(jt.site).flow is Flow.CALL for t in jt.targets}
    labels = (fde_code - {start for start, _ in frames}) | {t for jt in tables for t in jt.targets}
    # A switch goes to its cases, a tail call to functions (`entries`), the PLT to another module,
    # and a jump that is none of these for certain to any code pointer.
    jumps: dict[int, list[int]] = {site: [] for site, kind in branches.items() if kind is not BranchKind.IJ}
    for jt in tables:
        if jt.site in jumps:
            jumps[jt.site] += jt.targets
    flags_read = flags_read_across(
        dis, reachable, (entries - ((scanned - code_ptrs) & labels)) | called, noreturn, jumps, targets.of_class(CALL_CLASS)
    )
    return Analysis(
        image, eh, dis, reachable, targets, branches, tables, time.monotonic() - t0, kcfi, evidence, calls.counts, flags_read, retpolines
    )
