# SPDX-License-Identifier: BSD-2-Clause
"""The general JIT mechanism, the same for every engine (docs/design.md, "JIT engines").

- `exec_requests`: every request of executable memory a module makes: calls to mmap, mmap64,
  mprotect and pkey_mprotect through the PLT or the GOT, and raw `syscall`s 9, 10 and 329,
  with a constant protection holding PROT_EXEC or a computed one. For any module a report
  only; an engine's facts (jit/engines/) pick its allocation sites among them.
- `plan_entries`: which members of an engine module's allowed set A get a 5-byte entry, and
  how (functions through a gate, labels straight to their translation); docs/design.md "JIT
  engines" item 2 and cases.md JIT-8 to JIT-12 for the rule.
- `with_entries`: the copy's bytes with a `jmp` over the first 5 bytes of each entry: the only
  change to a copy's original code.

Engines and their facts are in jit/catalog.py and jit/engines/; nothing here names one.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable
from dataclasses import dataclass

from bincfi.analysis.module import Analysis
from bincfi.analysis.targets import TargetClass, instruction_code_pointers, relocation_code_pointers, scanned_code_pointers
from bincfi.disasm import Flow
from bincfi.elf import constants as C

PROT_WRITE = 2
PROT_EXEC = 4
ENTRY_SIZE = 5  # jmp rel32
SHORT_SIZE = 2  # jmp rel8, to an island: a jmp rel32 in bytes nearby (cases.md JIT-21)
REQUESTERS = {"mmap": "mmap", "mmap64": "mmap", "mprotect": "mprotect", "pkey_mprotect": "mprotect"}
RAW_REQUESTERS = {9: "mmap", 10: "mprotect", 329: "mprotect"}
EDX = frozenset({"edx", "rdx", "dx", "dl", "dh"})
EAX = frozenset({"eax", "rax", "ax", "al", "ah"})
# instructions that write %rdx without naming it as their destination
IMPLICIT_RDX = frozenset({"cdq", "cqo", "cwd", "mul", "div", "idiv", "rdtsc", "rdtscp", "cpuid", "xgetbv", "rdpkru", "syscall"})


class JitError(Exception):
    """A listed module whose engine facts do not hold: it is rewritten strictly."""


@dataclass(frozen=True)
class ExecRequest:
    site: int  # the call (or jump, or syscall) instruction
    ret: int | None  # its return address, for a call
    func: str  # "mmap" or "mprotect"
    prot: int | None  # the protection, if it is a constant
    raw: bool = False  # a `syscall` instruction

    @property
    def constant_exec(self) -> bool:
        return self.prot is not None and bool(self.prot & PROT_EXEC)


@dataclass(frozen=True)
class Allowed:
    """An engine's facts for one module: its verified allocation calls and its allowed set A."""

    requesters: tuple[int, ...]  # return addresses of the allocation calls
    functions: tuple[int, ...]  # members of A that JIT code calls (FDE starts): entries with a gate
    labels: tuple[int, ...] = ()  # members of A that JIT code jumps to (inside a function)
    zones: tuple[tuple[int, int], ...] = ()  # static zones: ranges of original code that run natively (C2)
    # `ret`s of the functions during which the engine may move the JIT code that called them, and
    # then changes their return address (docs/cases.md JIT-26). Every other return is strict.
    moved: tuple[int, ...] = ()
    # Indirect branches through the module's GOT slot of `dlsym` (lookup_sites): the engine's
    # lookups by name of functions its JIT code calls. The loader answers a function that has
    # no entry, in a library outside the engine, with a stub made for it (cases.md JIT-28).
    resolvers: tuple[int, ...] = ()
    notes: tuple[str, ...] = ()  # more about the allocation calls, for the rewrite summary


# An engine's facts: (the module's analysis, its requests of executable memory) -> Allowed;
# JitError if a fact does not hold.
Facts = Callable[[Analysis, list[ExecRequest]], Allowed]


@dataclass(frozen=True)
class Engine:
    id: int  # the header's jit_engine; bit (id - 1) of jit_engines
    name: str
    sonames: str | None  # a regular expression, matched in full
    programs: str | None  # executables' file names, likewise
    rwx: bool  # memory may be writable and executable at once
    facts: Facts
    # modules the engine names by other facts than a soname or a program's name (an image ->
    # bool; jit/engines/<engine>.py)
    member: Callable[[object], bool] | None = None
    # only a program that is itself a module of the engine can be opted in: the engine is one
    # program's use of a general library, not every use of it (jit/engines/postgres.py)
    own_program: bool = False
    # (image) -> whether the program loads this module of the engine with dlopen: its
    # dependencies do not name it, nor what it loads (jit/cli.py _recorded)
    plugin: Callable[[object], bool] | None = None


@dataclass(frozen=True)
class JitModule:
    engine: Engine
    requesters: tuple[int, ...]  # return addresses of the verified allocation calls
    entries: tuple[int, ...]  # function entries (a gate): A's functions and forwarded targets, sorted
    labels: tuple[int, ...] = ()  # label entries (a jump to the translation), sorted
    forwarded: tuple[tuple[int, int], ...] = ()  # (T, X): T's own 2-byte jmp goes to X's entry
    native: tuple[int, ...] = ()  # members of A that are a lone `ret`, run natively
    zones: tuple[tuple[int, int], ...] = ()  # static zones [lo, hi): original code run natively in opted-in processes
    islands: tuple[tuple[int, int], ...] = ()  # (T, I): entry T is a 2-byte jmp to I, which holds its jmp rel32
    moved: tuple[int, ...] = ()  # `ret`s whose return address the engine may change (Allowed.moved)
    resolvers: tuple[int, ...] = ()  # branches to `dlsym` whose answers the loader sees (Allowed.resolvers)

    @property
    def opened(self) -> tuple[int, ...]:
        """The addresses whose bytes run natively: the entries and their islands, the forwarded
        targets (their own short jump) and the lone returns."""
        forwarded, islands = (t for t, _ in self.forwarded), (i for _, i in self.islands)
        return tuple(sorted({*self.entries, *self.labels, *forwarded, *islands, *self.native}))

    @property
    def pages(self) -> tuple[int, ...]:
        """The pages those bytes are on (an entry may cross into the next page)."""
        return tuple(sorted({p for t in self.opened for p in (t & ~0xFFF, (t + ENTRY_SIZE - 1) & ~0xFFF)}))


# -- requests of executable memory --------------------------------------------------------


def _requester_slots(a: Analysis) -> dict[int, str]:
    """GOT slots of the mmap family: slot address -> "mmap" or "mprotect"."""
    return {
        r.offset: REQUESTERS[r.symbol.name]
        for r in a.image.relocations
        if r.type in (C.R_X86_64_JUMP_SLOT, C.R_X86_64_GLOB_DAT) and r.symbol is not None and r.symbol.name in REQUESTERS
    }


def plt_entries(a: Analysis, slots: dict[int, str]) -> dict[int, str]:
    """PLT entries that jump through those slots: the `jmp *slot(%rip)`, and an `endbr64`
    right before it (.plt.sec)."""
    out: dict[int, str] = {}
    insns = a.dis.insns
    for k, insn in enumerate(insns):
        if insn.flow == Flow.JMP and insn.indirect and insn.rip_ref in slots:
            out[insn.addr] = slots[insn.rip_ref]
            if k and insns[k - 1].mnemonic == "endbr64" and insns[k - 1].end == insn.addr:
                out[insns[k - 1].addr] = slots[insn.rip_ref]
    return out


def _constant_before(a: Analysis, k: int, regs: frozenset[str], landing: set[int]) -> int | None:
    """The constant a `mov $imm` (or `xor r,r`) puts in `regs` in the straight-line run before
    instruction k, with nothing in between writing it or landing there; None otherwise."""
    insns = a.dis.insns
    for j in range(k - 1, max(k - 24, -1), -1):
        p = insns[j]
        if p.end != insns[j + 1].addr or p.flow != Flow.NONE or insns[j + 1].addr in landing:
            return None
        if p.mnemonic in IMPLICIT_RDX and regs is EDX:
            return None
        if p.mnemonic in ("xchg", "xadd", "cmpxchg") and regs & set(p.reg_ops):
            return None
        if p.reg_ops and p.reg_ops[0] in regs:
            if p.mnemonic == "mov" and p.imms and p.mem is None and len(p.reg_ops) == 1:
                return p.imms[0] & 0xFFFFFFFF
            if p.mnemonic == "xor" and p.mem is None and len(p.reg_ops) == 2 and p.reg_ops[0] == p.reg_ops[1]:
                return 0
            return None
    return None


def exec_requests(a: Analysis) -> list[ExecRequest]:
    """Calls and jumps to the mmap family (PLT or GOT) and raw `syscall`s 9, 10 and 329 whose
    protection (%edx) is a constant with PROT_EXEC or is computed."""
    slots = _requester_slots(a)
    plt = plt_entries(a, slots)
    landing = set(a.targets.classes)
    landing.update(i.target for i in a.dis.insns if i.target is not None)
    out = []
    for k, insn in enumerate(a.dis.insns):
        if insn.addr not in a.reachable or insn.addr in plt:
            continue
        func = None
        if insn.flow in (Flow.CALL, Flow.JMP):
            if insn.indirect and insn.rip_ref in slots:
                func = slots[insn.rip_ref]
            elif not insn.indirect and insn.target in plt:
                func = plt[insn.target]
            raw = False
        elif insn.mnemonic == "syscall":
            nr = _constant_before(a, k, EAX, landing)
            func = RAW_REQUESTERS.get(nr) if nr is not None else None
            raw = True
        if func is None:
            continue
        prot = _constant_before(a, k, EDX, landing)
        if prot is not None and not prot & PROT_EXEC:
            continue
        ret = insn.end if insn.flow == Flow.CALL else None
        out.append(ExecRequest(insn.addr, ret, func, prot, raw))
    return out


def request_summary(requests: list[ExecRequest]) -> str | None:
    """A line for modules that ask for executable memory, or None."""
    if not requests:
        return None
    const = sum(1 for r in requests if r.constant_exec)
    return f"asks for executable memory: {const} site(s) with a constant PROT_EXEC, {len(requests) - const} with a computed protection"


# -- helpers for the engines' facts --------------------------------------------------------


def export(a: Analysis, name: str) -> int | None:
    """The address of a defined dynamic symbol, or None."""
    s = next((s for s in a.image.dynamic_symbols if s.name == name and s.defined), None)
    return s.value if s is not None else None


def lookup_sites(a: Analysis, name: str) -> tuple[int, ...]:
    """Every indirect branch through the module's GOT slot of the imported function `name`: its
    PLT entry, and calls and jumps through the slot itself (-fno-plt). JitError if there is
    none, or if the module can call the function in another way: it loads the slot as a value,
    or takes the PLT entry's address."""
    slots = {r.offset for r in a.image.relocations if r.symbol is not None and r.symbol.name == name}
    sites, plt = [], set()
    insns = a.dis.insns
    for k, insn in enumerate(insns):
        if insn.rip_ref not in slots:
            continue
        if insn.flow in (Flow.CALL, Flow.JMP) and insn.indirect:
            sites.append(insn.addr)
            if insn.flow is Flow.JMP:
                plt.add(insn.addr)
                if k and insns[k - 1].mnemonic == "endbr64" and insns[k - 1].end == insn.addr:
                    plt.add(insns[k - 1].addr)
        elif insn.addr in a.reachable:
            raise JitError(f"{insn.addr:#x} reads the address of {name}")
    if not sites:
        raise JitError(f"no call to {name}")
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if plt & taken:
        raise JitError(f"the module takes the address of {name}'s PLT entry {min(plt & taken):#x}")
    return tuple(sites)


def found(requests: list[ExecRequest]) -> str:
    """The requests with a constant PROT_EXEC, for a JitError's text."""
    return ", ".join(f"{r.func}(prot={r.prot}) at {r.site:#x}" for r in requests if r.constant_exec) or "none"


def function_of(a: Analysis, addr: int) -> tuple[int, int]:
    """The range of the FDE holding addr (a function, or one of its parts)."""
    fde = next((f for f in a.eh.frame_entries if f.code_start <= addr < f.end), None)
    return (fde.code_start, fde.end) if fde is not None else (addr, addr + 1)


def taken_functions(a: Analysis) -> tuple[int, ...]:
    """The functions whose address the module itself takes, by a relocation or an
    instruction (and by a scanned word in position-dependent code): code-pointer constants
    that start an FDE. Not every CK target: the loader's entry points are CK too, and ld 2.38
    and older set a library's e_entry to the start of .text, a cold part in Debian 11's and
    Rocky 9's builds (docs/cases.md JIT-6)."""
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if not a.image.is_position_independent:
        taken |= scanned_code_pointers(a.image, a.dis)
    starts = a.eh.function_starts
    return tuple(sorted(t for t, c in a.targets.classes.items() if c & TargetClass.CK and t in starts and t in taken))


def exported_functions(a: Analysis) -> tuple[int, ...]:
    """The module's exported functions that start an FDE: the addresses any other module can
    take (by a GOT slot read as a value)."""
    starts = a.eh.function_starts
    return tuple(sorted({s.value for s in a.image.dynamic_symbols if s.defined and s.is_function and s.value in starts}))


def code_labels(a: Analysis) -> tuple[int, ...]:
    """Code-pointer constants the module materializes itself that lie inside a function, not
    at its start: computed-goto labels (an interpreter's handlers), and the like."""
    taken = relocation_code_pointers(a.image) | instruction_code_pointers(a.image, a.dis, a.reachable)[0]
    if not a.image.is_position_independent:
        taken |= scanned_code_pointers(a.image, a.dis)
    fdes = sorted((f.code_start, f.end) for f in a.eh.frame_entries if f.end > f.code_start)
    starts = [lo for lo, _ in fdes]
    out = []
    for t, c in a.targets.classes.items():
        if not c & TargetClass.CK or t not in taken:
            continue
        k = bisect.bisect_right(starts, t) - 1
        if k >= 0 and fdes[k][0] < t < fdes[k][1]:
            out.append(t)
    return tuple(sorted(out))


# -- the entries --------------------------------------------------------------------------


PADDING = frozenset({"nop", "int3"})


class _Rules:
    """The entry rule (docs/design.md "JIT engines" item 2). Every member T of A is entered in
    one of these ways, or the module is no engine module. An entry of n bytes over T (n = 5, a
    `jmp rel32`; or 2, see 5) needs 1 to 3:
    1. known bytes: [T, T+n) are reachable decoded instructions of T's FDE; where the FDE ends
       sooner, the rest is alignment padding: nop or int3, in no FDE (functions of 1 to 4
       bytes in builds without endbr64; cases.md JIT-8). Padding the analysis reaches counts
       too: a function that ends in undefined behaviour falls through into it (JIT-22), and
       only translated code can do that, which never runs original bytes;
    2. no other entry starting in T+1..T+n-1. Direct branch targets and targets of other classes
       there do not matter: only translated code transfers to them, and translated code never
       runs original bytes (cases.md JIT-9);
    3. nothing reading the bytes: no relocated data pointer into T+1..T+n-1, no RIP-relative
       operand that reads [T, T+n), no address in it that the program loads and then reads
       through. A word in the data without a relocation is a number, not a pointer (cases.md
       JIT-10, also for fixed-address programs), and a `lea` alone computes an address and
       reads nothing (JIT-23).
    Where 5 bytes do not pass:
    4. a 2-byte `jmp X` or a `ret` that fails rule 1 gets no bytes. The jump runs natively and X
       gets the entry instead, with T's kind (forwarding; cases.md JIT-11). The return runs
       natively: it returns to its caller as the original does, and touches no shadow stack
       entry (cases.md JIT-15);
    5. anything else gets a 2-byte `jmp rel8` to an island within its reach: 5 bytes of padding,
       or of known instructions, that no entry uses and nothing reads, holding T's `jmp rel32`
       (cases.md JIT-21)."""

    def __init__(self, a: Analysis, zones: tuple[tuple[int, int], ...] = ()):
        self.a = a
        self.zones = zones
        self.fdes = sorted((f.code_start, f.end) for f in a.eh.frame_entries if f.end > f.code_start)
        self.starts = [lo for lo, _ in self.fdes]
        self.refs = relocation_code_pointers(a.image)
        self.data = instruction_code_pointers(a.image, a.dis, a.reachable)[1]
        self.rip: dict[int, list] = {}
        for insn in a.dis.insns:
            if insn.rip_ref is not None and insn.mnemonic != "lea":
                self.rip.setdefault(insn.rip_ref, []).append(insn)

    def fde(self, x: int) -> tuple[int, int] | None:
        k = bisect.bisect_right(self.starts, x) - 1
        return self.fdes[k] if k >= 0 and self.fdes[k][0] <= x < self.fdes[k][1] else None

    def known_bytes(self, t: int, size: int = ENTRY_SIZE) -> str | None:
        """Rule 1: None if [t, t+size) is code of t's FDE or padding after it, else why."""
        a, f = self.a, self.fde(t)
        if f is None:
            return "not inside an FDE"
        if not a.dis.is_boundary(t) or t not in a.reachable:
            return "not a decoded instruction"
        k, end, insns = a.dis.index_of(t), t, a.dis.insns
        while end < t + size and end < f[1]:
            if k >= len(insns) or insns[k].addr != end or end not in a.reachable:
                return f"its first {size} bytes are not decoded instructions"
            end = insns[k].end
            k += 1
        if end > f[1]:
            return "an instruction crosses its FDE's end"
        while end < t + size:  # alignment padding after the FDE
            if self.fde(end) is not None:
                return f"its first {size} bytes leave its FDE (another starts at {end:#x})"
            insn = a.dis.at(end)
            if insn is None or insn.mnemonic not in PADDING:
                return f"the bytes after its FDE are not padding ({insn.mnemonic if insn else 'not decoded'})"
            end = insn.end
        return None

    def read(self, t: int, size: int = ENTRY_SIZE) -> str | None:
        """Rule 3: None if nothing reads [t, t+size), else why."""
        for x in range(t, t + size):
            if x != t and x in self.refs:
                return f"a data pointer points into its first {size} bytes ({x:#x})"
            if x in self.data:
                return f"the program reads its first {size} bytes through a pointer ({x:#x})"
            for insn in self.rip.get(x, ()):
                return f"the instruction at {insn.addr:#x} reads its first {size} bytes ({x:#x})"
        return None

    def island(self, t: int, used: set[int]) -> int | None:
        """Rule 5: 5 bytes for t's `jmp rel32` that a `jmp rel8` at t reaches: the nearest in
        padding, else the nearest in known instructions. `used`: the bytes other entries take."""
        base = t + SHORT_SIZE
        near = sorted(range(base - 128, base + 128), key=lambda i: abs(i - base))
        for padding_only in (True, False):
            for i in near:
                if self.free(i, used, padding_only):
                    return i
        return None

    def free(self, i: int, used: set[int], padding_only: bool) -> bool:
        """[i, i+5) can hold an island."""
        for x in range(i, i + ENTRY_SIZE):
            insn = self.a.dis.containing(x)
            if insn is None or x in used or x in self.refs or any(lo <= x < hi for lo, hi in self.zones):
                return False
            if self.fde(x) is None:
                known = insn.mnemonic in PADDING
            else:
                known = not padding_only and insn.addr in self.a.reachable
            if not known:
                return False
        return self.read(i) is None

    def returns(self, t: int) -> bool:
        """Rule 4: t starts with a `ret`."""
        insn = self.a.dis.at(t)
        return insn is not None and insn.flow == Flow.RET and insn.mnemonic == "ret" and t in self.a.reachable

    def forward(self, t: int) -> int | None:
        """Rule 4: X if t starts with a 2-byte `jmp X`."""
        insn = self.a.dis.at(t)
        if insn is not None and insn.flow == Flow.JMP and not insn.indirect and insn.size == 2 and insn.target is not None:
            return insn.target
        return None


@dataclass(frozen=True)
class EntryPlan:
    functions: tuple[int, ...]  # entries with a gate
    labels: tuple[int, ...]  # entries jumping straight to the translation
    forwarded: tuple[tuple[int, int], ...]  # (T, X): rule 4
    native: tuple[int, ...]  # rule 4
    islands: tuple[tuple[int, int], ...]  # (T, I): rule 5


def plan_entries(a: Analysis, allowed: Allowed) -> EntryPlan:
    """How each member of A is entered; JitError if one of them can take no entry (the module
    is then no engine module: JIT code would fault there). Every member of A must be a
    code-pointer constant or an exported function."""
    if not allowed.functions and not allowed.labels:
        if allowed.resolvers:  # a module that only makes the memory and looks functions up
            return EntryPlan((), (), (), (), ())
        raise JitError("no allowed target")
    base = a.targets.of_class(TargetClass.CK) | set(exported_functions(a))
    outside = [t for t in (*allowed.functions, *allowed.labels) if t not in base]
    if outside:
        raise JitError(f"allowed target {outside[0]:#x} is no code-pointer constant")
    rules = _Rules(a, allowed.zones)
    kind = {**dict.fromkeys(allowed.labels, "label"), **dict.fromkeys(allowed.functions, "function")}
    forwarded: dict[int, int] = {}
    native: set[int] = set()
    for t in kind:
        if rules.known_bytes(t) is not None:
            x = rules.forward(t)
            if x is not None:
                forwarded[t] = x
            elif rules.returns(t):
                native.add(t)
    for x in {x for x in forwarded.values() if x in forwarded}:
        del forwarded[x]  # a jump to a jump: the second gets an entry of its own (rule 5)
    entries = {t: k for t, k in kind.items() if t not in forwarded and t not in native}
    for t, x in forwarded.items():
        if x not in native and entries.get(x) != "function":
            entries[x] = kind[t]
    starts = {*entries, *forwarded, *native}

    def refused(t: int, size: int) -> str | None:
        why = rules.known_bytes(t, size) or rules.read(t, size)
        other = next((y for y in range(t + 1, t + size) if y in starts), None)
        if why is None and other is not None:
            why = f"another entry starts in its first {size} bytes ({other:#x})"
        return why

    short = []
    used = {b for t in forwarded for b in (t, t + 1)} | native
    for t in sorted(entries):
        size, why = ENTRY_SIZE, refused(t, ENTRY_SIZE)
        if why is not None:
            size, still = SHORT_SIZE, refused(t, SHORT_SIZE)
            if still is not None:
                raise JitError(f"no entry at {t:#x}: {why}; {still}")
            short.append(t)
        used.update(range(t, t + size))
    islands = {}
    for t in short:
        i = rules.island(t, used)
        if i is None:
            raise JitError(f"no entry at {t:#x}: no room for a jump within reach of a 2-byte one")
        islands[t] = i
        used.update(range(i, i + ENTRY_SIZE))
    return EntryPlan(
        tuple(t for t in sorted(entries) if entries[t] == "function"),
        tuple(t for t in sorted(entries) if entries[t] == "label"),
        tuple(sorted(forwarded.items())),
        tuple(sorted(native)),
        tuple(sorted(islands.items())),
    )


def with_entries(image, data: bytes, stubs: dict[int, int], islands: dict[int, int] | None = None) -> bytes:
    """The file's bytes with each allowed target's entry written: the only change to a copy's
    original code. `stubs`: target -> its gate stub, or a label's translation; the `jmp` to it
    (e9 rel32) is over the target's first 5 bytes, or at its island with a `jmp` there (eb
    rel8) over the target's first 2."""
    out = bytearray(data)
    islands = islands or {}

    def write(t: int, opcode: bytes, to: int, width: int) -> None:
        size = 1 + width
        off, end, rel = image.vaddr_to_offset(t), image.vaddr_to_offset(t + size - 1), to - (t + size)
        half = 1 << (8 * width - 1)
        if off is None or end != off + size - 1 or not -half <= rel < half:
            raise JitError(f"no room for an entry at {t:#x}")
        out[off : off + size] = opcode + rel.to_bytes(width, "little", signed=True)

    for t, stub in sorted(stubs.items()):
        place = islands.get(t, t)
        write(place, b"\xe9", stub, 4)
        if place != t:
            write(t, b"\xeb", place, 1)
    return bytes(out)
