# SPDX-License-Identifier: BSD-2-Clause
"""V8 (Node.js 18 and later), whole process in deny mode (jit/engines/v8.py; docs/design.md
"JIT engines"; docs/cases.md JIT-7, JIT-16, JIT-17, JIT-26, JIT-30).

A stand-in libnode.so.109 passes the real engine's fact checks: V8's exported blob accessors
(the blob's address and its size, as Node 20 and later compile them), an embedded blob in its
text without FDE whose builtins it calls at addresses it computes from offsets, a builtin
calling a function the module takes the address of, RWX memory from an mmap (V8's code
space), and a SIGSEGV handler that sends a load trapping in the blob or in JIT code to a
landing builtin, as V8's WebAssembly trap handler does, and CheckStackGuardState, whose return
address V8 changes when it moved the regular expression's code that called it, and pkey_mprotect
looked up with dlsym and called through a variable, as Node 18 and 20 do. The program using it is opted in to
the v8 engine; a twin built from the same source with another build-id is not.
"""

from __future__ import annotations

import hashlib
import shutil
import signal
import subprocess

import pytest

from bincfi import jit
from bincfi.elf import ElfImage
from bincfi.jit import optin

LIBNODE = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

/* the embedded blob: V8's builtins, no FDE, entered at addresses computed from offsets */
__asm__(
    "    .text\n"
    "    .balign 64, 0xcc\n"
    "    .globl v8_blob\n"
    "    .hidden v8_blob\n"
    "v8_blob:\n" /* its start, a taken address (the accessor): a builtin never entered here */
    "    int3\n"
    "    .balign 32, 0xcc\n"
    ".Lb_entry:\n" /* JSEntry: calls the runtime function it is passed, adds 1 */
    "    push %rbp\n"
    "    mov %rsp, %rbp\n"
    "    mov %rdi, %rax\n"
    "    mov %rsi, %rdi\n"
    "    call *%rax\n"
    "    add $1, %rax\n"
    "    pop %rbp\n"
    "    ret\n"
    "    .balign 32, 0xcc\n"
    ".Lb_add1:\n"
    "    lea 1(%rdi), %rax\n"
    "    ret\n"
    "    .balign 32, 0xcc\n"
    ".Lb_load:\n" /* a WebAssembly load: traps on a guard page */
    "    mov (%rdi), %rax\n"
    "    ret\n"
    "    .balign 32, 0xcc\n"
    ".Lb_landing:\n" /* the trap handler's landing pad */
    "    mov $-7, %rax\n"
    "    ret\n"
    "    .balign 32, 0xcc\n"
    "v8_blob_end:\n"
    "    .section .rodata\n"
    "    .balign 4\n"
    "    .globl v8_blob_size, v8_offsets\n"
    "    .hidden v8_blob_size, v8_offsets\n"
    "v8_blob_size:\n"
    "    .long v8_blob_end - v8_blob\n"
    "v8_offsets:\n"
    "    .long .Lb_entry - v8_blob, .Lb_add1 - v8_blob, .Lb_load - v8_blob, .Lb_landing - v8_blob\n"
    "    .text\n");

extern const unsigned char v8_blob[] __attribute__((visibility("hidden")));
extern const unsigned int v8_blob_size __attribute__((visibility("hidden")));
extern const unsigned int v8_offsets[] __attribute__((visibility("hidden")));
enum { B_ENTRY, B_ADD1, B_LOAD, B_LANDING };

const void *blob_code(void) __asm__("_ZN2v88internal23DefaultEmbeddedBlobCodeEv");
unsigned int blob_code_size(void) __asm__("_ZN2v88internal27DefaultEmbeddedBlobCodeSizeEv");
const void *blob_code(void) { return v8_blob; }
unsigned int blob_code_size(void) { return v8_blob_size; }

static void *builtin(int i) { return (void *)((const unsigned char *)blob_code() + v8_offsets[i]); }

static long rt_twice(long x) { return 2 * x; } /* a runtime function: its address is taken */

/* stack_guard(slot, to): V8's CheckStackGuardState, which JIT code calls: the code that called it
   moved, so it changes its return address (at slot) to `to`. rt_move: the same change by another
   function JIT code may call. leave(to): static code, which calls stack_guard itself. */
long stack_guard(long *slot, long to) __asm__("_ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm");
long rt_move(long *slot, long to);
long leave(long to);
__asm__(".text\n.p2align 4\n.globl _ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm\n"
        ".type _ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm, @function\n"
        "_ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm:\n.cfi_startproc\nmov %rsi, (%rdi)\nmov $5, %eax\nret\n.cfi_endproc\n"
        ".size _ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm, .-_ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm\n"
        ".p2align 4\n.hidden rt_move, leave\n.globl rt_move, leave\n.type rt_move, @function\n"
        "rt_move:\n.cfi_startproc\nmov %rsi, (%rdi)\nmov $5, %eax\nret\n.cfi_endproc\n.size rt_move, .-rt_move\n"
        ".p2align 4\n.type leave, @function\n"
        "leave:\n.cfi_startproc\nmov %rdi, %rsi\nlea -8(%rsp), %rdi\ncall _ZN2v88internal23RegExpMacroAssemblerX6420CheckStackGuardStateEPmmmm@PLT\nret\n.cfi_endproc\n.size leave, .-leave\n.p2align 4\n");

/* a regular expression's code: calls f(&its return address, to) */
static const unsigned char REGEXP[] = {
    0x48, 0x89, 0xf8,             /* mov %rdi, %rax   (f; to is in %rsi) */
    0x48, 0x8d, 0x7c, 0x24, 0xf8, /* lea -8(%rsp), %rdi */
    0xff, 0xd0,                   /* call *%rax */
    0x0f, 0x0b,                   /* ud2: the code has moved from here */
};
static const unsigned char MOVED[] = {0x48, 0x83, 0xc0, 0x01, 0xc3}; /* add $1, %rax; ret */

static __attribute__((noinline)) long c_load(volatile long *p) { return *p; }

static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void)sig, (void)si;
    ((ucontext_t *)ctx)->uc_mcontext.gregs[REG_RIP] = (greg_t)builtin(B_LANDING);
}

/* WebAssembly's code space on a CPU with protection keys, in Node 18 and 20: pkey_mprotect, looked
   up by name once and called through a variable */
typedef int (*pkey_fn)(void *, size_t, int, int);
static pkey_fn pkey_var;
__attribute__((noinline)) void pkey_init(void) {
    void *f = dlsym(RTLD_DEFAULT, "pkey_mprotect");
    if (f) pkey_var = (pkey_fn)f;
}
static __attribute__((noinline)) int set_permissions(void *p, size_t n, int perm, int key) {
    if (!pkey_var) __builtin_trap();
    int prot = perm == 3 ? PROT_READ | PROT_WRITE | PROT_EXEC : PROT_NONE;
    int r = pkey_var(p, n, prot, key);
    return r ? -errno : 0;
}
/* the same request by another call of this module, through a pointer it is given */
__attribute__((noinline)) int pkey_other(pkey_fn f, void *p) {
    int r = f(p, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, -1);
    return r ? -errno : 0;
}

/* 6 if the code space is made and its code runs, else -errno. Key -1: glibc makes it an mprotect,
   which works on any CPU; key 0 is the system call itself, which fails without protection keys */
static long wasm(int key) {
    unsigned char *code = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(code, "\x48\x8d\x47\x01\xc3", 5); /* lea 1(%rdi), %rax; ret */
    pkey_init();
    int r = set_permissions(code, 4096, 3, key);
    return r ? r : ((long (*)(long))code)(5);
}

long node_run(const char *mode) {
    if (!strcmp(mode, "pkey")) return wasm(-1);
    if (!strcmp(mode, "pkey-0")) return wasm(0);
    long (*entry)(long (*)(long), long) = builtin(B_ENTRY);
    if (!strcmp(mode, "call")) return entry(rt_twice, 20);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    long *guard = mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!strcmp(mode, "trap")) return ((long (*)(long *))builtin(B_LOAD))(guard);
    if (!strcmp(mode, "bad-trap")) return c_load(guard); /* ordinary code sent to the landing pad */
    unsigned char *code = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) return -1;
    memcpy(code, "\xff\xe6", 2);              /* jmp *%rsi: into the blob */
    memcpy(code + 16, "\x48\x8b\x07\xc3", 4); /* mov (%rdi), %rax; ret */
    memcpy(code + 64, REGEXP, sizeof REGEXP);
    memcpy(code + 256, MOVED, sizeof MOVED);
    long (*regexp)(long (*)(long *, long), long) = (void *)(code + 64), (*volatile stat)(long) = leave;
    if (!strcmp(mode, "moved")) {
        long s = 0;
        for (int i = 0; i < 1000; i++) s += regexp(stack_guard, (long)(code + 256));
        return s;
    }
    if (!strcmp(mode, "moved-other")) return regexp(rt_move, (long)(code + 256));
    if (!strcmp(mode, "moved-out")) return regexp(stack_guard, (long)rt_twice);
    if (!strcmp(mode, "moved-blob")) return regexp(stack_guard, (long)builtin(B_LANDING));
    if (!strcmp(mode, "moved-static")) return stat((long)(code + 256));
    if (!strcmp(mode, "jit")) return ((long (*)(long, void *))code)(5, builtin(B_ADD1));
    if (!strcmp(mode, "jit-trap")) return ((long (*)(long *))(code + 16))(guard);
    return -2;
}
"""

MAIN = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
long node_run(const char *mode);
typedef int (*pkey_fn)(void *, size_t, int, int);
int pkey_other(pkey_fn f, void *p);
#ifdef PLAIN
__attribute__((used)) static const char variant[] = "plain";
#endif
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "call";
    if (!strncmp(mode, "other", 5)) {
        pkey_fn f = (pkey_fn)dlsym(RTLD_DEFAULT, "pkey_mprotect");
        void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        int r = strcmp(mode, "other-program") ? pkey_other(f, p) : f(p, 4096, PROT_READ | PROT_EXEC, -1) ? -errno : 0;
        printf("%d\n", r);
        return 0;
    }
    printf("%ld\n", node_run(mode));
    return 0;
}
"""

needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
DENY = {"BINCFI_UNINSTRUMENTED": "deny"}
NOT_OPTED_IN = b"note: a JIT engine's own code runs only in a program opted in to it"


@pytest.fixture(scope="module")
def node(cfi_runtime, tmp_path_factory):
    """`node`: opted in to v8; `plain`: the same source, another build-id, not opted in."""
    if shutil.which("gcc") is None:
        pytest.skip("needs gcc")
    d = tmp_path_factory.mktemp("v8")
    (d / "libnode.c").write_text(LIBNODE)
    (d / "main.c").write_text(MAIN)
    lib = d / "libnode.so.109"
    subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-Wl,-soname,libnode.so.109", "-o", lib, d / "libnode.c", "-ldl"], check=True)
    out = {"dir": d, "lib": lib}
    for name, extra in (("node", []), ("plain", ["-DPLAIN"])):
        out[name] = d / name
        subprocess.run(["gcc", "-O2", *extra, "-o", out[name], d / "main.c", lib, f"-Wl,-rpath,{d}", "-ldl"], check=True)
        cfi_runtime.put_dependencies(out[name])
        cfi_runtime.put(out[name])
    assert ElfImage.from_path(out["node"]).build_id != ElfImage.from_path(out["plain"]).build_id
    out["hashes"] = {p: digest(p) for p in (out["node"], out["plain"], lib)}
    optin.write(cfi_runtime.store, out["node"], ["v8"])
    optin.apply(cfi_runtime.store, ElfImage.from_path(out["node"]).build_id)
    yield out
    optin.write(cfi_runtime.store, out["node"], [])


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cfi_runtime, prog, *args):
    return cfi_runtime.run([prog, *args], env=cfi_runtime.env(**DENY))


@needs_gcc
def test_stand_in_is_the_engine(node):
    from bincfi.analysis.module import analyze

    a = analyze(ElfImage.from_path(node["lib"]))
    jm, report = jit.identify(a)
    assert jm is not None and jm.engine.name == "v8" and len(jm.requesters) == 2, report  # mmap, pkey_mprotect
    blob = next(s for s in a.image.static_symbols if s.name == "v8_blob").value
    end = next(s for s in a.image.static_symbols if s.name == "v8_blob_end").value
    assert jm.zones == ((blob, end),), report
    assert not [t for t in jm.entries if blob <= t < end], report
    guard = next(s for s in a.image.dynamic_symbols if "CheckStackGuardState" in s.name)
    assert len(jm.moved) == 1 and guard.value < jm.moved[0] < guard.value + guard.size, report
    assert "1 return may follow moved JIT code" in report
    assert "2 allocation sites; 1 of them pkey_mprotect, looked up by name" in report


def table_keys(copy) -> set[int]:
    """The keys of a rewritten copy's RET and CALL tables (rewrite/emit.py: header offsets 16
    and 24, module-relative; {u32 key, u32 translation} slots)."""
    from bincfi.rewrite.sites import RewrittenModule

    m = RewrittenModule.from_path(copy)
    keys = set()
    for at in (16, 24):
        table, log2 = m.header_u32(at), m.header_u32(at + 4)
        keys |= {k for k in (m.image.read_u32(table + 8 * i) for i in range(1 << log2)) if k}
    return keys


@needs_gcc
def test_no_table_leads_into_the_blob(cfi_runtime, node):
    """docs/cases.md JIT-19: the module takes the blob's start (the accessor's `lea`), a CK
    target, but the copy's tables hold no address in the blob: a lookup there takes the static
    zone's path (natively, opted in), never the blob's translation."""
    from bincfi.analysis.module import analyze
    from bincfi.analysis.targets import TargetClass

    blob = next(s for s in ElfImage.from_path(node["lib"]).static_symbols if s.name == "v8_blob").value
    end = next(s for s in ElfImage.from_path(node["lib"]).static_symbols if s.name == "v8_blob_end").value
    assert analyze(ElfImage.from_path(node["lib"])).targets.classes.get(blob, 0) & TargetClass.CK
    keys = table_keys(cfi_runtime.put(node["lib"]))
    assert keys and not [k for k in keys if blob <= k < end]


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("call", b"41\n"),  # module -> blob (computed address) -> runtime function -> blob -> module
        ("jit", b"6\n"),  # module -> JIT code -> blob
        ("trap", b"-7\n"),  # a load in the blob traps; the handler resumes at the blob's landing pad (V8 12)
        ("jit-trap", b"-7\n"),  # a load in JIT code traps; the same landing pad
        ("pkey", b"6\n"),  # code in memory that pkey_mprotect, found by name, made executable (Node 18 and 20)
        ("moved", b"6000\n"),  # JIT code moved while CheckStackGuardState ran: its return address follows
    ],
)
@needs_gcc
def test_opted_in_program_runs_the_blob(cfi_runtime, node, mode, expected):
    native = subprocess.run([node["node"], mode], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) == (0, expected), native
    r = run(cfi_runtime, node["node"], mode)
    assert (r.returncode, r.stdout, r.stderr) == (0, expected, b""), r


@needs_gcc
def test_pkey_mprotect_reaches_the_kernel(cfi_runtime, node):
    """docs/cases.md JIT-30: V8's request goes to the kernel, whose answer depends on the CPU: the code
    runs where it has protection keys, EINVAL elsewhere. A refusal by binCFI would be EACCES."""
    native = subprocess.run([node["node"], "pkey-0"], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) in ((0, b"6\n"), (0, b"-22\n")), native
    r = run(cfi_runtime, node["node"], "pkey-0")
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r


@pytest.mark.parametrize("prog, mode", [("node", "other-program"), ("node", "other-call"), ("plain", "pkey")])
@needs_gcc
def test_pkey_mprotect_from_elsewhere(cfi_runtime, node, prog, mode):
    """docs/cases.md JIT-30: only V8's own call is an allocation site. The same request stays
    refused from the program, from another call in libnode, and in a program not opted in."""
    native = subprocess.run([node[prog], mode], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) == (0, b"6\n" if mode == "pkey" else b"0\n"), native
    r = run(cfi_runtime, node[prog], mode)
    assert (r.returncode, r.stdout) == (0, b"-13\n") and b"denied: executable memory outside any module" in r.stderr, r


@needs_gcc
def test_handler_resuming_ordinary_code_in_the_blob(cfi_runtime, node):
    """A handler moving a fault of the module's ordinary code into the blob gains a transfer
    no code makes: a violation (C5 allows engine code to engine code only)."""
    native = subprocess.run([node["node"], "bad-trap"], capture_output=True, timeout=60)
    assert (native.returncode, native.stdout) == (0, b"-7\n"), native
    r = run(cfi_runtime, node["node"], "bad-trap")
    assert r.returncode == -signal.SIGABRT and b"CFI violation: rt_sigreturn into JIT code" in r.stderr, r


@pytest.mark.parametrize(
    "mode",
    [
        "moved-other",  # another function JIT code calls, its return address changed to JIT code
        "moved-out",  # CheckStackGuardState's own, changed to static code
        "moved-blob",  # changed to a builtin: V8 moves JIT code, never its blob
        "moved-static",  # CheckStackGuardState called by static code, its return address changed to JIT code
    ],
)
@needs_gcc
def test_return_address_changed_otherwise(cfi_runtime, node, mode):
    """docs/cases.md JIT-26: the shadow stack follows a changed return address only in
    CheckStackGuardState, from JIT code to JIT code; any other change is a violation."""
    r = run(cfi_runtime, node["node"], mode)
    assert r.returncode == -signal.SIGABRT and b"CFI violation: ret (return address changed; shadow stack)" in r.stderr, r


@needs_gcc
def test_program_not_opted_in(cfi_runtime, node):
    """Not opted in: the blob is the module's original code, not executable; the first call
    into it is a violation, with a note saying what to do."""
    r = run(cfi_runtime, node["plain"], "call")
    # the call into the blob: a tail call (GCC 13 and later) or a call
    assert r.returncode == -signal.SIGABRT and (b"CFI violation: tail call at" in r.stderr or b"CFI violation: icall at" in r.stderr), r
    assert r.stderr.count(NOT_OPTED_IN) == 1, r


@needs_gcc
def test_originals_unchanged(node):
    """The stand-in and the programs were only read (each e2e test checks it)."""
    assert {p: digest(p) for p in node["hashes"]} == node["hashes"]
