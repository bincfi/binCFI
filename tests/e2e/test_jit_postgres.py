# SPDX-License-Identifier: BSD-2-Clause
"""The postgres-llvm engine (docs/design.md "JIT engines", v3) on a stand-in with PostgreSQL's
structure, whole process and in deny mode: a program `postgres`, a libLLVM (the memory and the
lookups by name), a JIT provider and an extension (both export Pg_magic_func), and a library
outside the engine whose functions generated code finds by name. The real PostgreSQL:
tests/e2e/test_jit_system.py."""

from __future__ import annotations

import shutil
import subprocess

import pytest
from tests.system import DL_LIBS

from bincfi import jit
from bincfi.analysis.module import analyze
from bincfi.elf import ElfImage
from bincfi.jit import optin

DENY = {"BINCFI_UNINSTRUMENTED": "deny"}
pytestmark = pytest.mark.skipif(shutil.which("g++") is None, reason="needs gcc and g++")

LLVM = r"""
#include <dlfcn.h>
#include <sys/mman.h>
#include <system_error>
namespace llvm { namespace sys {
struct MemoryBlock { void *p; unsigned long n; };
struct Memory { static std::error_code protectMappedMemory(const MemoryBlock &, unsigned); };
__attribute__((noinline)) std::error_code Memory::protectMappedMemory(const MemoryBlock &b, unsigned prot) {
    int r = mprotect(b.p, b.n, prot);
    __asm__ volatile("" : "+r"(r));
    return r ? std::error_code(1, std::generic_category()) : std::error_code();
}
}}
extern "C" {
int llvm_protect(void *p, unsigned long n) {
    llvm::sys::MemoryBlock b{p, n};
    return !!llvm::sys::Memory::protectMappedMemory(b, PROT_READ | PROT_EXEC);
}
/* another request in the same library: not the engine's */
int llvm_other(void *p, unsigned long n) { int r = mprotect(p, n, PROT_READ | PROT_EXEC); __asm__ volatile("" : "+r"(r)); return r; }
static void *all;
void *llvm_find(const char *s) { /* a call, as SearchForAddressOfSymbol */
    if (!all) all = dlopen(0, RTLD_LAZY);
    void *r = dlsym(all, s);
    __asm__ volatile("" : "+r"(r));
    return r;
}
void *llvm_find_in(void *h, const char *s) { return dlsym(h, s); } /* a tail jump, as getAddressOfSymbol */
}
"""

PROVIDER = r"""
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
void Pg_magic_func(void) {}
extern int llvm_protect(void *, unsigned long);
static unsigned char *call(unsigned char *c, uint64_t f) {
    *c++ = 0x48, *c++ = 0xb8; memcpy(c, &f, 8); c += 8; *c++ = 0xff, *c++ = 0xd0; return c;
}
/* long code(long x) { for each f: x = f(x); return x; } */
long (*generate(void **f, int n))(long) {
    unsigned char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *c = p;
    *c++ = 0x53;                                          /* push %rbx: the stack is aligned */
    for (int i = 0; i < n; i++) {
        c = call(c, (uint64_t)f[i]);
        *c++ = 0x48, *c++ = 0x89, *c++ = 0xc7;            /* mov %rax, %rdi */
    }
    if (!n) *c++ = 0x48, *c++ = 0x89, *c++ = 0xf8;        /* mov %rdi, %rax */
    *c++ = 0x5b, *c++ = 0xc3;
    if (llvm_protect(p, 4096)) return 0;
    return (long (*)(long))p;
}
"""

EXTENSION = r"""
void Pg_magic_func(void) {}
long ext_twice(long x) { return 2 * x; }                   /* found by name */
static long param(long x) { return x + 5; }                /* its address is embedded */
long (*ext_param(void))(long) { return param; }
"""

OUTSIDE = r"""
#include <math.h>
long outside_data = 7;
long outside_inc(long x) { return x + 1; }
long outside_two(long x) { return outside_inc(x) + outside_inc(0); }
long outside_calls(long (*f)(long), long x) { return f(x); } /* a library calls what it is given */
#define F(n) long many_##n(long x) { return x + n; }
#define T(n) F(n##0) F(n##1) F(n##2) F(n##3) F(n##4) F(n##5) F(n##6) F(n##7) F(n##8) F(n##9)
T(1) T(2) T(3) T(4) T(5) T(6) T(7) T(8) T(9) T(10) T(11) T(12) T(13) T(14) T(15) T(16) T(17) T(18) T(19) T(20)
"""

PROGRAM = r"""
#include <dlfcn.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
typedef long (*fn)(long);
extern int llvm_other(void *, unsigned long);
extern void *llvm_find(const char *), *llvm_find_in(void *, const char *);
extern long outside_calls(fn, long);
void PostgresMain(void) {}
void load_external_function(void) {}
static sigjmp_buf jb;
static fn deep;
long pg_add(long x) { return x + 100; }                      /* found by name */
long pg_error(long x) { siglongjmp(jb, (int)x); }            /* an SQL error out of generated code */
long pg_nest(long x) { return deep(x) + 1000; }              /* generated code -> static -> generated code */
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "run";
    void *prov = dlopen("llvmjit.so", RTLD_NOW), *ext = dlopen("ext.so", RTLD_NOW), *self = dlopen(0, RTLD_NOW);
    if (!prov || !ext) { puts(dlerror()); return 2; }
    fn (*generate)(void **, int) = (fn (*)(void **, int))dlsym(prov, "generate");
    fn (*ext_param)(void) = (fn (*)(void))dlsym(ext, "ext_param");
    if (!strcmp(mode, "other")) {
        void *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        printf("%d\n", llvm_other(p, 4096));
        return 0;
    }
    void *f[] = {llvm_find("pg_add"), dlsym(ext, "ext_twice"), ext_param(), llvm_find("outside_two"),
                 llvm_find_in(self, "outside_inc"), llvm_find("labs")};
    fn code = generate(f, 6);
    if (!code) { puts("refused"); return 0; }
    printf("%ld\n", code(1));                                /* ((1+100)*2+5)+1+1+1 */
    if (!strcmp(mode, "callback")) return (int)outside_calls(code, 1); /* a library outside calls it */
    if (*(long *)llvm_find("outside_data") != 7) return 3;   /* data keeps its address */
    if (llvm_find("outside_inc") != llvm_find("outside_inc") || llvm_find("no_such_name")) return 4;
    printf("%ld\n", ((fn)llvm_find("outside_inc"))(41));     /* a module of the engine calls a stub */
    deep = code;
    void *n[] = {llvm_find("pg_nest")};
    printf("%ld\n", generate(n, 1)(1));
    void *e[] = {llvm_find("pg_error")};
    fn err = generate(e, 1);
    for (int i = 0; i < 1000; i++) if (!sigsetjmp(jb, 0)) err(3);
    void *m[190]; char name[32]; long want = 0;             /* more than one block of stubs */
    for (int i = 0; i < 190; i++) { sprintf(name, "many_%d", i + 10); m[i] = llvm_find(name); want += i + 10; }
    fn many = generate(m, 190);
    printf("%d\n", many(0) == want);
    static fn live[3000];                                    /* each a zone: more than the GTT's first size */
    for (int i = 0; i < 3000; i++) {
        void *one[] = {f[i % 6]};
        if (!(live[i] = generate(one, 1))) { printf("refused at %d\n", i); return 5; }
        mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); /* the zones do not touch */
    }
    long sum = 0;
    for (int i = 0; i < 3000; i++) sum += live[i](i);
    printf("%ld\n", sum);
    for (int i = 0; i < 3000; i += 2) munmap((void *)live[i], 4096);
    fflush(stdout);
    pid_t c = fork();                                        /* a parallel worker */
    if (!c) { sum = 0; for (int i = 1; i < 3000; i += 2) sum += live[i](i) + generate(f, 6)(i); printf("%ld\n", sum); fflush(stdout); _exit(0); }
    int st; waitpid(c, &st, 0);
    printf("%d\n", st);
    return 0;
}
"""


@pytest.fixture(scope="module")
def pg(cfi_runtime, tmp_path_factory):
    d = tmp_path_factory.mktemp("pg")
    for name, text in (("llvm.cc", LLVM), ("prov.c", PROVIDER), ("ext.c", EXTENSION), ("out.c", OUTSIDE), ("main.c", PROGRAM)):
        (d / name).write_text(text)

    def build(*cmd):
        subprocess.run([str(c) for c in cmd], check=True, cwd=d)

    so = ["-O2", "-fPIC", "-shared", "-w"]
    build("g++", *so, "-Wl,-soname,libLLVM.so.99.1", "-o", "libLLVM.so.99.1", "llvm.cc", *DL_LIBS)
    (d / "noplt").mkdir()
    build("g++", *so, "-fno-plt", "-Wl,-soname,libLLVM.so.99.1", "-o", "noplt/libLLVM.so.99.1", "llvm.cc", *DL_LIBS)
    build("gcc", *so, "-Wl,-soname,liboutside.so", "-o", "liboutside.so", "out.c")
    build("gcc", *so, "-o", "ext.so", "ext.c")
    build("gcc", *so, "-o", "llvmjit.so", "prov.c", "./libLLVM.so.99.1", f"-Wl,-rpath,{d}")
    for sub, name in (("on", "postgres"), ("off", "postgres"), ("on", "other")):
        (d / sub).mkdir(exist_ok=True)
        # all three differ, so each has a build-id and a store copy of its own
        build("gcc", "-O2", "-w", "-rdynamic", f"-Wl,--defsym=which_{sub}_{name}=0", "-o", d / sub / name, "main.c",
              "./libLLVM.so.99.1", "./liboutside.so", f"-Wl,-rpath,{d}", "-Wl,--no-as-needed", "-lm", *DL_LIBS)
    for prog in (d / "on" / "postgres", d / "off" / "postgres", d / "on" / "other"):
        cfi_runtime.put_dependencies(prog)
        cfi_runtime.put(prog)
    for m in ("llvmjit.so", "ext.so", "noplt/libLLVM.so.99.1"):
        cfi_runtime.put(d / m)
    optin.write(cfi_runtime.store, d / "on" / "postgres", ["postgres-llvm"])
    optin.apply(cfi_runtime.store, ElfImage.from_path(d / "on" / "postgres").build_id)
    yield d
    optin.write(cfi_runtime.store, d / "on" / "postgres", [])


def test_modules_of_the_engine(pg):
    """What each module gets: entries at exported and address-taken functions in the program and
    in modules with Pg_magic_func; the one allocation site and the lookups in libLLVM, which has
    no entry; nothing in a library outside, nor in another program that loads libLLVM."""
    def of(path):
        a = analyze(ElfImage.from_path(path))
        jm, report = jit.identify(a)
        return a, jm, report

    a, jm, report = of(pg / "on" / "postgres")
    syms = {s.name: s.value for s in a.image.dynamic_symbols if s.defined}
    assert jm is not None and jm.engine.name == "postgres-llvm" and not jm.requesters, report
    assert {syms["pg_add"], syms["pg_error"], syms["pg_nest"]} <= set(jm.entries)
    a, jm, report = of(pg / "ext.so")
    syms = {s.name: s.value for s in a.image.dynamic_symbols if s.defined}
    assert jm is not None and syms["ext_twice"] in jm.entries, report
    assert set(jm.entries) - set(syms.values()), "the static function whose address the module takes"
    a, jm, report = of(pg / "libLLVM.so.99.1")
    assert jm is not None and len(jm.requesters) == 1 and jm.resolvers and not jm.opened, report
    assert of(pg / "llvmjit.so")[1] is not None
    assert of(pg / "liboutside.so")[1] is None and of(pg / "on" / "other")[1] is None


def test_generated_code(cfi_runtime, pg):
    prog = pg / "on" / "postgres"
    native = subprocess.run([prog], capture_output=True, timeout=60)
    assert native.returncode == 0 and native.stdout.startswith(b"210\n42\n1210\n1\n"), native
    r = cfi_runtime.run([prog], env=cfi_runtime.env(**DENY))
    assert (r.returncode, r.stdout, r.stderr) == (0, native.stdout, b""), r


def test_lookups_without_a_plt(cfi_runtime, pg):
    """libLLVM built with -fno-plt: it calls and tail-jumps through dlsym's GOT slot itself."""
    a = analyze(ElfImage.from_path(pg / "noplt" / "libLLVM.so.99.1"))
    jm, report = jit.identify(a)
    assert jm is not None and {a.dis.at(r).mnemonic for r in jm.resolvers} == {"call", "jmp"}, report
    env = {"LD_LIBRARY_PATH": str(pg / "noplt")}
    r = cfi_runtime.run([pg / "on" / "postgres"], env=cfi_runtime.env(**DENY, **env))
    assert r.returncode == 0 and r.stdout.startswith(b"210\n42\n1210\n1\n") and r.stderr == b"", r


@pytest.mark.parametrize("flags, why", [([], "address"), (["-fno-plt"], "address"), (None, "no call to dlsym")])
def test_every_lookup_is_seen_or_the_module_is_refused(pg, tmp_path, flags, why):
    """A libLLVM that could look a function up in a way the rewriter does not see gets no engine:
    it passes `dlsym` on as a pointer, or does not call it at all."""
    src = tmp_path / "llvm.cc"
    if flags is None:
        src.write_text(LLVM.replace("dlsym(", "no_lookup(").replace("namespace llvm {", "static void *no_lookup(void *, const char *) { return 0; }\nnamespace llvm {", 1))
    else:
        src.write_text(LLVM + 'extern "C" void *llvm_dlsym(void) { return (void *)dlsym; }\n')
    lib = tmp_path / "libLLVM.so.99.1"
    subprocess.run(["g++", "-O2", "-fPIC", "-shared", "-w", *(flags or []), "-Wl,-soname,libLLVM.so.99.1", "-o", lib, src, *DL_LIBS], check=True)
    jm, report = jit.identify(analyze(ElfImage.from_path(lib)))
    assert jm is None and why in report, report


def test_enable_remakes_modules_loaded_at_run_time(cfi_runtime, pg, tmp_path, capsys):
    """`jit enable` makes the store's copies of llvmjit.so, extensions and libLLVM again if an older
    binCFI made them without the engine: `postgres` loads them with dlopen, so its
    dependencies do not name them."""
    from bincfi import abi, store
    from bincfi.cli import main
    from bincfi.jit.emit import HEADER_JIT
    from bincfi.rewrite.sites import RewrittenModule

    root = tmp_path / "store"
    other = pg / "noplt" / "libLLVM.so.99.1"  # as another version of LLVM, which this PostgreSQL does not load
    mods = [pg / "ext.so", pg / "llvmjit.so", other]
    for path in mods:
        copy = store.put(root, path)
        m = RewrittenModule.from_path(copy)
        data = bytearray(copy.read_bytes().replace(abi.made_by().encode(), b"binCFI 0000000000000000"))
        data[m.header_offset + HEADER_JIT : m.header_offset + HEADER_JIT + 4] = bytes(4)
        copy.write_bytes(data)
    assert main(["jit", "enable", str(pg / "on" / "postgres"), "--store", str(root)]) == 0
    out = capsys.readouterr().out
    assert "postgres-llvm enabled" in out, out
    assert [f"store copy of {p}: made again" in out for p in mods] == [True, True, False], out
    assert [RewrittenModule.from_path(store.lookup(root, p)).header_u32(HEADER_JIT) for p in mods] == [5, 5, 0]


def test_a_library_outside_cannot_enter_generated_code(cfi_runtime, pg):
    r = cfi_runtime.run([pg / "on" / "postgres", "callback"], env=cfi_runtime.env(**DENY))
    assert r.returncode == -6 and b"CFI violation" in r.stderr, r


def test_only_the_verified_request(cfi_runtime, pg):
    r = cfi_runtime.run([pg / "on" / "postgres", "other"], env=cfi_runtime.env(**DENY))
    assert (r.returncode, r.stdout) == (0, b"-1\n") and b"denied: executable memory" in r.stderr, r


def test_not_opted_in(cfi_runtime, pg):
    r = cfi_runtime.run([pg / "off" / "postgres"], env=cfi_runtime.env(**DENY))
    assert (r.returncode, r.stdout) == (0, b"refused\n"), r
    assert b"bincfi jit enable" in r.stderr and b"denied: executable memory" in r.stderr, r


def test_another_program_cannot_be_opted_in(cfi_runtime, pg):
    """The engine is PostgreSQL's use of LLVM: `jit enable` refuses any other program, and the
    loader refuses its request even with the opt-in word set."""
    prog = pg / "on" / "other"
    with pytest.raises(ValueError, match="own program only"):
        optin.check(prog, ["postgres-llvm"])
    assert optin.engines_loaded(prog) == []
    optin.write(cfi_runtime.store, prog, ["postgres-llvm"])
    try:
        optin.apply(cfi_runtime.store, ElfImage.from_path(prog).build_id)
        r = cfi_runtime.run([prog], env=cfi_runtime.env(**DENY))
    finally:
        optin.write(cfi_runtime.store, prog, [])
        optin.apply(cfi_runtime.store, ElfImage.from_path(prog).build_id)
    assert (r.returncode, r.stdout) == (0, b"refused\n") and b"denied: executable memory" in r.stderr, r
    assert b"bincfi jit enable" not in r.stderr, "advice that cannot help"
