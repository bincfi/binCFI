# SPDX-License-Identifier: BSD-2-Clause
"""RW-11: compiler-generated indirect calls, returns and lld PLTs in stripped binaries."""

import shutil
import signal
import subprocess

import pytest

from bincfi.analysis.targets import BranchKind
from bincfi.rewrite.rewriter import rewrite
from tests.e2e.harness import compare_programs, hash_files

C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
typedef int (*fn)(int);
static int square(int n) { return n*n; }
static int twice(int n) { return n+n; }
static int data;
__attribute__((noinline)) static int tail(fn f, int n) { return f(n); }
static void hijacked(void) { puts("hijacked"); exit(0); }
__attribute__((noinline)) static void smash(void) { ((void *volatile *)__builtin_frame_address(0))[1] = (void *)hijacked; }
int main(int argc, char **argv) {
    fn f = argc == 1 ? twice : square;
    if (argc > 1 && argv[1][0] == 'r') smash();
    if (argc > 1 && argv[1][0] == 'x') f = (fn)&data;
    if (argc > 1 && argv[1][0] == 'y') f = (fn)dlsym(RTLD_DEFAULT, "stdout");
    if (argc > 1 && argv[1][0] == 'z') f = (fn)dlsym(RTLD_DEFAULT, "abs");
    if (!f) return 2;
    printf("%d %d\n", f(7), tail(f, -7));
}
"""

CPP = r"""
#include <cstdio>
struct Base { virtual int apply(int) = 0; };
struct A : Base { int apply(int v) override { return v + 1; } };
struct B : Base { int apply(int v) override { throw v; } };
__attribute__((noinline)) int invoke(Base& b) {
    try { return b.apply(41); } catch (int n) { return n + 2; }
}
int main() {
    A a;
    B b;
    std::printf("%d %d\n", invoke(a), invoke(b));
}
"""

BUILDS = {
    "clang": ("clang", "-mretpoline"),
    "gcc": ("gcc", "-fcf-protection=none", "-mindirect-branch=thunk", "-mfunction-return=thunk"),
    "gcc-inline": ("gcc", "-fcf-protection=none", "-mindirect-branch=thunk-inline", "-mfunction-return=thunk-inline"),
    "gcc-inline-calls": ("gcc", "-fcf-protection=none", "-mindirect-branch=thunk-inline"),
    "lld": ("clang", "-fuse-ld=lld", "-Wl,-z,retpolineplt,-z,lazy"),
    "lld-now": ("clang", "-fuse-ld=lld", "-Wl,-z,retpolineplt,-z,now"),
}


@pytest.mark.parametrize("build", BUILDS)
@pytest.mark.parametrize("language", ["c", "c++"])
def test_compiler_thunks(tmp_path, cfi_runtime, build, language):
    cc, *flags = BUILDS[build]
    if language == "c++":
        cc = "clang++" if cc == "clang" else "g++"
    plt = build.startswith("lld")
    if not shutil.which(cc) or (plt and not shutil.which("ld.lld")):
        pytest.skip(f"needs {cc}" + (" and lld" if plt else ""))
    program, copy = tmp_path / "prog", tmp_path / "copy"
    subprocess.run([cc, "-O2", "-s", *flags, "-x", language, "-", "-ldl", "-o", program],
                   input=C if language == "c" else CPP, text=True, check=True)
    before = hash_files([program])
    cfi_runtime.put_dependencies(program)
    cfi_runtime.put(program)
    a = rewrite(program, copy, interp=str(cfi_runtime.short_loader)).analysis
    jumps = [i for i in a.dis if i.mnemonic == "ret" and a.branches[i.addr] is BranchKind.IC]
    assert jumps and (len(a.retpolines) > len(jumps)) == ("return" in "".join(flags))  # the rest: GCC's return thunks
    env = cfi_runtime.env(BINCFI_UNINSTRUMENTED="deny")
    cases = [([], b"42 43\n")] if language == "c++" else [
        ([], b"14 -14\n"), (["7"], b"49 49\n"), (["z"], b"7 7\n"),
    ]
    for args, expected in cases:
        assert subprocess.check_output([program, *args]) == expected
        for launch in ([copy], [cfi_runtime.loader, program]):
            assert not compare_programs([program, *args], [*launch, *args], env=env, watched_files=[program])
    if language == "c" and not plt:
        # Data addresses in this module and libc must both fail the CALL check.
        for mode in ("x", "y"):
            p = cfi_runtime.run([program, mode], env=env)
            assert p.returncode == -signal.SIGABRT and b"CFI violation: icall" in p.stderr, p
    if language == "c":
        # An overwritten return address, through GCC's return thunk too
        assert subprocess.check_output([program, "r"]) == b"hijacked\n"
        p = cfi_runtime.run([program, "r"], env=env)
        assert p.returncode == -signal.SIGABRT and b"CFI violation: ret (return address changed" in p.stderr, p
    assert hash_files([program]) == before
