# SPDX-License-Identifier: BSD-2-Clause
"""PostgreSQL's LLVM JIT (PostgreSQL 11 and later): one engine made of several modules
(docs/design.md "JIT engines", v3):

  - the program, `postgres`, which calls generated code through pointers and whose functions
    generated code calls;
  - llvmjit.so, the JIT provider, and every extension module: a library that exports
    `Pg_magic_func`, without which PostgreSQL refuses to load it. Generated code calls their
    functions by address, found by name or embedded as a constant (docs/cases.md JIT-27);
  - libLLVM, by soname. It makes the memory executable and looks functions up for the
    generated code. It has no entries: generated code calls nothing in it.

LLVM is a general library, and what generated code calls is different in each program that
embeds it. So the engine works only in a program that is itself a module of it
(Engine.own_program): in any other program libLLVM's requests are refused as before.

Facts:
  - the allocation site: the `mprotect` in the exported llvm::sys::Memory::protectMappedMemory,
    which SectionMemoryManager calls. The memory is never writable and executable at once.
    libLLVM's other requests (JITLink's mapper, the perf listener's marker) stay denied;
  - the allowed set A of `postgres`, llvmjit.so and the extensions: their exported functions
    (found by name) and the functions they take the address of (`fn_addr`, `paramfunc`,
    `subscriptfunc`: PostgreSQL embeds these addresses as constants);
  - functions outside the engine (libc, libm, OpenSSL, libxml2): code inlined from PostgreSQL's
    bitcode calls them, and finds each one by name, through libLLVM's `dlsym`. These calls are
    the engine's resolvers (jit/core.py Allowed.resolvers): the loader answers a function
    without an entry with a stub made for it, so the libraries' copies stay unchanged and only
    functions the engine asked for by name can be entered (JIT-28).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from bincfi.analysis.module import Analysis
from bincfi.jit.core import Allowed, ExecRequest, JitError, export, exported_functions, found, function_of, lookup_sites, taken_functions

PROGRAMS = r"postgres"
SONAMES = r"libLLVM(-[0-9.]+)?\.so(\.[0-9.]+)?"
MAGIC = "Pg_magic_func"  # PG_MODULE_MAGIC
MAIN = ("PostgresMain", "load_external_function")
PROTECT = "_ZN4llvm3sys6Memory19protectMappedMemoryERKNS0_11MemoryBlockEj"


def _defines(image, name: str) -> bool:
    return any(s.name == name and s.defined for s in image.dynamic_symbols)


def _is_llvm(image) -> bool:
    return image.soname is not None and re.fullmatch(SONAMES, image.soname) is not None


def plugin(image) -> bool:
    """llvmjit.so and the extensions: `postgres` loads them with dlopen."""
    return image.kind == "shared" and _defines(image, MAGIC)


def member(image) -> bool:
    """Whether a module (an ElfImage) belongs to the engine, by its name and its exports."""
    if image.interp is not None and image.soname is None:
        name = Path(os.path.realpath(image.path)).name if image.path else ""
        return re.fullmatch(PROGRAMS, name) is not None and all(_defines(image, s) for s in MAIN)
    return _is_llvm(image) or plugin(image)


def facts(a: Analysis, requests: list[ExecRequest]) -> Allowed:
    if not _is_llvm(a.image):
        return Allowed((), tuple(sorted(set(taken_functions(a)) | set(exported_functions(a)))))
    protect = export(a, PROTECT)
    if protect is None:
        raise JitError("no export llvm::sys::Memory::protectMappedMemory")
    lo, hi = function_of(a, protect)
    sites = [r for r in requests if lo <= r.site < hi and r.func == "mprotect"]
    if len(sites) != 1 or sites[0].ret is None:
        raise JitError(f"{len(sites)} mprotect calls in protectMappedMemory, not one (others: {found(requests)})")
    return Allowed((sites[0].ret,), (), resolvers=lookup_sites(a, "dlsym"))
