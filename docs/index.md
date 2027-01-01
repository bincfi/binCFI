<p align="center"><img src="assets/logo.svg" width="360" alt="binCFI"></p>

# binCFI

**Control-flow integrity for the Linux binaries you already run.** binCFI adds control-flow
integrity (CFI) to x86-64 ELF programs by static binary rewriting. It needs no source code, no
debug information, no recompilation and no special hardware.

[Deploy binCFI](deploy/index.md){ .md-button .md-button--primary } [Browse 17 Docker images](deploy/catalog/index.md){ .md-button } [Explore service recipes](deploy/services.md){ .md-button }

It rewrites a program, every shared library it loads and the dynamic loader `ld.so`, then
checks every indirect branch of the whole process against the Bin-CFI policy of Zhang and Sekar,
"Control Flow Integrity for COTS Binaries" (USENIX Security 2013). binCFI is a clean,
from-scratch implementation for current x86-64 Linux; the paper's prototype supported only
32-bit x86.

Original files are never modified. Rewritten copies live in a separate store, and the original
programs keep working as before.

## Why binCFI

- **Linux doesn't enforce the CFI it ships.** Distributions build with `-fcf-protection`, so nearly
  every binary carries `endbr64`, but Linux does not enable Intel IBT for user space.
- **Compiler CFI needs a rebuild of every module.** kCFI, Clang CFI and vtable checks require
  every module to be recompiled with a specific toolchain. One module built without them (a
  vendor library, a plugin, an old build) leaves a gap in the whole process.
- **binCFI works on binaries as they are shipped:** closed-source and old binaries included, on
  any x86-64 CPU. The policy is applied to the deployed binary and can be tightened without
  recompiling.

## What it protects

- **The whole process:** the executable, every shared library, `ld.so`, plugins loaded with
  `dlopen`, and the programs it starts through `exec` when they have been rewritten.
- **Returns exactly:** a software shadow stack, modelled on Intel CET's, sends every return back
  where its call came from. It follows `longjmp`, coroutines, signals, threads and C++ exceptions.
- **No original code runs:** a rewritten copy keeps every original byte, but only its translated
  code executes.
- **Coverage is checked:** in deny mode, a module binCFI has not rewritten does not run.
- **JIT engines on request:** PCRE2, Python's perf trampolines, PHP 8's JIT, Node.js 18
  and later (V8) and PostgreSQL's JIT (LLVM) run under binCFI for programs opted in with
  `bincfi jit enable`
  ([JIT status](jit-status.md)).

Supported systems: x86-64 Linux with glibc 2.28 or later. Every glibc from 2.28 to 2.44 is tested
in 29 distribution releases, RHEL 8 to 10, Debian 11 to 13, Ubuntu 20.04 to 26.04, Fedora and
others ([compatibility](compat.md)).

## Try it

See [Installation](installation.md) for Python packages and a first run without root.
To run from a checkout, follow the steps below.

You need Python 3.12 with [uv](https://docs.astral.sh/uv/), gcc, and GNU binutils 2.30 or later.

```bash
git clone https://github.com/bincfi/binCFI && cd binCFI
uv sync                                    # create .venv and install dependencies
uv run bincfi rewrite /usr/bin/ls -o ls.cfi --prewarm
sudo .venv/bin/bincfi install-loader       # once: the binCFI loader at /lib64/ld-bincfi64.so.2
./ls.cfi -l                                # runs protected, libraries and ld.so included
```

To protect installed programs without making copies, use deny mode, read a violation report or
uninstall, follow the [user guide](usage.md).

## Status

[Release 0.5.0](releases/0.5.0.md) adds Docker image hardening. binCFI is **a research prototype, not yet for production use**:

- It enforces the paper's coarse-grained policy.
- It has known self-protection gaps: an exploit that can already make policy-compliant calls with
  chosen arguments can turn the checks off ([system calls](syscalls.md) §9). The fixes are planned
  for milestone M7.
- Version 0.4.0 adds on-demand rewriting (M6). In `wait` mode a service, `bincfid`,
  rewrites a module the store lacks while the process waits. By default each user runs their own;
  version 0.5.0 adds one system service for every user, meant for servers
  ([which one to use](usage.md#which-bincfid-to-use)).
- Hardening and evaluation (M7) are in progress.

Report vulnerabilities privately, as described in
[SECURITY.md](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).

## Documentation

| Page | What it covers |
|---|---|
| [User guide](usage.md) | Installing, protecting programs, modes, violations, overrides, upgrades, limitations, uninstalling |
| [JIT engines](jit-status.md) | Which JIT engines work under binCFI, and the gaps |
| [Evaluation](evaluation.md) | How 0.5.0 was tested: 55 programs, test suites, speed, and what does not work yet |
| [Compatibility](compat.md) | Supported systems, how they are tested, differences between glibc versions |
| [System calls](syscalls.md) | Every system call binCFI handles or leaves alone, and the known gaps |
| [Interface versions](abi.md) | Which loader runs which rewritten copy |
| [Design](design.md) | The design and the milestone plan |
| [Exceptional cases](cases.md) | Every binary-specific case the analysis and rewriting handle, with the reason |

Source code, issues and progress: [github.com/bincfi/binCFI](https://github.com/bincfi/binCFI).

## Citing

Please cite the paper:

```bibtex
@inproceedings{zhang2013bincfi,
  author    = {Mingwei Zhang and R. Sekar},
  title     = {Control Flow Integrity for {COTS} Binaries},
  booktitle = {22nd USENIX Security Symposium (USENIX Security 13)},
  pages     = {337--352},
  year      = {2013},
  address   = {Washington, D.C.},
  publisher = {USENIX Association},
}
```

## License

BSD 2-Clause, except the runtime binCFI embeds into every rewritten binary, which is under the
Zero-Clause BSD license (0BSD), so rewritten binaries carry no notice obligation from binCFI
([LICENSE](https://github.com/bincfi/binCFI/blob/main/LICENSE)). binCFI is a clean implementation
written from the paper: it does not follow, port or reuse the 2013 BinCFI code.
