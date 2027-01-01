# CLAUDE.md

> Claude Code loads this file at the start of every conversation. It holds the project's standing context (architecture, conventions, commands) so it doesn't need repeating.

## Project Overview

binCFI adds control-flow integrity to **x86-64 ELF** executables (PIE and non-PIE), all their shared libraries, and `ld.so`, by static binary rewriting. It implements the Bin-CFI policy of Zhang and Sekar, "Control Flow Integrity for COTS Binaries" (USENIX Security 2013), whose prototype supported only 32-bit x86.

- **Design and milestones (M0–M7):** [docs/design.md](docs/design.md) is the approved plan; read the section relevant to the current milestone, not the whole file.
- **Hard rules:** original files are never modified (rewritten copies go to a store); no glibc source patches (ld.so changes are binary hooks); 32-bit is out of scope.

## Provenance: a clean implementation

binCFI is a new implementation, written from the published paper and this repository's own design (docs/design.md). It does not follow, port or reuse the 2013 BinCFI code, which is licensed under GPLv2. Do not consult, copy or adapt that code; work from the paper, the ELF/x86-64 specifications and the behaviour of the binaries themselves. binCFI is licensed BSD-2-Clause, with its embedded runtime under 0BSD (LICENSE).

## Tech Stack

- Python 3.12, managed with **uv** (`~/.local/bin/uv`); tests with pytest.
- Capstone 5 (disassembly), pyelftools (ELF/DWARF reading), GNU binutils 2.42 (`as` assembles the translated code; `ld`, `objdump`, `readelf` in tests). ELF output is our own append-only writer (`elf/writer.py`); LIEF was dropped because it moves original bytes.
- Runtime pieces injected into binaries: hand-written x86-64 assembly (lookups) and freestanding C (ld.so hooks, no libc).
- Development system: Ubuntu 24.04 (WSL2), glibc 2.39, kernel 6.x. Supported: glibc 2.28 and later on x86-64 (docs/compat.md), tested in distribution roots (scripts/roots.py).

## Project Structure

```
src/bincfi/      the tool: cli.py, abi.py (the header format and interface versions: docs/abi.md), store.py, deploy.py, discover.py (prewarm's predictions), progress.py (the progress display of long commands), elf/ (reader, writer), disasm/, analysis/ (anchors: M5d shadow stack hooks), rewrite/ (emit, mtt, assemble, rewriter, ldso, libffi, ehframe: translated FDEs and LSDAs, rseq: translated rseq descriptors), runtime/ (lookup.s; ldso/rt.c + rt.s: the loader's runtime; ldso/waitc.c: wait mode's client, included by rt.c)
                 daemon/: bincfid, wait mode's rewriting service (M6): protocol (the wire format; the one source of waitc.c's constants), listener (socket,
                 systemd activation, one service per socket), jobs, scheduler (priorities, memory budget), worker (a job: own session, own limits,
                 outlives the service), service (the selectors loop), pidfd (the system call, also where Python lacks it), cli (`bincfi daemon`), systemd/ (the user units `daemon enable` writes; system/: `--system`'s);
                 system (the system service: publisher and rewriter); system.py beside store.py: its store's trees and who may write them
                 jit/: everything about JIT engines, kept apart from the general code (docs/design.md "JIT engines" item 9; tests/unit/test_jit_separation.py):
                 core (requests of executable memory, allowed sets, entries), catalog (the name list), engines/ (pcre2, cpython, opcache, v8, postgres: each engine's facts and
                 special cases), emit (header fields, gate stubs, the JIT record), optin (`bincfi jit enable` records, notes), cli; runtime/jit.s and runtime/ldso/jit.c
                 (included by rt.c) are its runtime
tests/unit/      unit tests; test_abi.py: the loader's rule, each copy's interface vector, and the snapshot of each interface's definitions (abi_snapshot.json)
tests/e2e/       harness.py (run original vs rewritten, hash originals) and end-to-end tests; test_shadow_stack.py + shadow_stack.cc (M5d: longjmp, signals, contexts and coroutines, threads, vfork, exceptions, cancellation; strict returns, the debug loader reports unfollowed switches)
                 test_kernel_interfaces.py: every way a code address passes between a process and the kernel (docs/syscalls.md §0, cases A1–A12 and B1–B6)
                 test_jit.py: JIT engines (stand-ins of PCRE2 and CPython's perf trampolines, whole process: zones, gates, opt-in, violations)
                 test_jit_php.py, test_jit_v8.py: stand-ins of PHP (VM, opcache, extensions) and libnode (V8's blob as a static zone, wasm traps)
                 test_jit_postgres.py: stand-ins of PostgreSQL's engine (program, provider, extension, libLLVM)
                 test_jit_system.py: the system's JIT engines run their JIT code (PCRE2 8/16/32 through jit_pcre2.c, grep -P;
                 CPython's perf trampolines in python3.1x and an embedder of libpython3.1x.so, running jit_cpython.py), opted in and not
tests/analysis/  ground-truth tests (corpus .gt builds, libc6-dbg, debuginfod symbols); helper in tests/groundtruth.py
tests/security/  hijack tests: corrupted pointers must end in a CFI violation (within and across modules)
tests/modcheck/  the instrumented loader: dlopen/dlclose, warn/quiet/deny, store checks, wrong loader, PT_INTERP
tests/wait/      M6: test_service.py (bincfid through client.py, a Python client of the protocol), test_wait.py (whole processes in wait mode:
                 empty store, D1's deny and transparency, the service stopped at any time, bad replies; BINCFI_TEST_SYSTEMD=1: a systemd restart)
tests/sysd/      the system service (one bincfid, run by root, for every user): test_system.py, as root in a mount namespace of its own
                 (`sudo -n`; the machine is not changed); test_units.py: real systemd units and Varnish, BINCFI_TEST_SYSTEM_UNITS=1, changes the machine (CI only)
tests/syscalls/  M5: exec following (system/popen/posix_spawn/vfork/execvp, scripts, static, setuid), /proc/self/exe, executable memory
tests/pairing/   the pairing tracer (opt-in --pairing): tracer.c single-steps rewritten programs; every ret must go where its call pushed
tests/apps/      the functionality app suite (opt-in --apps; --wait: from an empty store through bincfid): bash, perl, python3, vim, git, curl, lynx, openssl, ssh, poppler, binutils, and C++ programs (gdb, apt, groff, ICU, sgdisk)
scripts/         fetch_debuginfo.py; coreutils_check.py (coreutils `make check` on rewritten programs); libstdcxx_check.py (libstdc++'s test suite, original vs whole-process);
                 postgres_check.py (PostgreSQL's own tests with its LLVM JIT forced, original vs protected server);
                 analysis studies: target_stats.py (targets per class, CALL/RET table sizes, IFUNC, site labels), fde_truth.py (ground truth from unwind tables),
                 compare_analysis.py (working tree vs a revision), rewrite_bench.py (time and memory of rewriting vs a revision), scan_system.py (robustness sweep), endbr_check.py (CALL table vs endbr64);
                 cross_version.py (copies of two revisions under each other's loader and mixed: docs/abi.md);
                 retbench/ (run.py: C++ microbenchmarks and a python loop, original vs whole process, optionally against a revision);
                 M5e: roots.py (distribution roots: fetch, run binCFI and its tests inside), anchor_report.py (M5d's glibc/libgcc anchors)
tests/corpus/    small feature programs (src/) and a Makefile building the gcc/clang x PIE/non-PIE x O0/O2 matrix, and O2 with retpolines
docs/design.md   the approved design and milestone plan
docs/usage.md    the user guide, end to end (install, rewrite/prewarm/run, modes, violations, overrides, upgrades, limitations, uninstall); keep it in step with the CLI
docs/syscalls.md every system call binCFI handles (loader hooks, exec following, /proc/self/exe, executable memory, concurrency), what it does not, open items
docs/cases.md    every exceptional case fixed: transfer type, binary/function, shape, symptom, fix, justification, test, commit
docs/abi.md      interface versions: which loader runs which rewritten copy, how prewarm finds outdated copies, how to bump a field; its history
docs/jit-status.md  PHP 8, Node.js and PostgreSQL's JIT under binCFI: what is measured, known gaps, what is not measured (keep in step with the JIT work)
docs/compat.md   supported systems (glibc 2.28 and later), what binCFI itself needs, how the distribution roots test it, version differences, M5d's glibc/libgcc anchors
```

## Code map: where things are

Look here before searching. Names are functions (grep `def NAME` / `NAME(`), not line numbers.

| Concern | Where |
|---|---|
| Analysis entry; targets by class | analysis/module.py `analyze`; analysis/targets.py `TargetClass`, `classify_branches`, `label_jumps`, `*_code_pointers` |
| Jump tables (backward walk, spill slots JT-20, function constants JT-18, assembly's tables JT-23, JT-24) | analysis/jumptables.py `Walker._step`, `Walker._function_constant`, `Walker._frame_escapes`, `find_jump_tables`, `enumerate_form` |
| Jump tables: registers a direct call leaves alone (JT-21) | analysis/clobbers.py `CalleeEffects.preserved_by_callee`; analysis/registers.py `implicit_writes` (what an instruction writes besides its operands) |
| Jump tables that share words with their neighbours (JT-22) | analysis/adjacent.py `recover`, `_settle` (evidence), `table_of`; analysis/jumptables.py `_Code`, `Walker.ways_in` (unused functions) |
| Flags across calls and returns (RW-10) | analysis/flags.py `flags_read_across`; runtime/lookup.s `__bincfi_keep_flags` |
| Retpolines (RW-11) | analysis/retpoline.py `find_retpolines`; rewrite/retpoline.py |
| M5d anchors (setjmp/longjmp, contexts, eh_return) | analysis/anchors.py `find_anchors` |
| Rewrite pipeline | rewrite/rewriter.py `rewrite` → rewrite/emit.py `Emitter.emit` (RET/CALL tables' keys, header, `_abi_line`) → rewrite/mtt.py `build_table` |
| Header layout and format | rewrite/emit.py module docstring; src/bincfi/abi.py (`FORMAT`, fields, `cflags`, `made_by`); reader: rewrite/sites.py `RewrittenModule` |
| Loader build | rewrite/ldso.py `runtime_source`, `prepare` (syscall hooks); deploy.py `install_loader` |
| Loader runtime: dispatch | runtime/ldso/rt.c `rt_dispatch` (cross-module lookups), `mtt_lookup`; runtime/lookup.s (in-module lookups) |
| Loader runtime: opening copies | rt.c `read_elf`, `store_open`, `swap_in`, `abi_refused`, `report_original`, `register_mapped` |
| JIT: facts and entries | jit/__init__.py `identify`, `plan`, `patch`; jit/core.py `exec_requests`, `plan_entries`; jit/engines/*.py `facts` (v8: `find_v8_blob`; postgres: functions looked up by name, jit/core.py `lookup_sites`) |
| JIT: copy contents and runtime | jit/emit.py (`header`, `tables`, `untabled`, gates); runtime/ldso/jit.c `jit_open`, `jit_exec_request`, `jit_dispatch`, `jit_static_dispatch`, `stub_for`; rt.c `grow_mods`; runtime/jit.s |
| Store, prewarm, audit | store.py `put` (the module lock, re-check, `verify_copy`, meta), `lookup`, `outdated`, `module_lock`, `gc`, `refresh_candidates`; deploy.py `prewarm`, `prewarm_modules`, `audit`, `dependencies` |
| Wait mode: the service (M6) | daemon/service.py `Service._request` (hit, failure cache, join, new job), `_ended`, `_begin_stop`; daemon/scheduler.py; daemon/worker.py `run`, `_job`; daemon/protocol.py `cflags`, `default_socket` |
| Wait mode: the loader (M6) | runtime/ldso/waitc.c `wait_copy` (request, progress line, recovery: store, lock, reconnect); rt.c `wait_in`/`rt_openat`, `check_copy`, `deny_why`, `static_main`, `exec_follow`, `wait_settings` |
| Discovery (what prewarm predicts) and its cache | discover.py `module_candidates`, `resolve`, `is_program`, `starts_programs`, `Facts` (what is read in one module), `Memory` (`<store>/discovery.json`; bump `VERSION` when `strings` or `words` change) |
| Prewarm's scheduling (processes, memory, large modules last, Ctrl+C) | deploy.py `_put_parallel`, `_put_child`, `_stop`, `rewrite_memory`, `code_size`, `large_notice`, `default_jobs` |
| Progress display | progress.py `Progress` (`plan`, `begin`, `stage`, `end`; `one` for a command's own rewrite); a rewrite reports through `rewrite(stage=)` |
| CLI | cli.py `main` and its `cmd_*` functions; jit/cli.py `cmd_jit` |

**Reading code, to keep the context small:** read a whole function or section in one call (Read with offset/limit, or one `sed -n` over its full range), not in 30-line steps; combine greps into one pattern over the files needed; start from this map. Long work goes into fresh sessions from a handover note (PROGRESS.md, `~/bincfi-jit/HANDOVER.md`): every call re-reads the whole context.

## Conventions

- binCFI is a clean implementation (see Provenance): never consult, copy or port the 2013 BinCFI code.
- Every source file starts with an SPDX line (after any shebang): `BSD-2-Clause`, except the runtime embedded into rewritten binaries (`src/bincfi/runtime/`: lookup.s, jit.s, ldso/rt.c, ldso/rt.s, ldso/jit.c, ldso/waitc.c), which is `0BSD`. See LICENSE.
- Every e2e test checks that original files are unchanged (`compare_programs(..., watched_files=...)`).
- Corpus programs must be deterministic and exit 0; `tests/e2e/test_corpus_baseline.py` enforces this.
- Unit tests that need specific code shapes assemble them with the `assemble` fixture (`as` + `ld`, no compiler) rather than depending on the corpus. Runnable freestanding programs use kinds `exec` and `static-pie` (see tests/unit/test_rewrite_shapes.py).
- A hijack test must compute its bad target at run time: any address the code takes as a constant (`lea f+4(%rip)`, even folded by the compiler) is a code-pointer target by policy. In a non-PIE program `&libc_function` is the program's own canonical PLT entry (a constant there): look it up with `dlsym`.
- **A change to an interface between the loader and rewritten copies, or between two copies, bumps its field in `src/bincfi/abi.py`** (additive: CUR + 1; breaking: CUR + 1 and MIN = CUR) and adds a line to docs/abi.md's history, in the same commit. `tests/unit/test_abi.py` fails when an interface's definitions change without it (update its snapshot after deciding); `scripts/cross_version.py --base origin/main` (CI job `cross-version`) runs copies of both revisions together. Never bump the header format for an interface change.
- **Several original instructions translated as one unit need two entries**: the unit's code, reached from its first instruction, then the label and the ordinary translation of each instruction something else could enter at. Never drop the unit because something targets its middle: in non-PIE programs a word of data can look like that address (docs/design.md M2; RW-11).
- **Every fix made for a specific binary or code shape gets an entry in [docs/cases.md](docs/cases.md)** (next free ID in its area), in the same commit as the fix; cite the ID in the test or code comment.
- Before committing an analysis change, run `scripts/compare_analysis.py --base HEAD` on the modules it was made for and a few large unrelated ones (libc, libstdc++, python3.12, perl): every target a table lost must be explained.
- Rewritten executables must work in both launches: directly (`./prog.cfi`, kernel starts the loader from PT_INTERP) and through the loader (`bincfi run`). Tests that need a direct launch give the copy a short `/tmp` symlink as interpreter (`cfi_runtime.short_loader`; `short_loader` in tests/apps) until `/lib64/ld-bincfi64.so.2` is installed. No test runs a copy under the system loader: it faults at its entry point.
- **Every command that can take more than about 2 seconds shows its progress** (progress.py; user, 2026-12-27: silence reads as a hang): a bar and what is being done right now, on stderr. Something changes every second, inside one large module too, and a step that takes minutes or much memory is announced before it starts. The Python API stays silent unless given a `Progress`.
- Whole-process tests use the `cfi_runtime` fixture (tests/conftest.py): the rewritten loader and a session store with rewritten libc; `cfi_runtime.run([prog, args])`; `cfi_runtime.put_dependencies(prog[, manifest])` puts the rest of what a program loads.

## Common Commands

CI (GitHub Actions, `.github/workflows/`) runs these commands: `ci.yml` on every push to main and every PR (lint; the default suite with the corpus built, libc6-dbg, coreutils debug files and the loader installed; 15 app scenarios selected with `BINCFI_APPS`, 8 of them C++), `extended.yml` weekly and on demand (all 35 app scenarios, `scripts/coreutils_check.py`, `scripts/libstdcxx_check.py --launch both`, the pairing tracer, and the default suite inside the tier-1 distribution roots with the manylinux2014 corpus; tier 2 on demand through the `roots` input); `pages.yml` builds the website (mkdocs.yml, docs/*.md) with `--strict` on PRs that touch it and publishes it to GitHub Pages from main. Keep the workflows in step when a command, a test prerequisite or an app scenario's package changes.

```bash
uv sync                          # install/refresh the virtualenv (.venv)
uv run pytest                    # all tests (corpus tests skip until the corpus is built)
uv run pytest --apps tests/apps  # opt-in app suite: real programs whole-process in deny mode (~1 min after a code change)
BINCFI_APPS=bash,gdb uv run pytest --apps tests/apps   # only some scenarios (SCENARIOS in tests/apps/conftest.py)
uv run pytest --pairing tests/pairing   # opt-in: calls and returns pair (single-steps programs, ~1 min)
uv run ruff check                # lint: pyflakes + E4/E7/E9 only ([tool.ruff] in pyproject.toml); the CI lint job also checks SPDX lines
uv run --group docs mkdocs serve  # the website (bincfi.dev) at http://127.0.0.1:8000; `mkdocs build --strict` as pages.yml does; docs/index.md is its home page
make -C tests/corpus -j          # build the test corpus (needs gcc, g++, clang)
make -C tests/corpus CONFIGS=gcc-pie-O2   # one configuration only
uv run bincfi --help             # the CLI
uv run bincfi analyze /usr/bin/ls [-o ls.json]   # M1: disassembly, targets by class, jump tables
uv run bincfi rewrite /usr/bin/ls -o /tmp/ls.cfi [--prewarm] [--keep-asm DIR] [--loader PATH] [--relax SITE]
                                 # executables get PT_INTERP /lib64/ld-bincfi64.so.2: they run as ./ls.cfi. A copy's original code is
                                 # not executable: it runs only under the binCFI loader, among rewritten modules (format 12 and its interface vector, docs/abi.md; a JIT
                                 # engine's copy has 5-byte entries, opened only in opted-in processes: docs/design.md "JIT engines")
                                 # (--prewarm: also rewrite what it loads into the store; otherwise a note names what is missing)
uv run bincfi rewrite /lib64/ld-linux-x86-64.so.2 -o /tmp/ld.so.cfi   # the instrumented loader (or: sudo .venv/bin/bincfi install-loader)
uv run bincfi rewrite /lib64/ld-linux-x86-64.so.2 -o /tmp/ld.dbg --debug-options   # internal: a loader that honours BINCFI_DEBUG_SS=1:
                                 # reports shadow stack switches it does not follow (not under AT_SECURE; banner on stderr)
sudo bincfi install-loader [--apt-hook]   # install /lib64/ld-bincfi64.so.2, always rewritten (~2 s); --apt-hook: the same after every dpkg run (needs a root-owned bincfi)
uv run bincfi store put /lib/x86_64-linux-gnu/libc.so.6 [--store DIR]   # rewritten copy into the store (default ~/.cache/bincfi/store)
BINCFI_STORE=DIR /tmp/ld.so.cfi /usr/bin/ls      # whole process under binCFI (or: bincfi run --loader /tmp/ld.so.cfi ls; scripts too: bincfi run ./x.sh)
                                 # children are followed (BINCFI_FOLLOW_EXEC=follow|warn|off); BINCFI_UNINSTRUMENTED=warn|quiet|deny|wait
                                 # store copies of executables also run directly: "$(bincfi store path PROG | cut -d' ' -f2)" args
uv run bincfi audit /usr/bin/ls                  # which modules the store has
uv run bincfi prewarm /usr/bin/perl --manifest perl [--children] [--store DIR] [-j N] [--refresh] [-q|-v]   # rewrite everything a program loads (deps, NSS, libgcc_s, manifests) into the store; remakes copies with outdated interfaces (--refresh: also copies another binCFI made)
                                 # plus what discovery predicts (discover.py: strings, plugin dirs, RUNPATH, siblings; -n shows why;
                                 # --exclude GLOB, --no-discover): the libraries; --children: also the programs it may start (without a copy
                                 # they run unprotected in every mode); --trace -- CMD ARGS: what a real run loads and starts (LD_AUDIT)
uv run bincfi store ls|verify|gc|forget|refresh [-n]   # the store: list (copies, failures), check (header, sha256 meta), clean up (not while bincfid runs),
                                 # drop one module, rewrite the files now at the originals' paths
uv run bincfi daemon run|start|stop|status|log|enable|disable [--store DIR] [--socket P] [--loader L] [-j N]   # M6: bincfid; with it,
                                 # BINCFI_UNINSTRUMENTED=wait rewrites store misses while the process waits (no copy to be had: denied, D1)
uv run pytest --apps --wait tests/apps   # the app suite from an empty store, through bincfid
uv run bincfi sites FILE [--all] [--site ADDR]   # a rewritten file's indirect-branch sites: label, policy, evidence, relaxed
uv run bincfi override add|remove|list ORIGINAL [SITE...] [--reason TEXT]   # relax a mislabelled jump to CALL-then-RET (store copy patched by rename)
uv run bincfi jit enable|disable|status [PROG] [ENGINE...] [--store DIR]   # opt a program in to its JIT engines (pcre2, cpython-perf, opcache, v8, postgres-llvm):
                                 # a record under <store>/jit/ and a word in its store copy's header; launching is unchanged
uv run scripts/coreutils_check.py   # coreutils make check, whole-process; builds coreutils 9.4 under ~/.cache/bincfi
uv run scripts/libstdcxx_check.py [--filter REGEX] [--libs-only] [--launch loader|direct|both]   # libstdc++'s test suite (GCC 13.3.0), each test original vs whole-process deny mode; ~10 min first run, ~3 min after
uv run scripts/postgres_check.py [--settings inline] [--suites contrib] [--store DIR]   # PostgreSQL's tests with the JIT forced, native vs protected, and not opted in;
                                 # needs postgresql-16 and -jit; the first run rewrites libLLVM (~10 min, up to 16 GB)
uv run scripts/fetch_debuginfo.py $(dpkg -L coreutils | grep /usr/bin/)   # debug symbols for ground-truth tests
uv run scripts/target_stats.py FILE... [--json OUT]       # targets by class, table sizes, ES-only share, IFUNC (resolvers outside CALL must be 0), sites by label
uv run scripts/compare_analysis.py --base HEAD FILE...   # analysis diff against a revision; exit 1 if a table lost a target
uv run scripts/rewrite_bench.py --base origin/main FILE...  # rewriting time and memory against a revision, alternating; exit 1 if a module is more than 5% slower
uv run scripts/cross_version.py --base origin/main      # copies of two revisions under each other's loader and mixed (docs/abi.md); ~30 s
uv run scripts/fde_truth.py FILE...                      # boundaries/RAs vs FDE+dynsym truth, for modules without debug symbols
uv run scripts/scan_system.py /usr/bin /usr/lib/x86_64-linux-gnu [--limit N]   # analysis failures, unlabelled jumps, misaligned candidates
uv run scripts/endbr_check.py FILE...                    # endbr64 placement vs the CALL table (IBT modules)
uv run scripts/retbench/run.py [--base HEAD] [--runs 3] [--macro]  # overhead per C++ microbenchmark and a python loop
                                 # (working tree, a revision; --macro: whole programs)
python3 -I scripts/roots.py list [--tier 0|1|2|all] [--json]   # M5e (docs/compat.md): distribution roots (glibc 2.28-2.44) and which are fetched
python3 -I scripts/roots.py fetch NAME [--tier 2]   # pull the official image into ~/.cache/bincfi/roots, install the toolchain (network)
python3 -I scripts/roots.py venv                 # the portable Python 3.12 environment bind-mounted into roots (BINCFI_ROOTS_VENV: elsewhere)
python3 -I scripts/roots.py extras [NAME...] [--tier N]   # the packages the app suite needs inside roots (network)
python3 -I scripts/roots.py run NAME -- CMD...   # a command inside a root (unshare + chroot; the repository is mounted)
python3 -I scripts/roots.py run NAME -- make -C $PWD/tests/corpus -j4   # the corpus, built by the root's compilers
python3 -I scripts/roots.py pytest NAME [PYTEST ARGS]   # the test suite inside a root
python3 -I scripts/roots.py run manylinux2014 -- make -C $PWD/tests/corpus -j4 CONFIGS="gcc-pie-O0 gcc-pie-O2 gcc-nopie-O0 gcc-nopie-O2"
python3 -I scripts/roots.py pytest NAME --corpus-from manylinux2014 tests/e2e/test_rewrite_corpus.py   # programs built against glibc 2.17, run in NAME
uv run scripts/anchor_report.py [--libc F] [--ldso F] [--libgcc F] [--libpthread F] [--json OUT] [FILE...]   # M5d anchors P1-P12, static,
                                 # and what the rewriter hooks (analysis/anchors.py): found, missing, unfollowed switches
```

<!-- The workflow section below is generated by the init-coding-project skill; keep it. -->

<!-- ===== init-coding-project: Start-of-session workflow ===== -->
## Start-of-session workflow

> This project spans many separate conversations. Each new conversation starts with an empty context, so before writing any code, reload context in the following order, then begin.

1. **Read progress:** read `PROGRESS.md` in full: current status, work in progress, next steps, and past key decisions.

2. **Review recent git history:** run `git log --oneline -15` (and `git diff` if needed) to understand the latest changes and avoid conflicting with recent work.

3. **Ask which docs are relevant:** ask the user which design or requirement documents are most relevant to this task, then read only those. Do **not** load everything under `docs/`: precision beats breadth.

4. **Restate the plan and confirm:** after loading context, restate your understanding of the task and your intended approach in a sentence or two, and wait for the user to confirm or correct before implementing.

5. **Update progress at the end:** when wrapping up (especially before committing), update Done / In Progress / Next in `PROGRESS.md`, and append any key technical decisions made this session, with their rationale, for future conversations to read back.
<!-- ===== init-coding-project: end ===== -->
