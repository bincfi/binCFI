# JIT engines: what is supported, and the gaps

Status of PHP 8 (opcache's JIT) and Node.js (V8) under binCFI, as of 2026-12-26. How each engine
works is in design.md ("JIT engines", v2 Phases 2 and 3); its special cases are in cases.md
(JIT-1 to JIT-25). Every gap below is either a **known gap** (it does not work, or it weakens the
policy) or **not measured** (expected to work by design, never run). Neither engine is "fully
supported" until both lists are empty or each item has been decided.

## Node.js (V8)

### Supported and measured
- Node 18, 20 and 22 in deny mode, opted in (`bincfi jit enable /usr/bin/node`), with default
  flags and with `--jitless`, on all 10 distribution roots that ship them (Debian 12 and 13,
  Ubuntu 24.04 and 26.04, Rocky 8, 9 and 10, Amazon Linux 2023, openSUSE Leap 15.6, Fedora 45;
  libnode and `node` programs).
- Node's own tests, each run natively and under binCFI, every test with the same exit status:
  Node 18 (Ubuntu 24.04) 1,561 tests, Node 20 (Debian 13) 1,632, Node 22 (Ubuntu 26.04) 1,715.
- The code V8 generated in those runs (1,602, 1,648 and 1,755 processes): every code address in
  it is in the blob, the blob's second mapping or the allowed set.
- nodejs.org's x86-64 binaries (2026-12-26, Ubuntu 24.04, deny mode, opted in). Every
  function of the allowed set has its entry (235,838 in the eight copies, checked in the bytes):

  | Version | Functions entered | Workload, both ways | Node's own tests: same exit status as natively |
  |---|---|---|---|
  | 18.20.8 | 23,866 | same as native | not run |
  | 20.20.2 | 24,827 | same as native | 3,843 of 3,845 |
  | 22.24.0 | 30,528 | same as native | 4,236 of 4,238 |
  | 23.11.1 | 29,052 | same as native | 3,964 of 3,967 |
  | 24.24.0 | 30,607 | same as native | 5,116 of 5,117 |
  | 25.9.0 | 30,471 | same as native | 4,391 of 4,393 |
  | 26.15.1 | 32,652 | same as native | 5,587 of 5,593 |
  | 27.0.0-alpha.0.5.0 | 33,835 | same as native | 5,770 of 5,773 |

  The workload is eval C07's (TurboFan, regular expressions, `vm`, workers, WebAssembly with a
  trap), run with default flags and with `--jitless`. The tests are all of `test/parallel`,
  `test/es-module` and `test/sequential`, each run natively and under binCFI, compared by exit
  status. The tests that differ:
  - `test-setproctitle`: `ps` shows the loader's path before the title. Cosmetic.
  - `test-tick-processor-arguments`: `node --prof-process` runs `nm` once for every executable
    mapping in the profile. The pages opened for entries split the program into about 900
    mappings, so it takes minutes (Node itself, unprotected, takes as long on that profile).
    Only `--prof-process` on a profile made under binCFI is affected.
  - 5 tests of 26.15.1 that load an addon that had not been rewritten (deny mode refuses it).
  - `test-worker-heap-snapshot` on 23.11.1, once in three runs: a false violation (N9).
  - `test-http-outgoing-drain-writable-length` and `test-stream-pipeline` on 27: the native run
    timed out, the one under binCFI passed.

### Known gaps
| # | Gap | Effect | Real-world likelihood |
|---|-----|--------|-----------------------|
| N1 | Node 10 and 12: binCFI finds no embedded blob (JIT-7) | `node` stops at start-up, with or without `--jitless` | Ubuntu 20.04 (Node 10) and Debian 11 (Node 12) ship them; both versions are past end of life. Decision so far: not supported |
| N4 | Native addons that use V8's C++ interface directly (`NODE_MODULE`, NAN): V8's builtins call an addon's callback at its original address, which is not executable | The process stops with SIGSEGV when the addon's function is called: 6 of the 8 such addons of Node's tests that were tried on 26.15.1. The 10 Node-API addons (`napi_*`, node-addon-api) tried there all work | Any application with such a package (built on NAN or V8's headers); how many there are was not measured. Node-API addons are called from C++ code and are not affected. Needs a design: an addon's functions are not in the allowed set |
| N9 | V8 moves the machine code of a regular expression while it runs (a garbage collection during an interrupt), and changes the return address of its own C++ function to follow it (`NativeRegExpMacroAssembler::CheckStackGuardState`). The shadow stack takes that for an attack | The process stops with a false violation, "ret (return address changed; shadow stack)" | Rare: 1 of about 33,000 runs of Node's tests (a worker's heap snapshot taken while it ran a regular expression). It needs an interrupt that collects garbage and moves code while compiled regex code runs. Every version from 18 to 27 fails when this is provoked; native Node passes |
| N8 | A stripped build of Node 24 or later whose V8 functions are not exported: no blob is found (JIT-24) | `node` stops at start-up | nodejs.org's builds are not stripped; a container image that strips them is affected |
| N2 | V8's builtins (the embedded blob, 1.4 to 2 MB) run natively and unchecked in opted-in processes, as its JIT code does (design.md Phase 3 item 6) | A weaker policy inside those processes, by design; the rest of libnode is checked, and the blob is entered only from libnode's own lookups | Every opted-in Node process |

### Not measured
| # | What | Why it matters |
|---|------|----------------|
| N3 | `test/pummel`, and the distributions' builds beyond the part of `test/parallel` above | nodejs.org's builds ran all of `test/parallel`, `test/es-module` and `test/sequential`; the distributions' ran a part, chosen by name prefix |
| N5 | Node 18's own tests on nodejs.org's build; its musl, Arm and other builds | Only the workload was run on 18.20.8 |
| N6 | Overhead | Never measured for Node |
| N7 | Other V8 embedders (Electron, Chromium, Deno) | Out of scope: identified by libnode's soname or a `node` program only |

## PHP 8 (opcache's JIT)

### Supported and measured
- PHP 8.0 to 8.6, the function JIT, the tracing JIT and the JIT off, in deny mode, opted in
  (`bincfi jit enable /usr/bin/php8.3 opcache`): php-src's tests (Zend, tests, ext/opcache,
  ext/standard) fail exactly what fails natively, on all eight PHP roots, Fibers included
  (SS-14, JT-19).
- php-fpm 8.3 with the JIT: 400 concurrent requests over recycled workers, all correct.

### Known gaps
| # | Gap | Effect | Real-world likelihood |
|---|-----|--------|-----------------------|
| P1 | `opcache.huge_code_pages=1` never run. By the source it remaps the program's first executable mapping as anonymous RWX memory (`MAP_FIXED`), which rt.c lets through | Probably works and leaves the program's translated code writable: a loss of W^X, with or without the JIT. To decide: refuse it with a message, or document it | Off by default; a tuning option some deployments set |
| P2 | 55 to 85% of the program's text pages are open to native execution in opted-in processes (the JIT reaches VM handlers across the whole program) | A weaker policy inside those processes, by design | Every opted-in PHP process |
| P3 | Overhead: php-fpm 17.1 s against 4.2 s natively with the JIT (28.9 s against 7.1 s without); `Zend/bench.php` 0.091 s against 0.062 s with the tracing JIT, 1.79 s against 0.169 s with the JIT off | Works, slowly; most of the cost is the checked indirect branches of the interpreter | Every PHP process under binCFI |

### Not measured
| # | What | Why it matters |
|---|------|----------------|
| P4 | Apache with mod_php (`libphp*.so`, opted in through `apache2`/`httpd`) | A common deployment; identified by the rule, never run |
| P5 | ZTS builds (Fedora's `php-zts`, some container images): an RWX JIT buffer | Checked statically only (Fedora 36, 38, 40) |
| P6 | PHP 8 in roots other than the eight measured; PHP 7.4 has no JIT and runs as any program | Same rules; nothing version-specific is known |

## Next
The cheapest step toward "fully supported" is to decide N4 (addons on V8's C++ interface) and P1,
and run what is not measured (N3, N5, P4, P5): each run could find a gap, as Node's zlib tests
found JT-20.
