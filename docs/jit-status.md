# JIT engines: what is supported, and the gaps

Status of PHP 8 (opcache's JIT) and Node.js (V8) under binCFI, as of 2026-12-26. How each engine
works is in design.md ("JIT engines", v2 Phases 2 and 3); its special cases are in cases.md
(JIT-1 to JIT-18). Every gap below is either a **known gap** (it does not work, or it weakens the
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

### Known gaps
| # | Gap | Effect | Real-world likelihood |
|---|-----|--------|-----------------------|
| N1 | Node 10 and 12: binCFI finds no embedded blob (JIT-7) | `node` stops at start-up, with or without `--jitless` | Ubuntu 20.04 (Node 10) and Debian 11 (Node 12) ship them; both versions are past end of life. Decision so far: not supported |
| N2 | V8's builtins (the embedded blob, 1.4 to 2 MB) run natively and unchecked in opted-in processes, as its JIT code does (design.md Phase 3 item 6) | A weaker policy inside those processes, by design; the rest of libnode is checked, and the blob is entered only from libnode's own lookups | Every opted-in Node process |

### Not measured
| # | What | Why it matters |
|---|------|----------------|
| N3 | The rest of Node's test suite: only a part of `test/parallel` was run (chosen by name prefix); `test/sequential`, `test/pummel`, `test/es-module`, `test/addons` never were | The run that found JT-20 covered only part of Node |
| N4 | Native addons (`.node` modules from npm packages) | Many real applications load one. They are checked as any library and must be in the store (prewarm with `--trace`, or name them) |
| N5 | nodejs.org's official binaries (a static `node`) | Identified by the same rule as the distributions' static `node` programs, but never run |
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
The cheapest step toward "fully supported" is to run what is not measured (N3 to N5, P4, P5)
and decide P1. Each is a day or less of work, and each could find a gap as Node's zlib tests found
JT-20.
