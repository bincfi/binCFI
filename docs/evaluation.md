# How binCFI 0.5.0 was tested

We ran 55 real programs, 8 projects' own test suites and 3 smaller checks twice: once with the original programs, and once protected by binCFI. The two runs should behave the same.

- **Compatibility:** in 358 scenarios, no program failed because of a new binCFI bug. The test suites and checks found none either. The exceptions are known: JIT engines need an opt-in, Varnish needs `wait` mode, and some software [doesn't work yet](#what-does-not-work-yet), including Go, Java and numpy.
- **Bug found:** binCFI's rewriting service could hang on some Python builds. This is fixed in 0.5.0.
- **Speed:** protected servers kept 29% to 87% of their original throughput in most benchmarks. Short CPU-heavy tests ran 5.6 times slower in Python and 10.5 times slower in PHP.

binCFI is a research prototype. This evaluation was run by the binCFI project itself. The [test harness](https://github.com/bincfi/bincfi-eval) is public, so you can repeat it.

## What was tested

| | |
|---|---|
| **Date** | December 31, 2026 |
| **Build** | commit [`9bf77c5`](https://github.com/bincfi/binCFI/commit/9bf77c5), just before the release. 0.5.0 has the same rewriter and loader; only the command line and the rewriting service changed afterwards |
| **System** | one machine: Ubuntu 24.04 under WSL2, glibc 2.39, 20 cores, 22 GB of memory |
| **Mode** | `deny`, where a module binCFI has not rewritten stops the program, unless noted |
| **Programs** | mostly Ubuntu's own packages, not recompiled |

Each scenario is a scripted use of a program. It compares the output, exit codes and files of the original and the protected run.

## Results by program

| Group | Scenarios | Same as the original | Exceptions |
|---|---|---|---|
| Command-line tools | 213 | 206 | 3 need a JIT, 4 use gdb |
| Servers and cloud software | 98 | 98 | none |
| Desktop programs | 34 | 20 | 14 need a JIT |
| gcc and tshark | 10 | 10 | none |
| ffmpeg | 9 | 9 | none |
| Varnish, in `wait` mode | 3 | 3 | does not start in `deny` mode |

OpenSSH's 9 scenarios are in two groups, so the rows add up to 367 for 358 different scenarios.

- **JIT (17 scenarios):** binCFI refuses code generated at run time unless you [enable it for a program](jit-status.md). In 16 of them, the program worked the same without its JIT. The other one, `python3 -X perf`, stops unless its JIT is enabled.
- **JIT already enabled:** the Node.js, HAProxy, Apache and WordPress scenarios ran with the JIT enabled for `node`, `haproxy`, `apache2` and `php-fpm`, as you would deploy them.
- **gdb (4 scenarios):** gdb makes an invalid return on purpose in a throwaway child process. binCFI reports it, as it should.

<details markdown="1">
<summary>All programs and their number of scenarios</summary>

| Group | Programs |
|---|---|
| Command-line tools | lynx 22, git 20, curl 17, vim 12, wget 12, openssl 11, perl 10, python3 10, sqlite3 9, ssh 9, bash 8, gawk 8, archive tools 6, binutils 6, gdb 5, groff 5, poppler 5, sed 5, apt 4, diffutils 4, grep 4, icu 4, make 4, rsync 4, file 3, iconv 3, sgdisk 3 |
| Servers and cloud software | ssh 9, node 8, redis 8, valkey 8, imagemagick 7, memcached 6, nginx 6, postgresql 6, bind9 5, haproxy 5, mariadb 5, mysql 5, squid 5, apache 4, unbound 4, wordpress 4, a FastAPI app 3 |
| Desktop programs | mplayer 6, lyx 5, evince 4, gedit 4, gimp 4, ssh built with clang 4, wireshark 4, okular 3 |
| Others | ffmpeg 9, gcc 5, tshark 5, varnish 3 |

</details>

<details markdown="1">
<summary>What the server, ffmpeg and Varnish scenarios cover</summary>

| Program | Scenarios |
|---|---|
| node | child processes, compute with and without JIT, crypto and zlib, files and streams, HTTP API, TLS and HTTP/2, WebAssembly |
| redis, valkey | ACL and TLS, benchmark, cluster, data types, Lua functions, persistence, replication, transactions, pub/sub and streams |
| imagemagick | composite and montage, formats, identify and compare, malformed input, batch conversion, text drawing, transforms |
| memcached | binary protocol, concurrent clients, external storage, LRU and slabs, text and meta protocol, TLS |
| nginx | lifecycle, modules, proxy cache, rewrite and authentication, static files, TLS and HTTP/2 |
| postgresql | dump and restore, parallel query and maintenance, pgbench, PL/pgSQL and extensions, replication, SQL |
| mariadb, mysql | load, replication, SQL, TLS and authentication, tools |
| bind9 | authoritative server, DNSSEC, dynamic update, remote control, secondary server |
| haproxy | health checks and failover, HTTP load balancing, runtime reload, stickiness and rate limits, TLS and HTTP/2 |
| squid | three cache storage types, authentication and rewrite, CONNECT and manager |
| apache | PHP-FPM, reload, static files and modules, TLS and HTTP/2 |
| unbound | control, local zones, TLS and HTTPS, validation |
| wordpress | admin, install and browse, REST comments, XML-RPC media |
| FastAPI app | API, load, TLS |
| ffmpeg | audio, AV1, containers, ffprobe, filters, H.264 and AAC, HEVC and Opus, lossless, VP9 and Vorbis |
| varnish | admin, cache, VCL compilation |

</details>

## Results of the test suites

The first eight are the projects' own test suites; the last three are smaller checks of ours. "Also fail on the original" means the test fails without binCFI too.

| Suite | Result under binCFI | New binCFI bugs |
|---|---|---|
| Redis | 2,857 pass | 0 |
| nginx | 5,168 tests run; 3 test files also fail on the original | 0 |
| memcached | 95 test files; 2 also fail on the original | 0 |
| HAProxy | 17 tests need the JIT, and pass with it enabled; 7 also fail on the original | 0 |
| PHP | 10,753 pass and 690 need the JIT; with it enabled, 11,444 pass and none fail because of it | 0 |
| PostgreSQL, its JIT off | 477 pass; 2 also fail on the original | 0 |
| MariaDB | 3,992 pass | 0 |
| CPython | 39,877 tests run; 1 needs the JIT, and passes with it enabled; 20 test files also fail on the original | 0 |
| Apache with PHP-FPM | all 23 checks match the original | 0 |
| FastAPI app | matches the original | 0 |
| ripgrep and fd | all 14 checks match the original | 0 |

Six more tests first looked like new failures. None was caused by binCFI: we traced them to the test setup, such as a port already in use or an unreadable directory, or to tests that also fail or skip on the original. We also repeated the whole CPython suite, because our driver had started the first run incorrectly.

## Libraries rewritten

Protecting these programs meant rewriting **2,136 different libraries** and 431 programs. Each exact build counts once, however many programs use it. The libraries include plugins and language extension modules.

binCFI rewrites everything a program might load, so some of these libraries were never loaded by a test.

## The bug we found

With some builds of Python, binCFI's rewriting service, `bincfid`, started but never finished a rewrite. A program running in `wait` mode then waited forever.

- **Cause:** those builds lack a function, `os.pidfd_open`, that the service needed. We found 33 of them among the 53 builds of Python 3.12 and later offered by the `uv` tool.
- **Fix:** 0.5.0 works without that function ([#58](https://github.com/bincfi/binCFI/pull/58)). If a rewrite can't start for any other reason, the waiting program now gets an error instead of hanging.
- **Check:** the service's tests pass on all 33 builds. Varnish, which hung before, now starts and serves requests.

## What works with a setting

| Software | By default | What to do |
|---|---|---|
| Node.js | stops at start-up, even with `--jitless` | enable its JIT |
| HAProxy with regular expressions | refuses its configuration | enable its JIT |
| PHP's opcache JIT, if you turn it on | PHP aborts | enable its JIT |
| PHP regular expressions | work, with a warning, but without PHP's own regex JIT: about 17 times slower in a small test | enable its JIT; the same test was then about 5 times slower than the original |
| PostgreSQL's JIT | queries that use it fail | enable its JIT. We checked one query, not the full test suite |
| `python3 -X perf` | stops | enable its JIT |
| Varnish | does not start | use `wait` mode, and prewarm the C compiler too. It then started in 0.9 seconds; without the compiler prewarmed, it was still waiting after 90 seconds |

"Enable its JIT" means `bincfi jit enable`, described in [JIT engines](jit-status.md).

## What does not work yet

| Limitation | Effect |
|---|---|
| **A program starts another with a cleaned environment** | **Security gap:** the child falls back from `deny` to `warn` mode, which lets it create executable memory ([details](syscalls.md#8-deliberate-limits-children-and-procselfexe)) |
| A rewritten program started directly with an empty environment | it crashes |
| Go programs | stopped by a false violation ([#27](https://github.com/bincfi/binCFI/issues/27) is one of two causes) |
| Java (OpenJDK) | does not start |
| numpy | Python exits when importing it ([#28](https://github.com/bincfi/binCFI/issues/28)) |
| Very large programs, such as containerd (46 MB) | rewriting ran out of memory at our 11 GB limit |
| Library updates | in `deny` mode, programs that use the library stop until you run `bincfi prewarm` again |
| Plugins and `LD_PRELOAD` libraries that were not rewritten | in `deny` mode, they stop the program |
| Crash backtraces and profilers | can't name functions in rewritten code |
| Prewarming a file binCFI already rewrote | rewrites it a second time ([#31](https://github.com/bincfi/binCFI/issues/31)) |

See also the [open issues](https://github.com/bincfi/binCFI/issues).

## Speed

The cost depends on how often a program makes indirect calls, jumps and returns. Interpreters do so constantly, and are affected most.

| Workload | Protected, compared with the original |
|---|---|
| nginx (6 workloads) | 45% to 87% of the throughput |
| PostgreSQL (3) | 60% to 72% |
| MariaDB (3) | 58% to 66% |
| Redis, simple commands | no slower |
| Redis, multi-key, range and pipelined commands | 32% to 41% |
| FastAPI app (2) | 43% to 46% |
| Apache with PHP | 29% |
| memcached | the same work took 16% longer |
| Python, CPU-heavy | 5.6 times slower |
| PHP, CPU-heavy | 10.5 times slower |

Throughput figures are medians of three rounds. The server and the load generator shared one machine. The two CPU-heavy tests are short (0.2 seconds for the original), so treat them as rough figures. No JIT was enabled for the protected programs.

**Start-up:** a protected nginx, Redis or PHP took 0.6 to 4.2 ms longer to start. Python went from 13 ms to 22 ms, or to 116 ms through the `bincfi run` command, most of which is the command itself.

**Rewriting:** most of it is done once, before the first run. Very large libraries are costly: PostgreSQL's JIT brings in LLVM, which made prewarming PostgreSQL take 10 minutes and 15 GB of memory.

## What this does not show

- **Compatibility, not security.** These tests check that programs still work. They don't measure how well binCFI stops attacks; see the [security limits](https://github.com/bincfi/binCFI/blob/main/SECURITY.md).
- **One machine and one distribution.** binCFI's own test suite covers others; see [compatibility](compat.md).
- **The new system-wide service** was not part of this evaluation. It has its own tests in the binCFI repository.
- **Benchmarks under WSL2** may differ from those on a server.

## Repeat it

The [harness](https://github.com/bincfi/bincfi-eval) has a quick start and a [full manual](https://github.com/bincfi/bincfi-eval/blob/main/RUNBOOK.md). Each known failure has a small script that reproduces it, listed in the [failure catalog](https://github.com/bincfi/bincfi-eval/blob/main/repros/CATALOG.md).
