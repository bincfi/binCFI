# Interface versions: which loader runs which rewritten copy

binCFI's pieces are made at different times: the loader (`/lib64/ld-bincfi64.so.2`) when
`install-loader` runs, each store copy when `prewarm` or `store put` makes it, a `rewrite -o`
program when it is rewritten. After an upgrade, an old copy normally runs next to a new one in
one process (prewarm keeps the copies it has), under a loader that may be older or newer than
both. This page says how binCFI decides which combinations may run, and how a change to binCFI
keeps that decision right. The numbers live in `src/bincfi/abi.py`, the one source the
rewriter, the loader (rt.c, compiled with them) and the store take them from.

## The interface vector

Every rewritten file carries 8 bytes at offset 160 of its binCFI header. Each byte is one
**interface**: something the loader and a copy, or two copies, must agree on. Its value is the
version of that interface the copy uses; **0 means the copy does not use it**. Versions start
at 1.

| Byte | Interface | What it covers | Non-zero in |
|---|---|---|---|
| 0 | `core` | the header's fixed part; the link page's slots; the RET/CALL/IJ/tail/jump-table lookups and the loader's cross-module dispatchers (registers, flags, stack); the MTT tables; the shadow stack (the per-thread header at `%gs`, its entries and their twins, the push in call stubs and the pop in returns); translated unwind tables | every copy |
| 1 | `sys` | hooked `syscall` sites (the site table, `rt_syscall`), clone-family stubs and the child's first handler, translated rseq descriptors | copies with system-call sites or rseq (libc, ld.so, a few others) |
| 2 | `hooks` | M5d's hooks: glibc's and libgcc's anchors (setjmp/longjmp, contexts, vfork, cancellation, eh_return), stack switches (cases.md SS-14), the landing-pad table | glibc, libgcc_s, C++ modules with landing pads, coroutine code |
| 3 | `ffi` | libffi's closures (header field 84, flags 8 and 64, `MAP_FFI`) | libffi |
| 4 | `jit` | JIT engines: the engine id and the opt-in word (header 144, 148), the JIT record, gates, the engine dispatchers (link page 40, 88), `runtime/jit.s` and the loader operations it calls | engine modules (PCRE2, libpython, PHP and its extensions, libnode and `node`), programs opted in with `bincfi jit enable` |
| 5–7 | reserved | 0 until a new interface needs one | none |

The rewriter sets each byte from what it emitted (rewrite/emit.py `_abi_line`): `sys` if it
hooked a system call or translated rseq descriptors, `hooks` if it placed one of M5d's hooks
or a landing-pad table, `ffi` for libffi, `jit` for an engine module; `bincfi jit enable` sets
`jit` with the opt-in word. Nothing is decided by hand per module. `bincfi sites FILE` and
`bincfi audit` show a copy's vector.

## The loader's rule

The loader serves each interface over a range **[MIN, CUR]**: CUR is the newest version it
knows, MIN the oldest it still serves. It loads a copy only if **every non-zero byte of the
copy's vector is inside the loader's range for that byte**. A byte the loader has no interface
for (a newer binCFI's) has no range: a copy using it is refused.

A refused copy is a store miss, handled by the mode (`deny` stops, `warn` loads the original),
with a message that names the side to update:

```
binCFI: WARNING: store copy ignored, needs a newer loader (interface jit 2, this loader serves 1-1): run `sudo bincfi install-loader`
binCFI: WARNING: store copy ignored, made by an older binCFI (interface core 1, this loader serves 2-2): run `bincfi prewarm`
```

A rewritten program the kernel starts directly stops with the same reason ("cannot run this
program: ..."): its original code is not executable, so it cannot run as an original either.

## What prewarm rewrites

`prewarm` and `store put` read each copy's vector. A copy is **current** when every non-zero
byte is at this binCFI's CUR; otherwise it is rewritten, as a missing one is. After a change
to the `jit` interface only copies with `jit` non-zero are made again: libc, libstdc++ and
libLLVM keep their copies. `prewarm --refresh` also rewrites copies another binCFI made (the
stamp below), to bring them fixes that changed no interface.

## Changing an interface: the bump

A commit that changes what the loader and a copy, or two copies, expect of each other bumps
the field of that interface in `abi.py`:

- **Additive**: the new loader still serves copies of the old version, and old and new copies
  still work together in one process. **CUR + 1**, MIN unchanged. Old copies keep running;
  prewarm upgrades them; an old loader refuses the new copies with "needs a newer loader".
  Example: a new kind of entry in the JIT record that old records simply lack.
- **Breaking**: anything else. **CUR + 1 and MIN = CUR.** Copies of the old version stop
  loading ("made by an older binCFI") until prewarm makes them again. Example: different
  registers for the cross-module dispatchers (a breaking `core` bump: every copy uses `core`,
  so every copy is made again; the other fields keep their numbers).

A fix that changes no interface (an analysis improvement, a bug fixed inside the loader or the
rewriter) bumps nothing. Two copies in one process differ in a field only inside the loader's
range, which only additive bumps widen, so they work together by definition: **a change to
anything copies share with each other (the shadow stack's entries, unwind tables, the engine modules
of one engine) is breaking**.

Record every bump in the history below. `tests/unit/test_abi.py` keeps a snapshot of each
interface's definitions (the header struct, link slots, record layouts, shadow-stack offsets,
flags): a change to them without a bump of their field fails, and says how to proceed.

## The header format

The format number (offset 8 of the header) only says where the vector is. It changes when the
header's fixed part changes in a way that moves the vector (practically never); the store
directory is named after it (`f12`), and every field restarts at 1.

## The stamp: which binCFI made a file

Every rewritten file also carries, in a section that is not loaded (`.bincfi.made`), a hash
of the binCFI code that made it (`abi.made_by`: the package's `.py`, `.s`, `.c` and `.h`
files, committed or not). It is never checked when a program runs. `prewarm --refresh` uses
it, `bincfi audit`, `prewarm` and `rewrite` use the loader's to say when the installed loader was made by
another binCFI, and `bincfi jit enable` remakes an engine module's copy that is not an engine
copy and that another binCFI made (made before its engine was supported).

## Installing the loader

`install-loader` always rewrites the loader (about 2 seconds), and the apt hook runs it after
every dpkg run, so the installed loader follows the installed binCFI. After updating binCFI:

```bash
sudo bincfi install-loader      # the loader serves this binCFI's interfaces
bincfi prewarm PROGRAM...       # remakes the copies whose interfaces changed (--refresh: all others too)
```

## bincfid's protocol: an interface outside copies

In `wait` mode the loader talks to `bincfid` (docs/design.md, M6), which comes from the user's
binCFI while the loader is system-wide: the two may come from different binCFIs, as a loader and
a copy may. The protocol has its own range, `PROTO_MIN`-`PROTO_CUR` in
`src/bincfi/daemon/protocol.py`, the one source of its numbers and layouts; rt.c's `waitc.c` is
compiled with them (`protocol.cflags`) and asserts its structures' sizes against them.

- Every message carries `proto`; the service answers a request outside its range with
  `FAIL VERSION`, and the loader denies the module with that reason (wait mode's rule, D1).
- A change a loader of the previous version can still follow (a new reply field at the end, a new
  `FAIL` code) bumps `PROTO_CUR`; a change it cannot follow also sets `PROTO_MIN` to it.
- The request carries the loader's header format and its interface ranges, so the service never
  makes a copy that loader would refuse: it answers `FAIL INTERFACE` ("loader from another
  binCFI: `sudo bincfi install-loader`") instead. The copy itself is checked by the loader as a
  store file is (the interface vector above), so the protocol never decides which copy runs.

The protocol is not part of a copy: changing it never bumps the header format or a field of the
interface vector.

## History

| Date | Format / field | Version (MIN-CUR) | Kind | Why |
|---|---|---|---|---|
| 2026-12-26 | format 12, every field | 1-1 | new | the interface vector replaces "same format" as the rule; the JIT record of 28 bytes (static zones, cases.md JIT-17/18) and everything before it are version 1 |
| 2026-12-26 | `jit` | 1-2 | additive | V8's copy asks the loader about the changed return address of one function (shadow stack op 11, cases.md JIT-26); copies of version 1 never ask, and report the violation as before |
| 2026-12-29 | bincfid's protocol | 1-1 | new | `wait` mode (M6): the loader asks the user's service for a missing copy |
| 2026-12-30 | `jit` | 1-3 | additive | libLLVM's copy passes the functions it looks up by name to the loader, which answers with stubs (shadow stack op 12, cases.md JIT-28), and a record can limit its engine to its own program (flag 2); copies of versions 1 and 2 do neither |
