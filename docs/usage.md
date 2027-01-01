# Using binCFI

This guide takes you from a fresh checkout to running programs with control-flow integrity (CFI) enforced. It covers installing the tool and the binCFI loader, protecting a program, checking that nothing runs unprotected, reading a CFI violation, keeping things working across system upgrades, and uninstalling.

For how binCFI works inside, see [design.md](design.md).

## What binCFI does

binCFI writes a **rewritten copy** of an x86-64 ELF program or library. In the copy, every `ret`, indirect `call` and indirect `jmp` is checked against the targets the binary analysis found. A hijacked transfer, for example a corrupted function pointer or return address, stops the process instead of running the attacker's choice of code. Returns are checked more strictly still: under the binCFI loader each thread keeps a **shadow stack** of the return addresses its calls pushed, and a return to a frame it tracks must go back exactly where its call came from (section 9 lists where it falls back to the target check).

Three things make it work:

- **Rewritten copies.** Originals are never modified. The copy of a program is a file you choose (`bincfi rewrite -o`). Copies of libraries go into a per-user **store**, `~/.cache/bincfi/store` (or, for servers, the system store: section 5).
- **The binCFI loader** (`/lib64/ld-bincfi64.so.2`). This is a rewritten copy of the system's `ld.so`. While it loads a program, it swaps in the store's copy of each library and connects the checks across modules.
- **Whole-process protection.** Checks are fully effective only when the program, its libraries and the loader are all rewritten. The loader reports anything that isn't, and can refuse to run it.

You don't need source code or debug information, and you don't need root except to install the loader once.

## 1. Requirements and installation

For a Python package or a private loader without root, see [Installation](installation.md).
This guide uses a source checkout and the shared loader.

**Supported systems:** x86-64 Linux with glibc 2.28 or later. That covers RHEL 8, 9 and 10 and their rebuilds, Debian 11, 12 and 13, Ubuntu 20.04 to 26.04, Amazon Linux 2023, openSUSE Leap 15.6 and Fedora. Each of these, and every glibc from 2.28 to 2.44, is tested; see [compat.md](compat.md). Programs built against older glibc (manylinux2014 wheels, vendor binaries) are supported on these systems. binCFI needs:

- GNU binutils (`as`), 2.30 or later;
- gcc, to build the loader's runtime;
- Python 3.12 or later: uv installs it on any of these systems;
- [uv](https://docs.astral.sh/uv/).

```bash
sudo apt install build-essential          # Debian, Ubuntu: binutils and gcc
sudo dnf install gcc binutils             # RHEL, Fedora, Amazon Linux
sudo zypper install gcc binutils          # openSUSE
curl -LsSf https://astral.sh/uv/install.sh | sh
```

**binCFI**, from a checkout:

```bash
cd binCFI
uv sync                                   # creates .venv with the dependencies (capstone, pyelftools)
uv run bincfi --version
```

In this guide, `bincfi` means `uv run bincfi`, or equivalently `.venv/bin/bincfi`. Put `.venv/bin` on your `PATH` to type it directly.

## 2. Install the binCFI loader (once, as root)

Rewritten programs name `/lib64/ld-bincfi64.so.2` as their interpreter, the way normal programs name `/lib64/ld-linux-x86-64.so.2`. This command rewrites the system `ld.so` into that path:

```bash
sudo .venv/bin/bincfi install-loader
```

This is the only step that needs root. The loader is shared by all users, and each user has their own store.

### Keeping the loader current across glibc upgrades (recommended)

The loader is a rewrite of one build of `ld.so`. When the package manager upgrades glibc (`libc6` on Debian and Ubuntu), the loader becomes stale. Every protected program then warns at start-up:

```
binCFI: WARNING: the binCFI loader is stale (made from another build than /lib64/ld-linux-x86-64.so.2): run `sudo bincfi install-loader`
```

Under `BINCFI_UNINSTRUMENTED=deny` or `wait`, a stale loader refuses to run anything.

On distributions without apt (dnf, zypper), run `sudo bincfi install-loader` after each glibc update. It always rewrites the loader (about 2 seconds), so there is nothing to check first.

On Debian and Ubuntu, to reinstall it automatically after every upgrade, install an apt hook. apt runs the hook as root, so binCFI refuses to install it from an installation your user can modify. Install binCFI somewhere only root can change, then add the hook:

```bash
sudo ~/.local/bin/uv venv /opt/bincfi --python /usr/bin/python3.12
sudo ~/.local/bin/uv pip install --python /opt/bincfi/bin/python /path/to/binCFI
sudo /opt/bincfi/bin/bincfi install-loader --apt-hook
```

What this does:

- It writes `/etc/apt/apt.conf.d/80bincfi-loader`. After each dpkg run, the hook runs `bincfi install-loader`, which rewrites the loader from the system `ld.so` (about 2 seconds).
- To remove the hook, delete that file.
- A `dpkg -i` run by hand bypasses apt hooks. After one, run `sudo bincfi install-loader` yourself.
- The hook follows glibc only. After updating binCFI itself, reinstall `/opt/bincfi` and run `install-loader` again.

## 3. Protect a program and run it as usual

The simplest workflow writes a protected copy of a program and fills your store with everything the program loads:

```bash
bincfi rewrite /usr/bin/sort -o sort.cfi --prewarm
```

```
/usr/bin/sort -> sort.cfi
  15931 instructions: call 930, copy 11740, icall 22, ijmp 2, jcc 1610, jmp 760, jtab 10, plt 122, ret 116, riprel 619
  new segment 0x1b000, translated code + tables 128960 bytes
  original code: 66810 bytes, unchanged and not executable; 1093 targets
  unwind tables: 118 translated FDEs, 12336 bytes
  time analyze 0.39s, emit 0.11s, assemble 0.04s, write 0.03s
  interpreter: /lib64/ld-bincfi64.so.2
  store: 6 modules (6 rewritten) in 40s, /home/you/.cache/bincfi/store
```

The copy keeps every byte of the original, but its original code is mapped without execute permission: only the translated code runs, and data a program keeps inside its code reads as before. "Targets" are the addresses indirect branches may reach (section 6).

Then run the copy like any program:

```bash
printf 'b\na\nc\n' | ./sort.cfi          # a, b, c
```

Each library is rewritten once and then reused by every program. The first `--prewarm` above took about 40 s, mostly for libc and libcrypto. Later programs that use the same libraries only rewrite what is new.

Without `--prewarm`, `rewrite` tells you which libraries the store lacks:

```
bincfi: note: not in the store /home/you/.cache/bincfi/store: libcrypto.so.3, libc.so.6; the copy runs only among rewritten modules (rewrite with --prewarm, or run `bincfi prewarm /usr/bin/sort`)
```

A copy runs only among rewritten modules, under the binCFI loader. Run with a library missing, the loader warns when it loads the original, and the program then crashes (a segmentation fault) at its first call into or return through that library (section 5):

```
binCFI: WARNING: not instrumented, CFI not enforced: /lib/x86_64-linux-gnu/libcrypto.so.3
Segmentation fault
```

Started by another loader (for example `/lib64/ld-linux-x86-64.so.2 ./sort.cfi`), a copy crashes before any of its code runs: binCFI fails closed.

## 4. Or: run installed programs protected without making copies

`bincfi run` runs a program as it is installed. The loader takes the program and its libraries from the store. First put them there with `prewarm`; you can name several programs:

```bash
bincfi prewarm /usr/bin/sort /usr/bin/head
```

```
  cached      /lib/x86_64-linux-gnu/libcrypto.so.3
  cached      /lib/x86_64-linux-gnu/libc.so.6
  ...
  rewritten   /usr/bin/head  (0.2 s)
  rewritten   /usr/bin/sort  (0.4 s)
8 modules: 2 rewritten, 6 cached in 1s; store /home/you/.cache/bincfi/store
```

On a terminal, a progress display replaces the list, and only modules that failed stay on the screen (`-v` prints the list there too):

```
[############............]  52%   4 of 7 modules   about 10s left
  libc.so.6         analyzing 32%        2s
  libm.so.6         translating 0%       2s
  libpcre2-8.so.0   translating 19%      2s
```

The first line is the whole: a bar, the modules finished, and the time left once there is enough to go on. The bar counts code, not modules, so one large library doesn't look like the last small step. Below it is each module in work, with its stage (analyzing, translating, assembling, writing) and how long it has taken so far. `rewrite`, `store put`, `analyze`, `install-loader` and `jit enable` show the same for their module. It goes to stderr; when that isn't a terminal, a plain line appears every 10 seconds instead. `-q` turns it off.

**Ctrl+C** stops a prewarm at any time. Finished modules stay in the store, unfinished files are removed, and the same command goes on from there.

```bash
bincfi run sort data.txt
bincfi run head -1 /etc/hostname
```

`rewrite --prewarm` stores the libraries but not the program itself, because its copy is the file you named with `-o`. `bincfi run sort` therefore needs `bincfi prewarm /usr/bin/sort` as well.

`bincfi run` starts a program the way a shell does (`execvp`): a name is looked up in `PATH`, and the program sees `argv[0]` as you typed it. `prewarm` and `audit` look a name up in `PATH` too (`bincfi prewarm curl`), unless a file of that name is in the current directory. **Scripts** work too: a `#!` script runs its interpreter protected, with the arguments the kernel would give it (the interpreter, its one optional argument, the script, your arguments), even when the interpreter is itself a script; a file that is neither a program nor a `#!` script runs under `/bin/sh`. `prewarm` and `audit` take a script for the programs it runs: its interpreter, and for `#!/usr/bin/env NAME` also `NAME` from `PATH`:

```bash
bincfi prewarm ./deploy.sh          # prewarms /bin/sh (dash) and what it loads
bincfi run ./deploy.sh --dry-run
```

### What prewarm finds

A program's dependency list doesn't name the **libraries it loads with `dlopen`** or the **programs it starts**. `prewarm` predicts both, and treats them differently, because missing them does different things:

| Not in the store | `warn`, `quiet` | `deny` |
|---|---|---|
| A **library** a protected program loads | It is loaded, and the program crashes at the first call into it | The program stops before the library loads (exit 127) |
| A **program** a protected program starts | It runs normally, unprotected | The same |

So `prewarm` rewrites every library it predicts: a wrong guess costs only rewrite time and store space. It leaves out the programs, says how many, and takes them, with what they need, when you ask with **`--children`**:

```
note: 4 programs it may start left out (bash, env, nologin, sh): a program without a copy runs unprotected; --children takes them too
```

Use `--children` for a program whose helpers should be protected as well: git and its commands, tshark and `dumpcap`, apt and its download methods. It can take many more modules (tshark: 843 instead of 325).

For each module it takes (the programs, their libraries, and each module found this way, in turn), `prewarm` looks at:

- **Names in the module's read-only data:**
  - a library name (`libthread_db.so.1`), looked up in the module's RUNPATH, its own directory and the system library path;
  - a name pattern (`libnss_%s.so.2`, `lib%s-plugin.so`), with each `%` conversion as a wildcard, when the name is specific enough (`lib%s.so` alone is not);
  - an absolute path to a library, a program or a `#!` script;
  - a directory of plugins (`/usr/lib/x86_64-linux-gnu/sasl2`, PAM's `security`, Wireshark's `extcap`): every library and program in it;
  - a path relative to the install prefix (`lib/gdb`).
- **A program's private RUNPATH directories**, for the programs you name: every library in them. (A library's RUNPATH is only where the names it holds are looked up: libLLVM's is LLVM's whole library directory.)
- **Programs next to a program you name**, when its data names them by a bare name: tshark starts `dumpcap`, git starts `less` and `gpg`. Only the programs on the command line get this, so it doesn't spread across `/usr/bin`, and only those that import a function that starts programs: `ls` holds "ex" and "su" too, as color codes.
- **Manifests:**
  - The default manifest: what glibc loads itself (the NSS modules named in `/etc/nsswitch.conf`, and libgcc_s).
  - Each built-in manifest whose software is loaded: `perl` when perl or libperl is, `python3` for python3 or libpython3, `binutils` for libbfd, `gconv` (glibc's character set converters) for libc.
  - Your own files with `--manifest FILE`, one path or glob per line. For a file called like a built-in manifest, write `./perl`.

It never takes a whole system directory, because every program would get all of it. Those are `/`, `/usr/bin`, `/usr/lib`, the library directories, `/etc`, `/opt`, `/tmp` and home directories. It skips directories under `/proc`, `/sys`, `/dev` or `/run`, and directories with more than 2000 entries.

**Preloaded libraries** (monitoring agents, jemalloc) are taken when `prewarm` sees them as the program will: those in `/etc/ld.so.preload` always, and those in `LD_PRELOAD` when you run `prewarm` with the same value. A service often sets it in its unit file, so give it here too. `rewrite --prewarm` and `audit` work the same way:

```bash
LD_PRELOAD=/opt/agent/libagent.so bincfi prewarm /usr/bin/python3
```

Each module found says why:

```
  rewritten   /usr/lib/x86_64-linux-gnu/sasl2/libplain.so.2  (0.3 s)  ["/usr/lib/x86_64-linux-gnu/sasl2" in libsasl2.so.2]
```

**Cost.** With an empty store, `bincfi prewarm /usr/bin/curl` rewrites 306 modules in 29 s (8 at once), using about 1 GB of memory. 270 of them were found this way, most of them glibc's converters and NSS modules, which every program shares. Later programs rewrite only what is new, and `prewarm` also remembers what it read in each module (`discovery.json` in the store, a cache you can delete), so it scans only the modules that are new to it: 4 s for a first program with 800 modules, 1 to 2 s for the next ones. Names are still looked up on disk each time, so a plugin you install later is found. A module found this way that can't be rewritten (one without a build-id, say, or one that ran out of memory) is listed, by `rewrite --prewarm` too, but the command still succeeds.

Rewrites run in parallel, at most 8 at once and half the machine's cores (`-j N` for another number), as memory allows. Each module's peak memory is estimated from its code size (about 300 bytes per byte of code) and compared with the memory free at that moment, and a module that doesn't fit beside the others waits for them. Each rewrite runs in its own process, which the kernel kills first if memory runs out, so the failure is that module's alone.

**Very large libraries.** The largest module you're likely to meet is libLLVM. The BFD library, which `as`, `nm`, `ar` and `objdump` use, can load it through LLVM's linker plugin when LLVM is installed. It takes 8 to 13 minutes and about 16 GB of memory (swap counts), once: afterwards the store has it for every program. A module too large for the memory that is free is rewritten last, by itself, so everything else is in the store within a minute or so. Before a large module starts, a notice says so:

```
Large library: libLLVM.so.18.1 (needed by LLVMgold-18.so) takes about 18 GB of memory and several minutes, once. To leave it out: --exclude '*/libLLVM*' (programs that load it then fail)
```

If you leave it out, or stop there with Ctrl+C, `as` and `objdump` still work: they didn't load the plugin for an ordinary object file. `nm` and `ar` do load it, so they stop in `deny` mode and crash in the others.

**Options:**

- `-n` (`--dry-run`) lists what would be rewritten and why, and rewrites nothing.
- `--exclude GLOB` leaves out matching modules (by name or path), and what only they would bring in: `--exclude '*/libLLVM*'`. Repeat it for more. `bincfi rewrite --prewarm` takes it too.
- `--children` also takes the programs they may start.
- `--no-discover` takes only the programs, their dependencies and the manifests.
- `--trace` runs a command once and adds every program and library its processes load, children included:

  ```bash
  bincfi prewarm --trace -- git clone --depth 1 https://example.org/repo.git /tmp/repo
  ```

  It is the surest list. It catches what the strings don't show: a name computed at run time, or a command a shell script starts. The command runs for real, unprotected, under the system loader with an audit library (`LD_AUDIT`). Run something harmless.

**What prewarm still misses:**

- library names that come only from configuration files or the user (Python modules a script imports beyond the `python3` manifest, plugins listed in a configuration file outside the plugin directory);
- programs a script or a user starts by name (a shell running commands: prewarm them, or use `--trace`);
- NSS's `libsoftokn3.so` and `libfreeblpriv3.so` on Debian 11 and Ubuntu 20.04 and 22.04, which keep them in a directory of their own. For a program that uses NSS there (`pdfsig`, for one), add `/usr/lib/x86_64-linux-gnu/nss/*.so` to the command.

Such a program runs unprotected with a warning, in every mode. Such a library stops the program in `deny` mode, and crashes it in the others.

## 5. Make sure nothing runs unprotected

**Before running**, `audit` compares a program's modules with the store:

```bash
bincfi audit /usr/bin/sort
```

```
sort            instrumented  /usr/bin/sort
libcrypto.so.3  instrumented  /lib/x86_64-linux-gnu/libcrypto.so.3
libc.so.6       instrumented  /lib/x86_64-linux-gnu/libc.so.6
loader /lib64/ld-bincfi64.so.2: installed; store /home/you/.cache/bincfi/store
```

`audit` sees only the declared dependencies. Modules loaded with `dlopen` show up at run time.

**At run time**, the environment variable `BINCFI_UNINSTRUMENTED` tells the loader what to do with a module that has no store copy:

| Value | What happens |
|---|---|
| `warn` (default) | Load the original and print one warning for each module. The program then crashes at its first transfer between that module and a rewritten one. |
| `quiet` | The same, silently. |
| `deny` | Stop before any of that module's code runs (exit status 127). |
| `wait` | Ask the rewriting service, `bincfid`, for a copy and wait while it is made; if none can be had, stop as `deny` does. See "Rewriting on demand" below. |

For example, with libcrypto missing from the store:

```bash
BINCFI_UNINSTRUMENTED=deny ./sort.cfi data.txt
# binCFI: denied: not instrumented: /lib/x86_64-linux-gnu/libcrypto.so.3      (exit 127)
```

Use `deny`: it says which module is missing and stops cleanly. `warn` only names the module before the crash. (A rewritten module's original code isn't executable, so an original library can't call into it or return to it; see section 9.)

**Where messages go.** A program's stderr isn't always a terminal. It may be a pipe that another program reads as data: Wireshark's capture child reports to its parent through stderr, and a test suite compares a program's stderr with what it expects. A warning written there would change what the program does. So the loader writes a warning to stderr only when stderr is a terminal. Otherwise it sends the warning to the system log (`journalctl -t binCFI`, or `/var/log/syslog`). A message that stops the program (`denied: ...`) goes to stderr as well, so that whoever started it can see why. A CFI violation is reported on stderr only.

`BINCFI_LOG` sends every message to one place:

- `BINCFI_LOG=stderr`: stderr, terminal or not.
- `BINCFI_LOG=syslog`: the system log.
- `BINCFI_LOG=/path/to/file`: a file, each line tagged with the process id.

Without a system log (a minimal container), warnings on a non-terminal are dropped, as they are when the system log isn't keeping up: the loader never waits for it. Set `BINCFI_LOG` there.

### Rewriting on demand: `wait` mode and `bincfid`

Wait mode requires the binCFI loader from 0.4.0 or later. If upgrading from 0.3.0, reinstall the loader first (section 2).
In `wait` mode a program runs protected without a prewarm. When a module it loads has no copy in the store, the loader
asks a service, `bincfid`, to rewrite it, and the process waits until the copy is ready. Copies go into
the store, so each module is rewritten once: the next run, and every other program using it, finds it there and never
talks to the service.

#### Which `bincfid` to use

| | Per-user service (default) | System service (`--system`, new in 0.5.0) |
|---|---|---|
| **Use it for** | your own programs, development, containers | servers, above all those that start as root and then switch user (Varnish) |
| **Serves** | only processes of the user that runs it | every user |
| **Needs root** | no (installing the loader does, once: section 2) | yes, and a binCFI that only root can change, such as `/opt/bincfi` |
| **Start it with** | `bincfi daemon start` or `bincfi daemon enable` | `sudo /opt/bincfi/bin/bincfi daemon enable --system` |
| **Run a program with** | `bincfi run PROGRAM` | `/opt/bincfi/bin/bincfi run --system PROGRAM` |
| **Store** | `~/.cache/bincfi/store` | `/var/lib/bincfi/store`: prewarmed copies shared by all, the others kept apart per user |

Both need `BINCFI_UNINSTRUMENTED=wait` in the program's environment. They have separate stores and sockets, so both can
run on one machine; a program uses the service of the store it runs with. The rest of this section describes the
per-user service; the next one covers what differs for the system service.

#### The per-user service

```bash
bincfi daemon start                          # in the background; or: bincfi daemon enable (systemd, see below)
BINCFI_UNINSTRUMENTED=wait bincfi run lynx -dump https://example.org/
```

The first run of a program pays for its rewrite: libc takes about 25 seconds, most libraries a second or less. While a
process waits on a terminal for longer than a second, a line shows what is happening, and is erased when the copy is
ready:

```
binCFI: instrumenting libc.so.6: analyzing 40%, 12 s
```

Off a terminal the wait is silent. The service also rewrites what a requested module loads (its `DT_NEEDED`
libraries), so most of a program's libraries are ready, or under way, before the loader asks for them; `--no-prefetch`
turns that off.

**When no copy can be had**, the process stops as in `deny` mode, before any of the module's code runs, and the
message says why:

```
binCFI: denied: not instrumented: /usr/lib/x86_64-linux-gnu/libfoo.so.1 (bincfid unavailable: start it with `bincfi daemon start`)
binCFI: denied: not instrumented: /usr/lib/x86_64-linux-gnu/libfoo.so.1 (rewrite failed: ...)
```

A module the rewriter refused is remembered (`bincfi store ls` lists it): the next request is answered at once.
`bincfi store forget FILE` clears it, for example after a binCFI update. A library that does not exist, or that is not
an x86-64 ELF library, is not binCFI's business: the program sees exactly what it would without binCFI (`dlopen`'s
error, ld.so's search of the next directory). A child program without a copy is asked for too; if none can be had, it
runs unprotected, with the warning, as in `deny` mode.

**If the service stops** (`bincfi daemon stop`, a crash, a restart), nothing protected is lost. A process whose modules
are in the store never needs it. A rewrite under way runs on by itself and puts its copy in the store; a process waiting
for it waits on, then takes the copy. A process that needs a new module while the service is down, with no rewrite of
that module running, is denied at once, with the message above. `bincfi daemon stop` lets running rewrites finish; a
rewrite still queued when its `--timeout` runs out is not started (the `-j` and memory limits hold while it stops), and
the processes waiting for it are denied. `--abort` ends the running rewrites too (to free their memory), and the
processes waiting for them are denied; the command fails if it cannot confirm that they ended.

**Running it with systemd.** `bincfi daemon enable` installs two user units, `bincfid.socket` and `bincfid.service`
(in `~/.config/systemd/user/`), with the full path of this `bincfi`: systemd then starts the service at the first
request, and holds the socket while it restarts. `bincfi daemon disable` removes them. Without a user systemd (WSL
without systemd, containers), use `bincfi daemon start`, which runs it in the background until you stop it.

| Command | Purpose |
|---|---|
| `bincfi daemon run\|start` | Serve in the foreground, or start it in the background (if the systemd units are enabled: start the socket). `-j N`: rewrites at once; `--no-prefetch`. |
| `bincfi daemon stop [--abort] [--timeout S]` | Stop it: it answers the processes waiting now for `S` seconds (default 10), as their rewrites finish. `--abort`: end the running rewrites (exit status 1 if that cannot be confirmed). |
| `bincfi daemon status [--json]` | Whether it runs, its rewrites with their progress, and the processes waiting. |
| `bincfi daemon log [-f] [-n LINES]` | Its log (`<store>/bincfid.log`): every request, hit, rewrite and failure. |
| `bincfi daemon enable\|disable` | Install or remove the systemd user units (with `--system`: the system's units, as root). |

**Its socket** is `$BINCFI_SOCKET` if set, otherwise `bincfi/bincfid.sock` in your runtime directory
(`$XDG_RUNTIME_DIR`, or `/run/user/UID`), otherwise, without one (no login session), `<store>/tmp/bincfid.sock`. The
loader and `bincfi daemon` follow the same rule, so they meet without settings. A service serves one store, the one
given to `bincfi daemon` (or `$BINCFI_STORE`); a process with another store set gets no copies from it.
`BINCFI_WAIT_TIMEOUT=S` limits how long a process waits in all (default: no limit; a service that stops answering
for 30 seconds is given up sooner).

**Safety.** The loader checks every copy the service sends as it checks store files: owned by you, not writable by
others, made for this loader, and of the module it opened. It talks only to a service running as your own user, and
the service only to processes of your user. Set-id programs ignore the environment, so they never use `wait` mode.

### The system service: one `bincfid` for every user

The per-user service serves only your processes. A server that starts as root and then becomes another user
(Varnish, for example) needs the system service: one `bincfid`, run by root, that serves every user. binCFI must be
installed where only root can change it (section 2 shows `/opt/bincfi`).

```bash
sudo /opt/bincfi/bin/bincfi install-loader                      # the loader must be from this version
sudo /opt/bincfi/bin/bincfi daemon enable --system              # units, the account `bincfi`, /var/lib/bincfi
sudo /opt/bincfi/bin/bincfi prewarm --system /usr/sbin/varnishd # copies shared by every user
```

Then run the server with the system store. For a systemd service, `systemctl edit varnish`:

```ini
[Service]
ExecStart=
ExecStart=/opt/bincfi/bin/bincfi run --system /usr/sbin/varnishd ...the unit's own options...
Environment=BINCFI_UNINSTRUMENTED=wait
```

Varnish also compiles its configuration with gcc at each start and reload: prewarm the compiler too (`gcc`, its `cc1`,
`collect2`, `lto1` and `lto-wrapper`, `as`, `ld.bfd`, `make`, `rm`, `mv`, `touch`, `/bin/sh`), or its first start takes minutes. If
binutils' plugin directory has `LLVMgold.so`, add `--exclude '*LLVM*'`. Its regular expressions use PCRE2's JIT:
`bincfi jit enable --system /usr/sbin/varnishd pcre2`.

- **What is shared.** `prewarm --system` fills a tree every user reads. It takes only files nobody but root can change
  (the file and every directory above it), and says which one it refused: copies are found by build-id, and anyone can
  make a library with glibc's.
- **What is made on demand** goes to a tree of the user that asked, root included, and only that user's processes load
  it. A system library that was not prewarmed is so rewritten once per user.
- **A process whose real, effective and saved uids differ** gets prewarmed copies only: it is still someone else.
- **Who may ask.** Every user. To allow one group, `systemctl edit bincfid.socket`: `[Socket]`, `SocketMode=0660`,
  `SocketGroup=GROUP`.
- **Commands.** `--system` (the same as `--store system`) works with `run`, `prewarm`, `audit`, `store`, `override`, `jit`
  and `daemon`; those that write need root. After an upgrade: `sudo bincfi store refresh --system`. `store gc --system` also
  removes the trees of users that no longer exist.
- **Not served:** services with `DynamicUser=yes` (prewarmed copies only), a module first loaded after a `chroot`, and
  containers: never mount the socket into one, its root would be taken for the machine's. A service with an AppArmor
  profile needs `/var/lib/bincfi/store/** mr,` and `/run/bincfi/bincfid.sock rw,` in it (not tested yet).
- **Limits per user:** 2 rewrites at once, and 2 GiB of copies, of which the oldest are removed first.

### Programs it starts, and code it generates

**Child programs run protected too, when the store has them.** When a protected program starts another one (`system`, `popen`, `posix_spawn`, a shell running commands, a `#!` script) whose copy is in the store, the loader runs the child through itself, just as `bincfi run` would. So the child's own store copy and libraries are used. The child sees its normal `argv[0]`, and `/proc/self/exe` names the child program. The environment, including the `BINCFI_*` settings, is passed on.

This means the store must also hold the programs your program runs. `prewarm --children` finds the ones a program names by path, in a directory it names, or next to it (section 4, "What prewarm finds"). It can't find the commands a shell script runs. Prewarm them with the script's interpreter, or use `prewarm --trace`:

```bash
bincfi prewarm /usr/bin/bash /usr/bin/sort /usr/bin/grep /usr/bin/sed
```

Protecting children is best effort: binCFI protects the program itself, and a program may start anything. A child that isn't ready runs as the original program, with the system loader and original libraries, in every mode (`deny` included), with one warning (none in `quiet` mode):

```
binCFI: WARNING: exec not followed, CFI not enforced: /usr/bin/xz (not in the store)
```

This applies to:

- programs with no store copy (prewarm them to protect them);
- set-id programs and programs with file capabilities: running them through the loader would drop their privileges;
- programs started with `execveat` on a file descriptor.

`BINCFI_FOLLOW_EXEC` changes this behaviour:

| Value | Effect |
|---|---|
| `follow` (default) | Children run protected, as above. |
| `warn` | Children run as originals, with a warning each. |
| `off` | Children run as originals, silently. |

**Code a program generates at run time** (JIT compilers) is refused, except from the engines below, in programs you opt in. In `deny` mode, making memory executable fails with "Permission denied" (most JITs then fall back to an interpreter, as pcre2 does). In `warn` mode it is allowed with one warning per process (`binCFI: WARNING: executable memory outside any module, CFI not enforced in it`), but generated code that returns into rewritten code crashes.

**JIT engines binCFI supports: PCRE2, Python's perf trampolines, PHP 8's opcache JIT, V8 (Node.js 18 and later) and PostgreSQL's LLVM JIT.** A program that needs one is opted in once, when you deploy it:

```bash
bincfi jit enable /usr/sbin/haproxy      # its regexes use PCRE2's JIT
bincfi jit enable /usr/bin/python3.12    # for python3 -X perf, PYTHONPERFSUPPORT=1
bincfi jit enable /usr/sbin/php-fpm8.3   # PHP's JIT (opcache.jit) and preg_*: opcache and pcre2
bincfi jit enable /usr/bin/node          # Node.js: V8's builtins and its JIT (v8), also with --jitless
bincfi jit enable /usr/lib/postgresql/16/bin/postgres   # PostgreSQL's JIT (postgres-llvm)
bincfi jit status                        # opted-in programs, and whether their store copies carry it
bincfi jit disable /usr/sbin/haproxy
```

The program is then launched as usual: there is no flag and no environment variable. `enable` records the choice under the store (`<store>/jit/<program path>`, kept across upgrades and prewarms) and marks the program's store copy; a copy made with `rewrite -o` carries it when it is made again. Without a name the engines are those the program loads; name one (`pcre2`, `cpython-perf`, `opcache`, `v8`) for a library it loads with `dlopen`. For PHP, opt in each program that runs PHP code with the JIT on: PHP-FPM (`/usr/sbin/php-fpm8.3` on Debian and Ubuntu, `/usr/sbin/php-fpm` elsewhere), the CLI, or Apache with mod_php; and prewarm PHP's extension modules, which it loads with `dlopen` (`bincfi prewarm` finds them by discovery, or name its extension directory). PHP's JIT is off unless its configuration turns it on (`opcache.jit_buffer_size`, PHP 8.0 to 8.3; `opcache.jit`, 8.4 and later). `prewarm` and `audit` say which programs are known to need it:

```
note: /usr/sbin/haproxy uses the pcre2 JIT engine; unless `bincfi jit enable /usr/sbin/haproxy`, a regex in its configuration (path_reg, map_reg, ...) is a fatal error
```

Only the engine's own allocator may then make executable memory, and only in that program's processes: other programs keep refusing it (grep, git and GLib also load PCRE2, and fall back to its interpreter). JIT code may call only the static functions its engine hands it, and static code may enter JIT code only from the engine's library. PHP's `preg_*` works without the opt-in, 6–7 times slower, with a warning per process; with it, at full speed. Python without the opt-in: `-X perf` and `PYTHONPERFSUPPORT=1` stop it at start-up; `sys.activate_stack_trampoline("perf")` fails (CPython 3.12 raises `SystemError`) and the program goes on without trampolines. PHP's JIT without the opt-in: its memory is refused, the loader says so once, and PHP 8.0 to 8.5 stop at their first JIT code (8.6 at start-up). Node.js needs the opt-in even with `--jitless`: V8's builtins are code of its engine (they run natively in opted-in programs only); without it node stops at start-up with a CFI violation and a note. `enable` follows symbolic links (Amazon Linux's `node` is `node-18`); openSUSE's `/usr/bin/node` is a launcher that runs `node20`: opt in `/usr/bin/node20`. nodejs.org's own binaries work too (Node 18 to 27). Node 10 and 12 are not supported (they stop at start-up). Native addons (`.node` modules) are checked as any other library; those that use Node-API work, those built directly on V8's C++ interface can crash when called ([jit-status.md](jit-status.md), N4). Java, LuaJIT and programs other than PostgreSQL that generate code with LLVM aren't supported. What binCFI does not check inside JIT code is listed under Limitations.

**PostgreSQL's JIT** (`jit = on`, PostgreSQL's default since version 12, compiles expensive queries with LLVM). Without the opt-in such a query fails with "Permission denied" and the server goes on; `jit = off` in `postgresql.conf` avoids it and needs no opt-in. To use the JIT, rewrite the server and the libraries it loads with `dlopen`, then opt in the server program itself, not a wrapper such as Debian's `pg_ctlcluster`:

```bash
bincfi prewarm /usr/lib/postgresql/16/bin/postgres /usr/lib/postgresql/16/lib/*.so
bincfi jit enable /usr/lib/postgresql/16/bin/postgres
```

The first command rewrites libLLVM too, which takes about 10 minutes and up to 16 GB of memory, once per LLVM version. Prewarm an extension you install later the same way: in `deny` mode, one without a copy can't be loaded. binCFI checks how control enters and leaves generated code, not the generated code itself. It was tested with PostgreSQL 16 and LLVM 17 on Ubuntu 24.04 ([jit-status.md](jit-status.md)).

**libffi closures** (python `ctypes` callbacks, GObject introspection) work in every mode: binCFI recognises a rewritten libffi's closure trampolines and carries out what they would do without running them, so a callback is entered like any checked indirect call.

## 6. What a CFI violation looks like

This small program has a function pointer that an attacker can corrupt (simulated here by an offset given on the command line). `secret` is only ever called directly, so it isn't a legitimate target of an indirect call:

```c
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) static void greet(void) { puts("hello"); }
__attribute__((noinline)) static void secret(void) { puts("secret code ran!"); }

int main(int argc, char **argv) {
    void (*fn)(void) = greet;
    if (argc > 2) secret();                 /* only ever called directly */
    if (argc == 2)                          /* simulates a corrupted pointer */
        fn = (void (*)(void))((char *)greet + strtol(argv[1], 0, 0));
    fn();
    return 0;
}
```

```bash
gcc -O2 -o demo demo.c
nm demo | grep -E ' (greet|secret)'       # 11c0 greet, 11d0 secret: offset 16
./demo 16                                 # the original: "secret code ran!"
bincfi rewrite demo -o demo.cfi --prewarm -q
./demo.cfi                                # hello
./demo.cfi 16
```

```
binCFI: CFI violation: icall at 0x60c57483b096 to 0x60c57483b1d0
Aborted (core dumped)                     (exit status 134, SIGABRT)
```

The message gives the kind of transfer, where it happened and where it tried to go. The kind is one of:

- `ret (return address changed; shadow stack)`: the return address is not the one its call pushed (binCFI keeps every return address on a shadow stack, as Intel CET does: no other value passes, a valid return target included);
- `ret (a jump: push; ret)`: a `ret` used as a jump, to an address the same function pushed, to something that is not a valid target;
- `signal restorer`, `rt_sigreturn`: a signal frame that the kernel did not build, or a handler that changed the interrupted address into one where binCFI cannot resume: an address in binCFI's code the kernel did not save, an address of the program that is no function or label, or one outside the program's code, such as the vDSO (see Limitations);
- `icall` (an indirect call);
- `plt`;
- a jump: `tail call`, `jump table` or `ijmp` (one the analysis could not label);
- `signal handler`: `sigaction` was given a handler that is not a valid indirect-call target.

Both addresses are run-time addresses. Subtract the module's load address (from `/proc/PID/maps`, or from a core dump) to get the site's address in the file. That offset matches what `bincfi sites` lists; here it is `0x1096`. The process stops with SIGABRT, so a core dump, if enabled, shows the state at the moment of the attack.

## 7. If a legitimate program is stopped (false violations)

The analysis is conservative. A violation in a program that wasn't under attack means the analysis missed a target or mislabelled a jump. Please report it with the message and the program.

To see how each indirect branch in a rewritten file is checked:

```bash
bincfi sites sort.cfi            # indirect jumps; --all adds indirect calls and PLT jumps
```

```
sort.cfi: 156 indirect branch sites (icall 22, ijmp 2, jtab 10, plt 122), 0 relaxed
  0x45d5  jtab   CALL             evidence: notrack, jump table
  0x74df  ijmp   CALL, then RET   evidence: no fde
  ...
```

If the violation is at an indirect jump, you can relax that one site so it accepts either class of target:

```bash
bincfi override add /usr/lib/x86_64-linux-gnu/libfoo.so.1 0x1234 --reason "false violation in foo --bar"
bincfi override list /usr/lib/x86_64-linux-gnu/libfoo.so.1
```

An override applies to the store copy of the original you name. The store copy is replaced, not edited in place. The override is kept and re-applied when the module is rewritten again. For a program's own copy, pass the jump to `rewrite` instead: `bincfi rewrite PROG -o OUT --relax 0x1234`.

## 8. The store and upgrades

- **Location:** `$BINCFI_STORE` if set, otherwise `$XDG_CACHE_HOME/bincfi/store`, otherwise `~/.cache/bincfi/store`. Every command takes `--store DIR`.
- **Lookup:** copies are found by the original's **build-id**, a hash the linker records in each file. `bincfi store path FILE` shows a file's copy.
- **Library upgrades:** an upgraded library has a new build-id, so its old copy is never used for it. The new version is simply missing from the store: `deny` stops the program with a message, `warn` loads the original with a warning and the program crashes at its first transfer through it, and `wait` has it rewritten. Run `bincfi prewarm` again for your programs after an upgrade, or `bincfi store refresh`, which rewrites the new files at the paths of the store's originals (`-n`: only list them).
- **Pinned copies:** a copy written with `rewrite -o` keeps the program's code from when it was made. Rewrite it again after the program is upgraded.
- **Permissions:** the loader ignores store files that aren't regular files owned by you (or root), or that are writable by their group or by others.
- **Looking after it:** `bincfi store ls` lists every copy with its original's path, and the remembered failures; `bincfi store verify [FILE...]` checks each copy's header and its sha256 against what was recorded when it was made; `bincfi store gc [-n]` removes copies of other formats, copies whose originals are gone, and unfinished files (not while `bincfid` runs); `bincfi store forget FILE...` removes one module's copy and its failure entry. Every writer of the store (`prewarm`, `store put`, `bincfid`) takes a lock per module, so two of them never make the same copy at once.
- **New binCFI versions** may change an interface between the loader and rewritten copies. Every copy records the version of each interface it uses, and the loader runs only copies whose versions it serves; it ignores the others with a message that says what to update ("needs a newer loader: run `sudo bincfi install-loader`", or "made by an older binCFI: run `bincfi prewarm`"). After updating binCFI, run `sudo bincfi install-loader`, then `bincfi prewarm` your programs: it remakes only the copies whose interfaces changed (after a change to the JIT interface, only JIT engines' copies). Add `--refresh` to also remake copies another binCFI made, which brings them fixes that changed no interface. `bincfi audit PROGRAM` shows copies that need prewarm, and whether the installed loader was made by this binCFI. [abi.md](abi.md) explains the rules.

## 9. Limitations (current version)

The system calls binCFI intercepts, and those it leaves alone, are listed in [syscalls.md](syscalls.md).

- **A copy runs only under binCFI**, among rewritten modules: its original code isn't executable. Under another loader it crashes at once; in `warn` or `quiet` mode, an uninstrumented library crashes the program at its first call into or return to rewritten code. Use `deny` and `bincfi prewarm` (section 5).
- **Children that aren't ready** (no store copy, set-id, `execveat` on a descriptor) run unprotected, in every mode (in `wait` mode, a child without a copy is asked for first); see section 5. binCFI protects the process itself; protecting what it starts is best effort ([syscalls.md](syscalls.md) §8). A child started with an empty environment (`env -i prog`) is protected with its parent's store, but in the default mode (`warn`) and following (`follow`), since its environment has no `BINCFI_*` setting.
- **binCFI's own memory isn't yet protected from the program it guards.** An exploit that can already make policy-compliant calls with chosen arguments (`madvise`, `mprotect`, writes through `/proc/self/mem`) can turn the checks off. The fix is planned for M7 ([syscalls.md](syscalls.md) §9).
- **Generated code** (JITs) isn't supported, except PCRE2's, Python's perf trampolines, PHP's opcache JIT, V8 (Node.js 18 and later) and PostgreSQL's LLVM JIT in programs opted in with `bincfi jit enable` (section 5); the known gaps of the last three and what has not been tested are listed in [jit-status.md](jit-status.md): `deny` mode refuses it, and in `warn` mode it crashes when it returns into rewritten code. libffi closures (ctypes callbacks) are supported, as signal handlers too.
- **In a program opted in to a JIT engine,** binCFI checks how control enters JIT code and how it leaves, not the JIT code itself, which runs natively: its own indirect jumps and calls, its system calls, and a return to any address it computes are unchecked (a corrupted pointer it loads can reach any of binCFI's translated code; the shadow stack catches such a call at its first return). One function of V8, `CheckStackGuardState`, may also return to another address in V8's JIT memory than the one it was called from, because V8 moves its code while it runs (cases.md JIT-26). The pages of the engine's modules that hold its entries are executable in that program's processes, original code included: 4 for PCRE2, 1 for Python; for PHP most of the program's (590 of 821 pages for Ubuntu 24.04's php8.3, the VM's handlers and every function PHP's modules can hand the JIT) and of its extensions'. Python's `-X perf_jit` and its experimental JIT stay refused.
- **Static programs** have no loader: their copy carries binCFI's runtime and runs on its own, whether started by `bincfi run`, by a protected parent or as a `rewrite -o` copy. A static program's dynamically linked children aren't followed (they run as originals).
- **Under `bincfi run`,** the auxiliary-vector entry `AT_EXECFN` names the loader. `/proc/self/exe` names the program.
- **setuid/setgid programs:** `rewrite` never copies the set-id bits; an administrator grants them if wanted. A set-id copy runs with the loader ignoring your environment and store, so its libraries load unprotected, and it crashes at the first transfer into one of them.
- **Very large libraries are slow to rewrite.** libLLVM (57 MB of code) takes 8 to 13 minutes and about 16 GB of memory; `prewarm` rewrites such a module last, by itself, and says so first (section 4).
- **The shadow stack** works like Intel CET's: every return must go back where its call came from, with no fallback. It follows `setjmp`/`longjmp`, `getcontext`/`setcontext`/`swapcontext`/`makecontext` (coroutines, also resumed on another thread), `vfork`, signals and C++ exceptions and thread cancellation, as glibc and libgcc do under CET, and coroutine switches that load a stack pointer passed to them (boost.context's, so PHP's Fibers from 8.1, Boost.Coroutine2 and Boost.Fiber: each stack gets its own shadow stack, two mappings and at most 8 MiB of address space; `bincfi rewrite` lists them as `stack_switch` among the shadow stack anchors; such a switch costs about 0.5 µs, two system calls, where PHP's own takes 35 ns). Boost's default `fixedsize_stack` allocates stacks with malloc, which binCFI does not see freed: their shadow stacks stay until a coroutine starts at the same address, so a program that keeps creating coroutines at new addresses can run out of them (32,768); use `protected_fixedsize_stack` or `pooled_fixedsize_stack` (docs/cases.md SS-14). What it cannot follow is admitted and stops at a violation if it runs, as under CET:
  - **other stack switches** (nongnu libunwind's `unw_resume`, Go's runtime, a coroutine library whose new coroutine starts with a `ret` into its function, such as Ruby's fibers, or that switches with `pop %rsp`): `bincfi rewrite` warns, "N stack switches binCFI does not follow" where it sees the switch;
  - **a signal handler that changes the interrupted address into another address in binCFI's code**, for example one that skips a faulting instruction (`RIP += 2`): refused, so that a forged signal frame cannot enter binCFI's code anywhere (SROP). A handler may resume at a function or a label of the program; any other address it sets is refused the same way;
  - a `vfork` child that calls `vfork` again; a thread created with plain `clone` (glibc before 2.34 creates threads that way) whose stack is larger than `RLIMIT_STACK` and that nests more than `RLIMIT_STACK`/8 calls, or a stack larger than 2 GiB with more than 256M nested calls (the shadow stack overflows first: SIGSEGV).

  Each thread reserves address space for its shadow stack and a twin of it (`MAP_NORESERVE`, so no memory is committed): twice its stack's size for threads glibc 2.34 and later creates, twice `RLIMIT_STACK` for the main thread and for threads created with plain `clone`, and at most 4 GiB in all, as much as a CET shadow stack. Under `ulimit -s unlimited` with an address-space limit (`ulimit -v`, systemd `LimitAS=`), the main thread takes 4 GiB, and on glibc before 2.34 each thread 4 GiB more; if the limit is smaller, the process stops with "cannot map a shadow stack for a thread". Under `vm.overcommit_memory=2` the kernel ignores `MAP_NORESERVE`, so the reservation also counts against the commit limit.

  The `%gs` register holds the shadow stack: `arch_prctl(ARCH_SET_GS)` fails with `EPERM` (with a warning unless `quiet`), and `bincfi rewrite` refuses a module that writes `%gs`. Tools that rewrite return addresses at run time are reported as violations: **uretprobes** (`perf probe -x … %return`, bpftrace `uretprobe:`) on a protected process, and gcc's split stacks (`-fsplit-stack`, `__morestack`). The shadow stack is ordinary memory at a random address: it is not write-protected as CET's is (M7).
- **Signal handlers** see the interrupted address as the processor saved it: an address in binCFI's code for the program (its translated copy of the instruction, or binCFI's own code). Every rewritten file carries unwind tables for that code, so C++ exceptions thrown from handlers, `backtrace()` in handlers (profilers), and thread cancellation work as without binCFI. Return addresses above the interrupted frame are the program's own. `dladdr` of the interrupted address, and `si_addr` of a fault, name no function of the program: crash reporters show a binCFI address for the faulting frame.
- **Kernel interfaces** binCFI handles in its own way ([syscalls.md](syscalls.md) §0): rseq critical sections work (librseq's layout; `bincfi rewrite` refuses a module whose sections it cannot translate completely, such as descriptors built at run time), and only the standard rseq signature can be registered; syscall user dispatch (`PR_SET_SYSCALL_USER_DISPATCH`) is refused; `personality(READ_IMPLIES_EXEC)` is ignored, and a program marked as needing an executable stack gets a non-executable one (code on the stack never runs under binCFI); seccomp filters that check the caller's address refuse binCFI's calls.
- **Retpolines lose their protection against Spectre v2.** Programs built with them (Clang's `-mretpoline`, GCC's `-mindirect-branch=thunk` and `-mfunction-return=thunk`, lld's `-z retpolineplt`) work, and their targets are checked as everywhere else, but binCFI replaces each retpoline with an ordinary checked jump or return, which the processor predicts. If you rely on retpolines against branch target injection, don't run the program under binCFI.
- **Not supported:** 32-bit programs; modules built with kernel-style `-fsanitize=kcfi` (refused); the Intel CET shadow stack in hardware: rewritten copies are marked as not supporting it, so on a machine that enables it the protected process runs with binCFI's software shadow stack instead.
- **Debugging:** gdb works on rewritten programs, but breakpoints on original addresses aren't redirected to the translated code yet.

## 10. Uninstall

Remove the apt hook first, if you installed it: it reinstalls a missing loader after the next dpkg run.

```bash
sudo rm -f /etc/apt/apt.conf.d/80bincfi-loader   # the apt hook (section 2)
sudo rm -rf /opt/bincfi                          # the root-owned installation, if you made one for the hook
sudo rm -f /lib64/ld-bincfi64.so.2               # the binCFI loader
rm -rf ~/.cache/bincfi                           # your store (and the test caches); each user has their own
```

- If you set `BINCFI_STORE` or `XDG_CACHE_HOME`, the store is at that location instead (section 8).
- Copies you made with `rewrite -o` are ordinary files: delete them. Without the loader they no longer start.
- binCFI never modifies the original programs and libraries, so nothing else needs restoring.
- Finally, delete the checkout and its `.venv`.

## Command summary

| Command | Purpose |
|---|---|
| `bincfi docker generate IMAGE [-o FILE]` | Generate a [Dockerfile](docker.md) for review. |
| `bincfi docker harden IMAGE -t TAG [--validate]` | Build a protected image. Both Docker commands default to prewarm and wait, with `--mode deny` for fixed workloads. |
| `sudo bincfi install-loader [--apt-hook]` | Install or refresh `/lib64/ld-bincfi64.so.2` (always rewritten from the system `ld.so`); optionally the apt hook. |
| `bincfi rewrite PROG -o OUT [--prewarm]` | Write a protected copy of a program, which runs as `./OUT`. |
| `bincfi prewarm PROG... [--manifest NAME\|FILE] [-n] [--children] [--exclude GLOB] [--no-discover] [--refresh] [-j N] [-q\|-v]` | Rewrite programs and every library they load into the store, predicted from their strings, directories and manifests; with `--children`, also the programs they may start. |
| `bincfi prewarm --trace -- CMD [ARGS]` | Run a command once, unprotected, and rewrite everything its processes loaded. |
| `bincfi run PROG [ARGS]` | Run an installed program or a `#!` script with store copies. |
| `bincfi audit [--loader PATH] PROG` | Show which of a program's modules the store has (PROG: a path, or a name in `PATH`). |
| `bincfi store put\|path FILE...` | Add one module to the store, or show where its copy is. |
| `bincfi store ls\|verify\|gc\|forget\|refresh` | List the store, check its copies, remove what is no longer needed, forget a module, rewrite upgraded originals (section 8). |
| `bincfi daemon run\|start\|stop\|status\|log\|enable\|disable` | The rewriting service of `wait` mode: your own, or with `--system` one for every user (section 5). |
| `bincfi sites FILE` | List a rewritten file's indirect-branch sites and their checks. |
| `bincfi override add\|remove\|list ORIGINAL [SITE...]` | Relax mislabelled jumps in a store copy. |
| `bincfi jit enable\|disable\|status [PROG] [ENGINE...]` | Let a program's JIT engines (PCRE2, Python's perf trampolines, PHP's opcache, V8, PostgreSQL's LLVM) make JIT code, or stop it. |
| `bincfi analyze FILE [--json]` | Show the analysis only: targets by class, jump tables. |

| Environment variable | Effect |
|---|---|
| `BINCFI_UNINSTRUMENTED=warn\|quiet\|deny\|wait` | What the loader does with an unprotected module, generated code, or a stale loader; `quiet` also silences the warning for a child that runs unprotected. |
| `BINCFI_FOLLOW_EXEC=follow\|warn\|off` | Whether children of a protected program run protected (default `follow`). |
| `BINCFI_LOG=stderr\|syslog\|FILE` | Where the loader's messages go. By default a warning goes to stderr on a terminal, else to the system log; a message that stops the program goes to stderr in any case. |
| `BINCFI_SYSLOG=SOCKET` | The system log's socket (default `/dev/log`). |
| `BINCFI_STORE=DIR` | Use another store. |
| `BINCFI_SOCKET=PATH` | `wait` mode: the service's socket (section 5). |
| `BINCFI_WAIT_TIMEOUT=S` | `wait` mode: the longest a process waits for copies, in seconds (default: no limit). |
