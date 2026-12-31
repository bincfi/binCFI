# Install binCFI

binCFI adds control-flow integrity to x86-64 Linux programs by rewriting their ELF binaries,
libraries and dynamic loader. It keeps the originals intact. This is a research prototype for
evaluation. Review the [security limits](https://github.com/bincfi/binCFI/blob/main/SECURITY.md)
before use.

This page runs a Linux program directly on your host. To work with a container,
see [Harden a Docker image](https://bincfi.dev/docker/). The Docker commands
require binCFI 0.5.0 or later and a Docker daemon.

## Requirements

Use x86-64 Linux with glibc 2.28 or later, Python 3.12 or later, GCC and GNU binutils 2.30
or later. The package manager installs Capstone and pyelftools. Install the native tools
separately, for example with `sudo apt install build-essential` on Debian or Ubuntu,
or `sudo dnf install gcc binutils` on Fedora.

## Install the command

To install from PyPI, choose **one** of these commands.

```bash
uv tool install --python 3.12 bincfi
# or
pipx install --python python3.12 bincfi
```

With pip, use a virtual environment.

```bash
python3.12 -m venv ~/.venvs/bincfi
source ~/.venvs/bincfi/bin/activate
python -m pip install bincfi
```

To try a build before publication or install a downloaded [release](https://github.com/bincfi/binCFI/releases),
replace `bincfi` in the install command with the path to the wheel. To build your own wheel,
run `uv build --no-sources` in a clean checkout and look in `dist/`.

## Try it without root

Check `bincfi --version`, then run this example in a subshell. It uses a private loader, store
and daemon. The short path matters because a rewritten program has limited space for its
interpreter name. Use an executable filesystem if your system mounts `/tmp` with `noexec`.

```bash
(
    set -e
    work=$(mktemp -d /tmp/bc.XXXXXXXX)
    loader="$work/ld"
    export BINCFI_STORE="$work/store" BINCFI_SOCKET="$work/daemon.sock"
    export BINCFI_UNINSTRUMENTED=wait BINCFI_LOG=stderr
    bincfi install-loader --dest "$loader"
    bincfi prewarm --no-discover --loader "$loader" /usr/bin/true
    bincfi audit --loader "$loader" /usr/bin/true
    bincfi daemon start --socket "$BINCFI_SOCKET" --loader "$loader"
    trap 'bincfi daemon stop --socket "$BINCFI_SOCKET"' EXIT
    bincfi run --loader "$loader" /usr/bin/true
    bincfi run --loader "$loader" /usr/bin/echo 'Hello from binCFI'
    bincfi store verify
    echo "Temporary files are in $work"
)
```

Look for `instrumented` next to `true` and `libc.so.6`, then `Hello from binCFI`
and a verification report ending in `0 bad`. The `true` program runs from the prewarmed store. The daemon rewrites `echo` on demand.
The subshell stops the daemon on exit. You can remove the printed temporary directory
afterward. For regular use, see the [user guide](https://bincfi.dev/usage/) for installing
a shared loader, managing the service, upgrades and removal.

To update the CLI, use `uv tool upgrade bincfi`, `pipx upgrade bincfi` or
`python -m pip install --upgrade bincfi` in the same environment. Rebuild your loader after
a binCFI or glibc update and restart any running binCFI service. The 0.3.0 loader predates
wait mode. See the [0.4.0 upgrade instructions](https://bincfi.dev/releases/0.4.0/). Stop the service before
uninstalling the CLI with the corresponding package manager.
