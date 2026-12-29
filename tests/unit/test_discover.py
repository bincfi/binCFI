# SPDX-License-Identifier: BSD-2-Clause
"""Proactive prewarm (docs/cases.md DEP-7): what discovery finds a program may load with
dlopen or start with exec, beyond its dependency list and the manifests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from bincfi import deploy, discover, store
from bincfi.cli import main
from bincfi.elf import ElfImage
from tests.system import static_lib, system_lib


def _cc(out: Path, source: str, *flags: str) -> Path:
    src = out.with_suffix(".c")
    src.write_text(source)
    subprocess.run(["gcc", "-O0", "-o", out, src, *flags], check=True)
    return out


def _lib(out: Path, *strings: str, flags: tuple[str, ...] = ()) -> Path:
    """A shared library whose read-only data holds `strings`."""
    items = ", ".join('"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"' for s in strings) or '""'
    return _cc(out, f"__attribute__((used)) const char *const names[] = {{{items}}};\nint f(void) {{ return 1; }}\n",
               "-shared", "-fPIC", *flags)


@pytest.fixture
def tree(tmp_path) -> dict[str, Path]:
    """prefix/lib/libmain.so names, by each source: a library by name (next to it), a pattern,
    a plugin directory (a library and a program in it), a program and a script by absolute
    path, a directory relative to its install prefix, and a private RUNPATH directory; plus
    names that must find nothing."""
    pre = tmp_path / "prefix"
    lib, plugins, private, rel, bindir = pre / "lib", pre / "lib" / "plugins", pre / "private", pre / "lib" / "relplug", pre / "bin"
    for d in (lib, plugins, private, rel, bindir):
        d.mkdir(parents=True)
    t = {
        "byname": _lib(lib / "libbyname.so"),
        "pat": _lib(lib / "libpat_x.so"),
        "plugin": _lib(plugins / "plug1.so", str(lib / "libdeep.so")),  # names a library found only through it
        "deep": _lib(lib / "libdeep.so"),
        "helper": _cc(bindir / "helper", "int main(void) { return 0; }\n"),
        "relplug": _lib(rel / "r.so"),
        "priv": _lib(private / "libpriv.so"),
        "nobid": _lib(plugins / "nobid.so", flags=("-Wl,--build-id=none",)),
    }
    shutil.copy(t["helper"], plugins / "phelper")
    script = bindir / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    t["script"] = script
    t["main"] = _lib(
        lib / "libmain.so",
        "libbyname.so", "libpat_%s.so", str(plugins), str(t["helper"]), str(script), "lib/relplug",
        # nothing: a missing library, OpenSSL's every-library pattern, a system directory, /proc
        "libnothere.so", "lib%s.so", "/usr/lib/x86_64-linux-gnu", "/proc/self/exe", "/usr/bin",
        flags=(f"-Wl,-rpath,{private}",),
    )
    return t


def test_module_candidates(tree):
    """Named (given to prewarm), a module's private RUNPATH directory is a plugin directory;
    otherwise only the names it holds are looked up there."""
    got = {os.path.realpath(p): why for p, why in discover.module_candidates(tree["main"], named=True)}
    want = {k: tree[k] for k in ("byname", "pat", "plugin", "nobid", "helper", "relplug", "priv")}
    for k, p in want.items():
        assert os.path.realpath(p) in got, (k, got)
    plugins = tree["plugin"].parent
    assert got[os.path.realpath(plugins / "phelper")] == f'"{plugins}" in libmain.so'
    assert got[os.path.realpath(tree["pat"])] == '"libpat_%s.so" in libmain.so'
    assert got[os.path.realpath(tree["priv"])].startswith("RUNPATH ")
    assert got[os.path.realpath(tree["helper"])] == f'"{tree["helper"]}" in libmain.so'
    sh = os.path.realpath("/bin/sh")
    assert sh in got  # the script's interpreter
    assert os.path.realpath(tree["deep"]) not in got  # named only by the plugin: found when it is scanned
    extra = set(got) - {os.path.realpath(p) for p in want.values()} - {sh, os.path.realpath(plugins / "phelper")}
    assert not extra, extra  # nothing from the names that must find nothing
    unnamed = {os.path.realpath(p) for p, _ in discover.module_candidates(tree["main"])}
    assert unnamed == set(got) - {os.path.realpath(tree["priv"])}


def test_prewarm_modules_discovers_transitively(tree):
    found: dict[str, str] = {}
    mods = deploy.prewarm_modules([tree["main"]], discover=True, found=found)
    paths = {os.path.realpath(p) for _, p in mods if p is not None}
    deep = os.path.realpath(tree["deep"])
    assert deep in paths and found[deep] == f'"{tree["deep"]}" in plug1.so'
    assert os.path.realpath(tree["main"]) not in found  # given, not found
    plain = deploy.prewarm_modules([tree["main"]])
    assert deep not in {os.path.realpath(p) for _, p in plain if p is not None}


def test_auto_manifests():
    triggers = deploy.manifest_triggers()
    assert set(triggers) == {"perl", "python3", "binutils", "gconv"}
    assert deploy.auto_manifests(["libc.so.6", "libperl.so.5.38", "ls"]) == {"perl": "libperl.so.5.38", "gconv": "libc.so.6"}
    assert deploy.auto_manifests(["python3.12"]) == {"python3": "python3.12"}
    # Debian's and Ubuntu's perl has libperl built in: perl by its own names (DEP-15)
    for name in ("perl", "perl5.38.2", "perl5.38-x86_64-linux-gnu"):
        assert deploy.auto_manifests([name]) == {"perl": name}
    assert deploy.auto_manifests(["perlbug", "libperlio.so.1"]) == {}


def test_perl_brings_its_xs_modules():
    """Prewarm of the system perl predicts the XS modules that perl loads, with or without libperl.so
    (DEP-15: Ubuntu's perl has none, and a Perl script's XS modules were missed: shasum's
    Digest::SHA, run-mailcap's Encode). The system perl by its path, not the first on PATH (a
    perlbrew perl), and its Fcntl.so as it loads it, so a distro copy cannot stand in for it."""
    perl = Path("/usr/bin/perl")
    if not perl.exists():
        pytest.skip("needs /usr/bin/perl")
    run = subprocess.run([perl, "-MFcntl", "-e", 'print "$_\\n" for @DynaLoader::dl_shared_objects'],
                         capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    fcntl = [line for line in run.stdout.splitlines() if line.endswith("/Fcntl.so")]
    if run.returncode != 0 or not fcntl:
        pytest.skip("/usr/bin/perl has no dynamic Fcntl module")
    got = {os.path.realpath(p) for _, p in deploy.prewarm_modules([perl], discover=True,
                                                                   memory=discover.Memory()) if p is not None}
    assert os.path.realpath(fcntl[0]) in got, sorted(got)


def test_siblings_of_a_named_program(tmp_path):
    """A program prewarm is given may run programs next to it by a bare name (tshark's dumpcap):
    taken for named programs only, and only if the program can start others (DEP-11): ls holds
    "ex" and "su" as LS_COLORS codes. man starts groff through libpipeline."""
    d = tmp_path / "bin"
    d.mkdir()
    companion = _cc(d / "companion", "int main(void) { return 0; }\n")
    body = '__attribute__((used)) const char *n = "companion";\n'

    def finds(prog: Path, named: bool = True) -> bool:
        return os.path.realpath(companion) in {os.path.realpath(p) for p, _ in discover.module_candidates(prog, named=named)}

    starts = _cc(d / "starts", body + "#include <unistd.h>\nint main(void) { return execlp(n, n, (char *)0); }\n")
    assert finds(starts) and not finds(starts, named=False)
    assert not finds(_cc(d / "colors", body + "#include <stdio.h>\nint main(void) { return puts(n); }\n"))
    _cc(tmp_path / "libpipeline.so", "int pipeline_run(const char *n) { return 0; }\n", "-shared", "-fPIC")
    pager = body + "int pipeline_run(const char *);\nint main(void) { return pipeline_run(n); }\n"
    assert finds(_cc(d / "pager", pager, str(tmp_path / "libpipeline.so")))
    if static_lib("libc.a").exists():
        static = _cc(d / "static", "int main(void) { return 0; }\n", "-static")
        assert discover.starts_programs(ElfImage.from_path(static))  # imports nothing: it may


def test_programs_and_libraries(tmp_path):
    """In doubt a library: a missed one breaks the program (DEP-11). libcap's PAM plugin has an
    interpreter and no soname, libc.so.6 an interpreter."""
    main_c = "int main(void) { return 0; }\n"
    interp = '__attribute__((section(".interp"), used)) const char i[] = "/lib64/ld-linux-x86-64.so.2";\nint f(void) { return 1; }\n'
    assert discover.is_program(_cc(tmp_path / "pie", main_c, "-pie", "-fPIE"))
    assert discover.is_program(_cc(tmp_path / "fixed", main_c, "-no-pie"))
    assert not discover.is_program(_cc(tmp_path / "pam_x.so", interp, "-shared", "-fPIC"))
    assert not discover.is_program(system_lib("libc.so.6"))
    assert not discover.is_program(tmp_path / "pie.c")


def test_programs_are_left_out_unless_asked_for(tree):
    """By default the libraries only, with the programs it may start named apart; what only
    they would bring in stays out too. With `children`, all of it (docs/cases.md DEP-11)."""
    helper, plugins = tree["helper"], tree["plugin"].parent
    _cc(helper, f'__attribute__((used)) const char *n = "{tree["priv"]}";\nint main(void) {{ return 0; }}\n')
    main_lib = _lib(tree["main"].parent / "libsecond.so", str(plugins), str(helper))

    def run(**options) -> tuple[set[str], dict[str, str]]:
        left: dict[str, str] = {}
        mods = deploy.prewarm_modules([main_lib], discover=True, left_out=left, **options)
        return {os.path.realpath(p) for _, p in mods if p is not None}, left

    real = {k: os.path.realpath(p) for k, p in {**tree, "phelper": plugins / "phelper"}.items()}
    got, left = run()
    assert {real["plugin"], real["deep"]} <= got and not {real["helper"], real["phelper"], real["priv"]} & got
    assert {str(helper), str(plugins / "phelper")} <= set(left) and left[str(helper)] == f'"{helper}" in libsecond.so'
    got, left = run(children=True)
    assert {real["plugin"], real["deep"], real["helper"], real["phelper"], real["priv"]} <= got and left == {}
    assert str(helper) not in run(skip=["helper"])[1]  # excluded: not worth a note
    left = {}
    named = deploy.prewarm_modules([main_lib, helper], discover=True, left_out=left)  # given on the command line
    assert helper in [p for _, p in named] and str(helper) not in left


def test_children_on_the_command_line(tree, cfi_runtime, tmp_path, capsys):
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    base = ["prewarm", str(tree["main"]), "--store", str(root), "--no-default-manifest", "-n"]
    assert main(base) == 0
    out = capsys.readouterr().out
    assert f"  left out    {tree['helper']}  [" in out, out
    assert f"to rewrite  {tree['helper']}" not in out and "it may start left out (" in out and "--children takes them too" in out, out
    assert main([*base, "--children"]) == 0
    out = capsys.readouterr().out
    assert f"to rewrite  {tree['helper']}" in out and "left out" not in out, out
    with pytest.raises(SystemExit):
        main([*base, "--children", "--no-discover"])
    assert "does not go with --no-discover" in capsys.readouterr().err


def _scans(monkeypatch) -> list[str]:
    """The modules whose contents discovery reads from now on."""
    read = discover.Facts.read.__func__
    seen: list[str] = []
    monkeypatch.setattr(
        discover.Facts, "read", classmethod(lambda cls, path: (seen.append(os.path.basename(path)), read(cls, path))[1])
    )
    return seen


def test_what_was_read_is_remembered(tree, tmp_path, monkeypatch):
    """A module is scanned once, whatever program brings it in later (docs/cases.md DEP-10);
    the set is the same with the memory as without it."""
    where = tmp_path / "store" / "discovery.json"
    seen = _scans(monkeypatch)

    def discovered(*tops: str) -> dict[str, str]:
        found: dict[str, str] = {}
        memory = discover.Memory(where)
        deploy.prewarm_modules([tree[t] for t in tops], discover=True, found=found, memory=memory)
        memory.save()
        return found

    first = discovered("main")
    assert {"libmain.so", "plug1.so", "libdeep.so"} <= set(seen) and len(seen) == len(set(seen))
    seen.clear()
    assert discovered("main") == first and seen == []
    # A second program: only what is new to it.
    tree["other"] = _lib(tree["main"].parent / "libother.so", str(tree["plugin"].parent))
    second = discovered("other")
    assert seen == ["libother.so"] and os.path.realpath(tree["deep"]) in second
    # Names are looked up again: a plugin installed since is found, one removed is not.
    seen.clear()
    new = _lib(tree["plugin"].parent / "plug2.so")
    tree["nobid"].unlink()
    third = discovered("main")
    assert seen == ["plug2.so"] and os.path.realpath(new) in third and os.path.realpath(tree["nobid"]) not in third
    assert os.path.realpath(tree["nobid"]) not in json.loads(where.read_text())["modules"]
    # An upgraded file is read again, even with its old modification time (dpkg sets it).
    seen.clear()
    old = tree["plugin"].stat()
    _lib(tmp_path / "upgrade.so", "libbyname.so")
    os.utime(tmp_path / "upgrade.so", ns=(old.st_atime_ns, old.st_mtime_ns))
    os.replace(tmp_path / "upgrade.so", tree["plugin"])
    assert os.path.realpath(tree["deep"]) not in discovered("main") and seen == ["plug1.so"]


@pytest.mark.parametrize("damage", [
    "", "{", "[]", '{"version": 0, "modules": {}}', '{"version": V}', '{"version": V, "modules": [1]}',
    '{"version": V, "modules": null}', '{"version": V, "modules": {"X": [1, 2]}}', '{"version": V, "modules": {"X": 5}}',
])
def test_a_damaged_memory_is_made_again(tree, tmp_path, damage):
    real = os.path.realpath(tree["main"])
    where = tmp_path / "discovery.json"
    where.write_text(damage.replace("X", real).replace("V", str(discover.Memory.VERSION)))
    memory = discover.Memory(where)
    assert "libbyname.so" in memory.facts(real).strings
    memory.save()
    again = discover.Memory(where)
    assert again.facts(real) == memory.facts(real) and again.scanned == 0


def test_two_runs_at_once_keep_both_memories(tree, tmp_path):
    where = tmp_path / "discovery.json"
    one, two = discover.Memory(where), discover.Memory(where)
    one.facts(os.path.realpath(tree["main"]))
    two.facts(os.path.realpath(tree["deep"]))
    one.save()
    two.save()
    assert len(json.loads(where.read_text())["modules"]) == 2


def test_prewarm_remembers_in_the_store(tree, cfi_runtime, tmp_path, monkeypatch):
    """The command keeps the memory in the store; a dry run makes no store."""
    root = tmp_path / "store"
    system = [a for d in ("/usr/*", "/lib/*", "/lib64/*", "/bin/*") for a in ("--exclude", d)]  # the tree only
    argv = ["prewarm", str(tree["main"]), "--store", str(root), "--no-default-manifest", *system, "-n"]
    assert main(argv) == 0 and not root.exists()
    root.mkdir()
    assert main(argv) == 0 and store.discovery_path(root).is_file()
    seen = _scans(monkeypatch)
    assert main(argv) == 0 and seen == []


def test_trace(tmp_path):
    """--trace: every program and library a run's processes load, children included, even a
    library whose name the program computes."""
    lib = _lib(tmp_path / "libcomputed.so")
    prog = _cc(tmp_path / "opener", """#include <dlfcn.h>
#include <stdlib.h>
int main(int argc, char **argv) { return dlopen(getenv("WHICH"), RTLD_NOW) ? 0 : 1; }
""", "-ldl")
    os.environ["WHICH"] = str(lib)
    try:
        rc, seen = discover.trace(["sh", "-c", f"{prog}"])
    finally:
        del os.environ["WHICH"]
    real = {os.path.realpath(p) for p in seen}
    assert rc == 0
    assert {os.path.realpath(lib), os.path.realpath(prog), os.path.realpath("/bin/sh"), os.path.realpath(system_lib("libc.so.6"))} <= real


def test_prewarm_command_discovers(tree, cfi_runtime, tmp_path, capsys):
    """`bincfi prewarm` discovers by default and says why; a module only discovery wanted that
    cannot be rewritten (no build-id) does not fail the command; --no-discover, --exclude and
    --dry-run."""
    root = tmp_path / "store"
    shutil.copytree(cfi_runtime.store, root)  # libc
    base = ["prewarm", str(tree["main"]), "--store", str(root), "--no-default-manifest", "-j", "2"]
    assert main([*base, "-n"]) == 0
    out = capsys.readouterr().out
    assert f"to rewrite  {tree['plugin'].parent}/plug1.so  [\"{tree['plugin'].parent}\" in libmain.so]" in out, out
    assert "no build-id " + str(tree["nobid"]) in out and "to rewrite  " + str(tree["deep"]) in out, out
    assert main([*base, "-n", "--no-discover"]) == 0
    assert "plug1.so" not in capsys.readouterr().out
    assert main([*base, "-n", "--exclude", "*/plugins/*"]) == 0
    out = capsys.readouterr().out
    assert "plug1.so" not in out and "libdeep.so" not in out and "libbyname.so" in out, out
    system = [a for d in ("/usr/*", "/lib/*", "/lib64/*", "/bin/*") for a in ("--exclude", d)]  # rewrite the tree only
    assert main([*base, *system, "--exclude", "*/prefix/bin/*"]) == 0
    out = capsys.readouterr().out
    assert "note: 1 modules discovery found could not be rewritten" in out, out
    assert deploy.store.lookup(root, tree["deep"]) is not None


@pytest.mark.parametrize(
    "module, wants",
    [
        ("/usr/lib/x86_64-linux-gnu/libsasl2.so.2", ["/usr/lib/x86_64-linux-gnu/sasl2/"]),
        ("/usr/bin/gdb", ["/libthread_db.so.1"]),
        ("/usr/lib/x86_64-linux-gnu/libnss3.so", ["/libsoftokn3.so"]),
    ],
)
def test_system_modules(module, wants):
    """What the cases in DEP-7 load, found on this system (when installed)."""
    if not Path(module).exists():
        pytest.skip(f"{module} is not installed")
    if (Path(module).parent / "nss/libsoftokn3.so").exists() and "libnss3" in module:
        pytest.xfail("a known miss: NSS's own subdirectory (Debian 11, Ubuntu 20.04 and 22.04; docs/usage.md section 4)")
    got = [str(p) for p, _ in discover.module_candidates(module)]
    for w in wants:
        assert any(w in p for p in got), (w, got)
