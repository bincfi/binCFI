#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Run PostgreSQL's own tests with its LLVM JIT forced, natively and under binCFI, and compare.

    uv run scripts/postgres_check.py [--settings plain,opt,inline] [--suites refused,regress,isolation,contrib,sessions]
                                     [--store DIR] [--bindir DIR] [--workdir DIR] [--jobs N] [--parallel N]

It tests the installed server (Ubuntu 24.04: postgresql-16 and postgresql-16-jit). Only the test
programs are built, from the release tarball of the same version (checked against a pinned
SHA-256), under WORKDIR (default ~/.cache/bincfi/postgres).

1. The store gets the server, its extension modules, llvmjit.so, libLLVM and all they load
   (`bincfi prewarm`; --store: another store, whose copies are kept). libLLVM alone takes 8 to 13
   minutes and up to 16 GB of memory the first time.
2. `refused`: a server that is not opted in cannot make generated code; the query fails with an
   error, the server goes on, and with `jit = off` it works.
3. The server is opted in (`bincfi jit enable`). For each setting, every query is compiled
   (`jit_above_cost = 0`): `plain`, `opt` (optimized) and `inline` (optimized, and PostgreSQL's
   own functions inlined). Two servers run side by side with equal settings, the original and the
   protected one (every module rewritten, deny mode), and get the same tests:
     regress     the core regression tests
     isolation   concurrent sessions
     contrib     the tests of every contrib module
     sessions    timeouts, cancels, errors caught by the thousand, parallel workers, thousands of
                 pieces of generated code alive in one session (inline only)

A test passes when it gives the native server's result: "ok" in both, or the same output in both
(some contrib tests fail natively, for example without PL/Perl). Exit status 0 when all pass and
the protected servers logged neither a CFI violation nor a crash.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SHA256 = {"16.16": "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a"}  # what Ubuntu 24.04 ships
URL = "https://ftp.postgresql.org/pub/source/v{0}/postgresql-{0}.tar.bz2"
BINCFI = [sys.executable, "-m", "bincfi.cli"]  # the working tree
SETTINGS = {
    "plain": ("jit_optimize_above_cost=-1", "jit_inline_above_cost=-1"),
    "opt": ("jit_optimize_above_cost=0", "jit_inline_above_cost=-1"),
    "inline": ("jit_optimize_above_cost=0", "jit_inline_above_cost=0"),
}
SUITES = ("refused", "regress", "isolation", "contrib", "sessions")
CONF = """port=6543
listen_addresses=''
fsync=off
jit_above_cost=0
max_connections=120
max_worker_processes=16
max_prepared_transactions=20
max_locks_per_transaction=128
"""
# what some contrib tests need, from their own .conf files
CONTRIB_CONF = """wal_level=logical
max_replication_slots=10
logical_decoding_work_mem=64kB
autovacuum_naptime=1d
shared_preload_libraries='pg_stat_statements'
"""
# contrib modules whose tests see what other sessions of the server do: one after the other, last
ALONE = ("dblink", "pg_stat_statements", "postgres_fdw", "test_decoding")

_print = threading.Lock()


def log(msg: str) -> None:
    with _print:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def build(workdir: Path, version: str, jobs: int) -> Path:
    """The test programs and their libraries, from the release tarball."""
    src = workdir / f"postgresql-{version}"
    if (src / "built").exists():
        return src
    if version not in SHA256:
        sys.exit(f"no checksum is known for PostgreSQL {version} (known: {', '.join(SHA256)}); add it to SHA256")
    tarball = workdir / f"postgresql-{version}.tar.bz2"
    if not tarball.exists():
        log(f"downloading {URL.format(version)}")
        part = tarball.with_suffix(".part")
        with urllib.request.urlopen(URL.format(version), timeout=60) as resp, open(part, "wb") as f:
            shutil.copyfileobj(resp, f)
        part.rename(tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != SHA256[version]:
        tarball.unlink()
        sys.exit(f"SHA-256 mismatch for {tarball.name}: got {digest}, expected {SHA256[version]}")
    shutil.rmtree(src, ignore_errors=True)
    with tarfile.open(tarball) as tf:
        tf.extractall(workdir, filter="data")
    log("building the test programs (about a minute)")
    with open(workdir / "build.log", "w") as out:
        def run(*cmd: str) -> None:
            if subprocess.run(cmd, cwd=src, stdout=out, stderr=subprocess.STDOUT).returncode:
                sys.exit(f"{' '.join(cmd)} failed: {out.name}")
        run("./configure", "--without-readline", "--without-icu", "--without-zlib")
        run("make", f"-j{jobs}", "-s", "-C", "src/backend", "generated-headers")
        for d in ("src/common", "src/port", "src/interfaces/libpq", "src/test/regress", "src/test/isolation"):
            run("make", f"-j{jobs}", "-s", "-C", d, "all")
    (src / "built").touch()
    return src


class Server:
    """One cluster and its server: the original program, or the protected one."""

    live: list[Server] = []

    def __init__(self, bindir: Path, dir: Path, conf: str, loader: Path | None, store: Path):
        self.bindir, self.dir, self.loader = bindir, dir, loader
        self.name = "protected" if loader else "native"
        self.out = dir / "out"
        self.out.mkdir(parents=True)
        # a socket's path is limited to 107 bytes
        self.sock = Path(tempfile.mkdtemp(prefix="bcpg", dir="/tmp"))
        self.data = dir / "data"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("BINCFI_", "PG"))}
        self.env.update(PGHOST=str(self.sock), PGPORT="6543", PGUSER="postgres")
        subprocess.run([bindir / "initdb", "-D", self.data, "-N", "--locale=C", "-E", "UTF8", "-U", "postgres"],
                       env=self.env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(self.data / "postgresql.conf", "a") as f:
            f.write(f"{conf}unix_socket_directories='{self.sock}'\n")
        env, cmd = dict(self.env), [str(bindir / "postgres"), "-D", str(self.data)]
        self.cfi_log = dir / "bincfi.log"
        if loader:
            cmd.insert(0, str(loader))
            env.update(BINCFI_STORE=str(store), BINCFI_UNINSTRUMENTED="deny", BINCFI_LOG=str(self.cfi_log))
        Server.live.append(self)
        with open(dir / "server.log", "w") as out:
            self.proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out, start_new_session=True)
        for _ in range(600):
            if subprocess.run([bindir / "pg_isready", "-q"], env=self.env).returncode == 0:
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        self.stop()
        sys.exit(f"the {self.name} server did not start: {dir / 'server.log'}")

    def psql(self, sql: str, timeout: float = 900) -> str:
        r = subprocess.run([self.bindir / "psql", "-XqAt", "-v", "VERBOSITY=terse"], input=sql, env=self.env,
                           capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)  # the fast shutdown
            try:
                self.proc.wait(60)
            except subprocess.TimeoutExpired:
                self.proc.send_signal(signal.SIGQUIT)  # the immediate one
                self.proc.wait(60)
        shutil.rmtree(self.sock, ignore_errors=True)

    def trouble(self) -> list[str]:
        """What binCFI reported, and the server's crashes."""
        lines = self.cfi_log.read_text(errors="replace").splitlines() if self.cfi_log.exists() else []
        text = (self.dir / "server.log").read_text(errors="replace").splitlines()
        return lines + [x for x in text if re.search(r"binCFI:|was terminated by signal|exited with exit code 127", x)]


Results = dict[str, tuple[str, bytes]]  # test: ("ok" or "not ok", its output)


def results(out: Path, stdout: str, prefix: str) -> Results:
    got: Results = {}
    for m in re.finditer(r"^(ok|not ok)\s+\d+\s+[-+]\s+(\S+)", stdout, re.M):
        f = out / "results" / f"{m[2]}.out"
        got[prefix + m[2]] = (m[1], f.read_bytes() if f.exists() else b"")
    if not got:
        got[prefix + "(no test ran)"] = ("not ok", stdout[-2000:].encode())
    return got


def pg_regress(s: Server, src: Path, tool: str, out: Path, args: list[str], prefix: str = "", options: str = "") -> Results:
    env = {**s.env, "PGOPTIONS": options, "PATH": f"{src / 'src/test/isolation'}:{s.env.get('PATH', '')}"}
    r = subprocess.run([src / tool, f"--bindir={s.bindir}", f"--dlpath={src / 'src/test/regress'}", *args],
                       cwd=out, env=env, capture_output=True, text=True, errors="replace")
    return results(out, r.stdout + r.stderr, prefix)


def regress(s: Server, src: Path, jobs: int) -> Results:
    out = s.out / "regress"
    out.mkdir()
    t = src / "src/test/regress"
    return pg_regress(s, src, "src/test/regress/pg_regress", out, [f"--inputdir={t}", f"--expecteddir={t}", f"--outputdir={out}",
                      "--max-concurrent-tests=20", f"--schedule={t / 'parallel_schedule'}"])


def isolation(s: Server, src: Path, jobs: int) -> Results:
    out = s.out / "isolation"
    out.mkdir()
    t = src / "src/test/isolation"
    return pg_regress(s, src, "src/test/isolation/pg_isolation_regress", out, [f"--inputdir={t}", f"--expecteddir={t}",
                      f"--outputdir={out}", "--max-concurrent-tests=20", f"--schedule={t / 'isolation_schedule'}"])


def contrib(s: Server, src: Path, jobs: int) -> Results:
    def one(module: Path) -> Results:
        make = module.joinpath("Makefile").read_text().replace("\\\n", " ")
        def var(name: str) -> list[str]:
            m = re.search(rf"^{name}\s*=(.*)$", make, re.M)
            return m[1].split() if m else []
        tests = var("REGRESS")
        if not tests:
            return {}
        out = s.out / "contrib" / module.name
        shutil.copytree(module, out)  # the tests name their data files by relative paths
        opts = [o for o in var("REGRESS_OPTS") if o.startswith(("--load-extension=", "--encoding="))]
        return pg_regress(s, src, "src/test/regress/pg_regress", out, ["--inputdir=.", "--outputdir=.", "--expecteddir=.",
                          f"--dbname=contrib_{module.name}", *opts, *tests], f"{module.name}/",
                          # with pg_stat_statements loaded, EXPLAIN shows identifiers made of object numbers
                          "" if module.name == "pg_stat_statements" else "-c compute_query_id=off")

    modules = sorted(m.parent for m in (src / "contrib").glob("*/Makefile"))
    got: Results = {}
    with ThreadPoolExecutor(max(1, jobs // 4)) as pool:
        for r in pool.map(one, [m for m in modules if m.name not in ALONE]):
            got.update(r)
    for m in modules:
        if m.name in ALONE:
            got.update(one(m))
    return got


def sessions(s: Server, src: Path, jobs: int) -> Results:
    """What the regression tests do little of; each part's output is compared as a test's."""
    got: Results = {}

    def part(name: str, output: str, expect: str) -> None:
        got[name] = ("ok" if expect in output else "not ok", output.encode())
        (s.out / f"{name.replace(' ', '-').replace('/', '-')}.out").write_text(output)

    s.psql("create table big as select i, i%97 g, sqrt(i) v, md5(i::text) s from generate_series(1,200000) i; analyze big;"
           "create extension hstore; create extension pg_trgm; create extension cube;")
    part("generated code", re.sub(r"[\d.]+ ms|\d+\.\d+", "N", s.psql(
        "explain (analyze, timing off, summary off) select sum(i*2) from big where v > 3 and i % 7 = 1;")), "Functions:")
    # a timeout while generated code runs, again and again in one session
    part("timeouts", s.psql("set statement_timeout=60;" + "\n".join(
        ["select count(*) from generate_series(1,100000000) a(x) where x % 7 = 3 and sqrt(x) > 5;"] * 15)
        + "\nset statement_timeout=0; select 'alive', sum(i) from big;"), "alive")
    # cancels from another session
    victim = subprocess.Popen([s.bindir / "psql", "-XqAt", "-v", "VERBOSITY=terse"], env=s.env, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert victim.stdin and victim.stdout
    victim.stdin.write("set application_name='victim';\n" + "select count(*) from big a, big b where a.v*b.v > a.i;\n" * 10
                       + "select 'survived';\n")
    victim.stdin.close()
    end = time.monotonic() + 120
    while victim.poll() is None and time.monotonic() < end:
        time.sleep(0.15)
        s.psql("select pg_cancel_backend(pid) from pg_stat_activity where application_name='victim' and state='active';")
    victim.kill()
    part("cancels", victim.stdout.read(), "survived")
    # errors raised in generated code and in functions it calls
    part("errors", s.psql("""do $$ declare n int := 0; begin for k in 1..3000 loop begin
        if k%3=0 then perform 1/(x-3) from generate_series(1,5) x;
        elsif k%3=1 then perform ('a'||x)::int from generate_series(1,2) x;
        else perform sqrt(3-x) from generate_series(1,9) x; end if;
        exception when others then n := n+1; end; end loop; raise notice '% caught', n; end $$; select 'alive';"""), "3000 caught")
    part("parallel workers", s.psql("""set max_parallel_workers_per_gather=4; set parallel_setup_cost=0; set parallel_tuple_cost=0;
        set min_parallel_table_scan_size=0; explain (costs off) select sum(v) from big where s like '%ab%';
        select g, count(*), round(sum(v)::numeric,3), min(s), max(upper(s)) from big where v>10 and s like '%a%'
        group by g order by g limit 3;"""), "Workers Planned: 4")
    part("extensions and PL/pgSQL", s.psql("""
        select sum(similarity(s,'abcdef'))::numeric(12,4), count(('k=>'||i)::hstore -> 'k'), max(cube_dim(cube(array[i,g])))
        from big where i<3000;
        create function f(a int, b float8) returns float8 language plpgsql as $$ declare r float8; begin
        select sum(x*b+a) into r from generate_series(1,a) x where x % 2 = 1; return r + sin(a); end $$;
        select 'f', round(sum(f(i,v))::numeric,4) from big where i<300;"""), "f|")
    n = 1500  # pieces of generated code alive at once (JIT-29), then freed; twice in one session
    once = "begin;" + "".join(f"declare c{k} cursor for select x+{k} from generate_series(1,9) x where x%7<>{k % 7};"
                              f"move 1 from c{k};" for k in range(n)) + f"fetch 1 from c0; fetch 1 from c{n - 1}; commit;"
    part("many cursors", s.psql(once + once + "select 'done';"), "done")
    part("a long session", s.psql("\n".join(f"select sum(x*{k}), max(repeat('z',x%5)) from generate_series(1,20) x;"
                                            for k in range(1500)) + "\nselect 'end';"), "end")
    return got


def compare(native: Results, protected: Results) -> list[str]:
    bad = []
    for t in sorted(native.keys() | protected.keys()):
        a, b = native.get(t), protected.get(t)
        if a is None or b is None or a != b and not a[0] == b[0] == "ok":
            bad.append(f"{t}: native {a[0] if a else 'not run'}, protected {b[0] if b else 'not run'}")
    return bad


def refused(bindir: Path, work: Path, loader: Path, store: Path) -> list[str]:
    """A server that is not opted in: no generated code, and nothing worse."""
    subprocess.run([*BINCFI, "jit", "disable", bindir / "postgres", "--store", store], stdout=subprocess.DEVNULL)
    s = Server(bindir, work / "refused", CONF + "jit_inline_above_cost=0\n", loader, store)
    try:
        first = s.psql("select sum(x) from generate_series(1,1000) x;")
        off = s.psql("set jit=off; select sum(x) from generate_series(1,1000) x;")
    finally:
        s.stop()
    log(f"refused: with the JIT: {first!r}; with jit = off: {off!r}")
    bad = [] if "Permission denied" in first and "500500" not in first else [f"the JIT was not refused: {first}"]
    bad += [] if off == "500500" else [f"with jit = off: {off}"]
    return bad + [x for x in s.trouble() if "violation" in x or "signal" in x]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bindir", type=Path, default=Path("/usr/lib/postgresql/16/bin"))
    ap.add_argument("--workdir", type=Path, default=Path.home() / ".cache" / "bincfi" / "postgres")
    ap.add_argument("--store", type=Path, help="default: WORKDIR/store")
    ap.add_argument("--settings", default=",".join(SETTINGS))
    ap.add_argument("--suites", default=",".join(SUITES))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--parallel", type=int, default=3, help="suites at once, each with two servers (default 3)")
    args = ap.parse_args()

    def interrupted(signum: int, frame: object) -> None:
        for s in Server.live:
            s.stop()
        os._exit(128 + signum)

    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    settings, suites = args.settings.split(","), args.suites.split(",")
    if set(settings) - SETTINGS.keys() or set(suites) - set(SUITES):
        ap.error(f"settings: {', '.join(SETTINGS)}; suites: {', '.join(SUITES)}")
    work, bindir = args.workdir, args.bindir
    store = args.store or work / "store"
    work.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([bindir / "postgres", "--version"], capture_output=True, text=True, check=True).stdout.split()[2]
    src = build(work, version, args.jobs)

    pkglib = subprocess.run([bindir / "pg_config", "--pkglibdir"], capture_output=True, text=True).stdout.strip() if (
        bindir / "pg_config").exists() else ""
    plugins = sorted(Path(pkglib or bindir.parent / "lib").glob("*.so")) + [
        src / "src/test/regress" / f"{n}.so" for n in ("regress", "refint", "autoinc")]
    if not any(p.name == "llvmjit.so" for p in plugins):
        sys.exit("no llvmjit.so: PostgreSQL's JIT is not installed (Debian, Ubuntu: postgresql-NN-jit)")
    log(f"the store: PostgreSQL {version}, {len(plugins)} extension modules and what they load")
    if subprocess.run([*BINCFI, "prewarm", bindir / "postgres", *plugins, "--store", store, "--no-discover"]).returncode:
        log("prewarm reported modules without a copy (above); a test that loads one will fail")
    loader = work / "ld.so.cfi"
    subprocess.run([*BINCFI, "rewrite", "/lib64/ld-linux-x86-64.so.2", "-o", loader], check=True, stdout=subprocess.DEVNULL)

    runs = work / "runs"
    shutil.rmtree(runs, ignore_errors=True)
    failed: list[str] = []
    if "refused" in suites:
        failed += [f"refused: {b}" for b in refused(bindir, runs, loader, store)]
    subprocess.run([*BINCFI, "jit", "enable", bindir / "postgres", "--store", store], check=True, stdout=subprocess.DEVNULL)
    pairs = [(setting, suite) for suite in sorted(suites, key=SUITES.index) for setting in settings
             if suite != "refused" and (suite != "sessions" or setting == "inline" or "inline" not in settings)]

    def pair(which: tuple[str, str]) -> list[str]:
        setting, suite = which
        conf = CONF + "\n".join(SETTINGS[setting]) + "\n" + (CONTRIB_CONF if suite == "contrib" else "")
        servers = [Server(bindir, runs / f"{setting}-{suite}" / ("protected" if ld else "native"), conf, ld, store)
                   for ld in (None, loader)]
        took: dict[str, float] = {}

        def run(s: Server) -> Results:
            t = time.monotonic()
            r = globals()[suite](s, src, args.jobs)
            took[s.name] = time.monotonic() - t
            return r

        log(f"{setting}, {suite}: running natively and protected")
        with ThreadPoolExecutor(2) as pool:
            native, protected = pool.map(run, servers)
        for s in servers:
            s.stop()
        bad = compare(native, protected) + servers[1].trouble()
        ok = sum(r[0] == "ok" for r in protected.values())
        log(f"{setting}, {suite}: {ok} of {len(protected)} ok ({sum(r[0] == 'ok' for r in native.values())} natively), "
            f"{len(bad)} unlike native; {took['native']:.0f} s natively, {took['protected']:.0f} s protected, side by side")
        same = [t for t, r in protected.items() if r[0] != "ok" and native.get(t) == r]
        if same:
            log(f"  not ok natively, and the same protected: {', '.join(same)}")
        for b in bad[:20]:
            log(f"  {b}")
        return bad

    with ThreadPoolExecutor(args.parallel) as pool:
        for bad in pool.map(pair, pairs):
            failed += bad
    log(f"{'FAILED: ' + str(len(failed)) + ' findings' if failed else 'everything as natively'}; outputs in {runs}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
