# SPDX-License-Identifier: BSD-2-Clause
"""Run after uv build. Exercise the installed wheel outside the source tree."""

import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from zipfile import ZipFile


def check_artifacts(dist: Path, version: str) -> Path:
    tag = os.environ.get("RELEASE_TAG")
    if tag and tag != f"v{version}":
        raise SystemExit(f"Release tag {tag!r} does not match project version v{version}")
    wheel = dist / f"bincfi-{version}-py3-none-any.whl"
    expected = {wheel, dist / f"bincfi-{version}.tar.gz"}
    if {p for p in dist.iterdir() if not p.name.startswith(".")} != expected:
        raise SystemExit(f"Expected just the {version} wheel and source archive in {dist}")
    # A Python import alone misses assembly, C sources, manifests and service units.
    with ZipFile(wheel) as archive:
        for name in subprocess.check_output(["git", "ls-files", "src/bincfi"], text=True).splitlines():
            if archive.read(name.removeprefix("src/")) != Path(name).read_bytes():
                raise SystemExit(f"Wheel does not match {name}")
        for name in ("Dockerfile", "launch", "prepare", "bundle.sh"):
            if archive.read("bincfi/_docker/" + name) != Path("docker", name).read_bytes():
                raise SystemExit(f"Wheel does not match docker/{name}")
    return wheel


def smoke(work: Path, wheel: Path, version: str) -> None:
    venv = work / "venv"
    python = venv / "bin/python"
    subprocess.run(["uv", "venv", "--python", sys.executable, venv], check=True)
    subprocess.run(["uv", "pip", "install", "--python", python, wheel], check=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BINCFI_", "PYTHON"))}
    socket = work / "daemon.sock"
    loader = work / "ld"
    env.update(HOME=str(work), BINCFI_STORE=str(work / "store"), BINCFI_SOCKET=str(socket),
               BINCFI_LOG="stderr", BINCFI_UNINSTRUMENTED="wait", BINCFI_WAIT_TIMEOUT="90")

    def run(*args):
        return subprocess.check_output([venv / "bin/bincfi", *args], env=env, cwd=work, text=True)

    assert run("--version").strip() == f"bincfi {version}"
    assert "harden" in run("docker", "--help")
    run("install-loader", "--dest", loader)
    print(run("prewarm", "--no-discover", "--loader", loader, "/usr/bin/true"))
    print(run("audit", "--loader", loader, "/usr/bin/true"))
    # Check a warm launch without a daemon, then an on-demand rewrite and a cache hit.
    run("run", "--loader", loader, "/usr/bin/true")
    run("daemon", "start", "--socket", socket, "--loader", loader, "-j", "1")
    try:
        assert run("run", "--loader", loader, "/usr/bin/echo", "cold") == "cold\n"
        run("store", "path", "/usr/bin/echo")
    finally:
        run("daemon", "stop", "--socket", socket)
    assert run("run", "--loader", loader, "/usr/bin/echo", "warm") == "warm\n"
    print(run("store", "verify"))


if __name__ == "__main__":
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    wheel = check_artifacts(Path("dist").resolve(), version)
    # A rewritten executable's PT_INTERP has room only for the original path length.
    with tempfile.TemporaryDirectory(prefix="bc-", dir="/tmp") as tmp:
        smoke(Path(tmp), wheel, version)
