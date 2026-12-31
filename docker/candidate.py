# SPDX-License-Identifier: BSD-2-Clause
"""Build a release toolkit from the wheel under test, without changing the PyPI recipe."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from catalog import version as project_version

TOOLKIT = "bincfi-toolkit:phase-b"
BASES = ["python:3.12-slim-bookworm", "debian:bookworm-slim", "ubuntu:24.04"]


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def recipe(wheel):
    original = Path("docker/Dockerfile").read_text()
    pin = '"bincfi==${BINCFI_VERSION}"'
    if original.count(pin) != 1 or original.count("ARG BINCFI_VERSION=") != 1:
        raise ValueError("unexpected toolkit installation recipe")
    lines = [f"COPY {wheel.name} /tmp/" if line.startswith("ARG BINCFI_VERSION=") else line
             for line in original.splitlines()]
    return "\n".join(lines).replace(pin, f"/tmp/{wheel.name}") + "\n"


def build(directory):
    version = project_version()
    wheel = Path(f"dist/bincfi-{version}-py3-none-any.whl")
    metadata = dict(version=version, wheel_sha256=sha(wheel), tree=output("git", "rev-parse", "HEAD^{tree}"),
                    revision=output("git", "rev-parse", "HEAD"), bases={})
    directory.mkdir(parents=True, exist_ok=True)
    for base in BASES:
        if subprocess.run(["docker", "image", "inspect", base], capture_output=True).returncode:
            subprocess.run(["docker", "pull", base], check=True)
        metadata["bases"][base] = output("docker", "image", "inspect", "-f", "{{index .RepoDigests 0}}", base)
    with tempfile.TemporaryDirectory() as tmp:
        for asset in ("bundle.sh", "launch", "prepare"):
            shutil.copy(Path("docker") / asset, tmp)
        shutil.copy(wheel, tmp)
        Path(tmp, "Dockerfile").write_text(recipe(wheel))
        subprocess.run(["docker", "build", "-t", TOOLKIT, "--label", f"org.opencontainers.image.version={version}",
                        "--label", "org.opencontainers.image.revision=" + metadata["revision"],
                        "--label", "dev.bincfi.wheel=" + metadata["wheel_sha256"], tmp], check=True)
    if output("docker", "run", "--rm", "--network", "none", TOOLKIT, "--version") != f"bincfi {version}":
        raise SystemExit("candidate toolkit version mismatch")
    (directory / "candidate.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
