# SPDX-License-Identifier: BSD-2-Clause
"""Inputs of the Docker release candidate: the version and the services it tests."""

import re
import tomllib
from pathlib import Path

VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
PACKAGES = {"nginx": "nginx", "valkey": "valkey-server", "redis": "redis-server", "memcached": "memcached"}


def version():
    return tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]


def selection():
    config = tomllib.loads(Path("docker/catalog.toml").read_text())
    names = config["test"]
    if not isinstance(names, list) or len(set(names)) != len(names) or set(names) - set(PACKAGES):
        raise ValueError("invalid or duplicate test selection")
    return config


def validate_branch(branch):
    if not re.fullmatch("release/" + VERSION, branch) or branch != "release/" + version():
        raise ValueError("use release/X.Y.Z matching pyproject.toml")
    if f"ARG BINCFI_VERSION={version()}" not in Path("docker/Dockerfile").read_text().splitlines():
        raise ValueError("update the toolkit PyPI pin for this release")
    selection()


if __name__ == "__main__":
    import sys

    validate_branch(sys.argv[1])
