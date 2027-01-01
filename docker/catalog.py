# SPDX-License-Identifier: BSD-2-Clause
"""Inputs shared by the release candidate, publisher and catalog renderer."""

import re
import tomllib
from pathlib import Path

VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
PACKAGES = {"nginx": "nginx", "valkey": "valkey-server", "redis": "redis-server", "memcached": "memcached"}
PORTS = {"nginx": 8080, "redis": 6379, "valkey": 6379, "memcached": 11211}


def version():
    return tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]


def selection():
    config = tomllib.loads(Path("docker/catalog.toml").read_text())
    for key, allowed in [("test", set(PACKAGES)), ("publish", {"toolkit", *config["test"]})]:
        names = config[key]
        if not isinstance(names, list) or len(set(names)) != len(names) or set(names) - allowed:
            raise ValueError(f"invalid or duplicate {key} selection")
    if config["publish"] and not re.fullmatch(r"https://[a-zA-Z0-9./_~-]+", config["source_url"]):
        raise ValueError("review redistribution and provide an HTTPS source_url")
    return config


def app_tag(name, record, release):
    app = re.sub("[^A-Za-z0-9._-]", "-", record["application_version"])
    return f"{app}-bincfi{release}" if name != "toolkit" else release


def validate_branch(branch):
    if not re.fullmatch("release/" + VERSION, branch) or branch != "release/" + version():
        raise ValueError("use release/X.Y.Z matching pyproject.toml")
    if f"ARG BINCFI_VERSION={version()}" not in Path("docker/Dockerfile").read_text().splitlines():
        raise ValueError("update the toolkit PyPI pin for this release")
    selection()


if __name__ == "__main__":
    import sys

    validate_branch(sys.argv[1])
