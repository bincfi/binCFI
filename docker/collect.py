# SPDX-License-Identifier: BSD-2-Clause
"""Exercise and inventory the exact images retained for a release."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from candidate import TOOLKIT, output, sha
from catalog import PACKAGES, selection


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def inside(image, *args):
    return output("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                  "--entrypoint", args[0], image, *args[1:])


def verify_service(name, image):
    with tempfile.TemporaryDirectory() as tmp:
        run("bash", "docker/cloud/test.sh", name,
            env=dict(os.environ, TEST_IMAGE=image, METRICS_DIR=tmp))
        timings = {mode: int(Path(tmp, f"{name}-{mode}.txt").read_text().splitlines()[0])
                   for mode in ("original", "wait")}
    # An unprepared command exercises the daemon without exposing a service port.
    if output("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", image, "/usr/bin/id", "-u") != "65534":
        raise ValueError(f"{name}: cold launch failed")
    return timings


def collect(directory):
    manifest = json.loads((directory / "candidate.json").read_text())
    manifest["catalog"] = selection()
    manifest["images"] = {}
    for name in ["toolkit", *manifest["catalog"]["test"]]:
        service = name != "toolkit"
        image = f"bincfi-cloud:{name}" if service else TOOLKIT
        if service:
            run("docker", "build", "--build-arg", f"SERVICE={name}", "-t", image,
                "--label", "org.opencontainers.image.source=https://github.com/bincfi/binCFI",
                "--label", "org.opencontainers.image.version=" + manifest["version"],
                "--label", "org.opencontainers.image.revision=" + manifest["revision"],
                "--label", "dev.bincfi.wheel=" + manifest["wheel_sha256"], "docker/cloud")
        info = json.loads(output("docker", "image", "inspect", image))[0]
        if info["Config"]["Labels"]["dev.bincfi.wheel"] != manifest["wheel_sha256"]:
            raise ValueError("wrong candidate")
        if inside(image, "/opt/bincfi/bin/bincfi", "--version") != "bincfi " + manifest["version"]:
            raise ValueError("unexpected binCFI version")
        inside(image, "/bin/sh", "-ec", 'test -s /opt/bincfi/licenses/GPL-3 && test -s /opt/bincfi/licenses/gcc.copyright')
        record = dict(id=info["Id"], size=info["Size"], application_version=manifest["version"])
        if service:
            record["startup_ms"] = verify_service(name, image)
            record["application_version"] = inside(image, "dpkg-query", "-W", "-f=${Version}", PACKAGES[name])
            inside(image, "/bin/sh", "-ec", 'test -s "/usr/share/doc/$1/copyright"', "sh", PACKAGES[name])
        archive = directory / f"{name}.tar"
        sbom = directory / f"{name}.spdx.json"
        with archive.open("wb") as stream:
            run("docker", "save", image, stdout=stream)
        run("syft", "scan", f"docker-archive:{archive}", "-o", f"spdx-json={sbom}",
            env=dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false"))
        if not json.loads(sbom.read_text())["packages"]:
            raise ValueError(f"{name}: empty inventory")
        record.update(archive_sha256=sha(archive), sbom_sha256=sha(sbom))
        manifest["images"][name] = record
        print(name, record, flush=True)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    collect(Path(sys.argv[1]))
