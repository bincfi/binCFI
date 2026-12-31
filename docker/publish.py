# SPDX-License-Identifier: BSD-2-Clause
"""Promote verified candidates on a stable release. No build commands here."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from candidate import output, sha
from catalog import VERSION, app_tag, selection, version
from collect import inside, run, verify_service


def require(condition, message):
    if not condition:
        raise ValueError(message)


def api(path):
    return json.loads(output("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"))


def trusted(source, repo, release):
    return (source["conclusion"] == "success" and source["path"] == ".github/workflows/docker.yml"
            and source["head_repository"]["full_name"] == repo
            and (source["event"], source["head_branch"]) in {
                ("pull_request", f"release/{release}"), ("workflow_dispatch", "main")})


def resolve():
    release = version()
    require(re.fullmatch(VERSION, release) and os.environ["GITHUB_REF"] == f"refs/tags/v{release}", "tag mismatch")
    if not selection()["publish"]:
        print("No images selected. Skipping GHCR.")
        return
    require(any(rule["type"] == "required_reviewers" for rule in api("environments/ghcr")["protection_rules"]),
            "configure ghcr required reviewers before publishing")
    tree = output("git", "rev-parse", "HEAD^{tree}")
    artifacts = api(f"actions/artifacts?name=images-{tree}&per_page=100")["artifacts"]
    for artifact in sorted(artifacts, key=lambda a: a["id"], reverse=True):
        if artifact["expired"] or artifact["name"] != f"images-{tree}":
            continue
        source = api(f"actions/runs/{artifact['workflow_run']['id']}")
        if not trusted(source, os.environ["GITHUB_REPOSITORY"], release):
            continue
        # A release PR tests its head. A manual recovery checks out the stable tag.
        revision = source["head_sha"] if source["event"] == "pull_request" else output("git", "rev-parse", "HEAD")
        if api(f"git/commits/{revision}")["tree"]["sha"] != tree:
            continue
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            print(f"artifact={artifact['id']}\nrun={source['id']}\nrevision={revision}", file=stream)
        return
    raise ValueError("no successful matching candidate within 14 days. Re-test this tag from main, then rerun.")


def verify(directory, manifest, tree, revision):
    config = selection()
    require(manifest["version"] == version() and manifest["tree"] == tree and manifest["revision"] == revision,
            "candidate does not match release")
    require(manifest["catalog"] == config and set(manifest["images"]) == {"toolkit", *config["test"]},
            "catalog mismatch")
    require(re.fullmatch("[0-9a-f]{64}", manifest["wheel_sha256"]), "invalid wheel checksum")
    for name in config["publish"]:
        record = manifest["images"][name]
        require(re.fullmatch("sha256:[0-9a-f]{64}", record["id"]), "invalid image ID")
        require(sha(directory / f"{name}.tar") == record["archive_sha256"], "archive checksum mismatch")
        require(sha(directory / f"{name}.spdx.json") == record["sbom_sha256"], "SBOM checksum mismatch")


def image_id(ref):
    return output("docker", "image", "inspect", "--format", "{{.Id}}", ref)


def existing(ref):
    pull = subprocess.run(["docker", "pull", ref], capture_output=True, text=True)
    if not pull.returncode:
        return image_id(ref)
    if re.search("manifest unknown|manifest_unknown|: not found|manifest .* not found", pull.stderr, re.I):
        return None
    raise RuntimeError(pull.stderr)


def push(image, ref):
    run("docker", "tag", image, ref)
    run("docker", "push", ref)


def immutable(image, ref):
    old = existing(ref)
    if old is None:
        push(image, ref)
    else:
        require(old == image, f"refusing to replace {ref}")


def anonymous(repo, tag, expected):
    with tempfile.TemporaryDirectory() as config:
        run("docker", "--config", config, "pull", f"{repo}:{tag}")
        require(image_id(f"{repo}:{tag}") == expected, "public tag mismatch")
        refs = json.loads(output("docker", "image", "inspect", "--format", "{{json .RepoDigests}}", expected))
        ref = next(r for r in refs if r.startswith(repo + "@sha256:"))
        run("docker", "--config", config, "pull", ref)
        require(image_id(ref) == expected, "public digest mismatch")
        return ref


def promote(images):
    previous = {}
    for repo, image in images.items():
        old = existing(repo + ":latest")
        if old and old != image:
            current = output("docker", "image", "inspect", "-f",
                             '{{index .Config.Labels "org.opencontainers.image.version"}}', old)
            require(re.fullmatch(VERSION, current) and tuple(map(int, current.split("."))) <
                    tuple(map(int, version().split("."))), "refusing to roll latest backwards")
        previous[repo] = old
    changed = []
    try:
        for repo, image in images.items():
            if image != previous[repo]:
                changed.append(repo)
                push(image, repo + ":latest")
    except Exception:
        for repo in reversed(changed):
            if previous[repo]:
                push(previous[repo], repo + ":latest")
        raise


def publish(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    verify(directory, manifest, output("git", "rev-parse", "HEAD^{tree}"), os.environ["CANDIDATE_REVISION"])
    release = version()
    images = {}
    selected = manifest["catalog"]["publish"]
    for name in selected:
        record = manifest["images"][name]
        run("docker", "load", "-i", str(directory / f"{name}.tar"))
        image = record["id"]
        require(image_id(image) == image, "loaded image differs from candidate")
        label = output("docker", "image", "inspect", "-f", '{{index .Config.Labels "dev.bincfi.wheel"}}', image)
        require(label == manifest["wheel_sha256"], "wheel mismatch")
        repo = f"ghcr.io/{os.environ['GITHUB_REPOSITORY_OWNER'].lower()}/{name}"
        images[repo] = image
        immutable(image, f"{repo}:{release}")
        tag = app_tag(name, record, release)
        if tag != release:
            immutable(image, f"{repo}:{tag}")
    for name, repo in zip(selected, images, strict=True):
        record = manifest["images"][name]
        ref = anonymous(repo, release, record["id"])
        if name == "toolkit":
            require(inside(ref, "/opt/bincfi/bin/bincfi", "--version") == f"bincfi {release}", "version mismatch")
        else:
            verify_service(name, ref)
        record["ref"] = ref
    report = directory / "bincfi-images.json"
    manifest["release_commit"] = output("git", "rev-parse", "HEAD")
    manifest["candidate_run"] = int(os.environ["CANDIDATE_RUN"])
    manifest["images"] = {name: manifest["images"][name] for name in selected}
    report.write_text(json.dumps(manifest, indent=2) + "\n")
    run("gh", "release", "upload", f"v{release}", "--clobber",
        *(str(directory / f"{name}.spdx.json") for name in selected), str(report))
    promote(images)


if __name__ == "__main__":
    if sys.argv[1:] == ["resolve"]:
        resolve()
    elif sys.argv[1:] == ["publish"]:
        publish(Path("build/images"))
    else:
        raise SystemExit("expected resolve or publish")
