# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the Docker release gates on ordinary PRs without running Docker."""

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "docker"))
try:
    candidate, catalog, publish, render = map(importlib.import_module, ("candidate", "catalog", "publish", "render"))
finally:
    sys.path.pop(0)

REV = "a" * 40
TREE = "b" * 40
DIGEST = "c" * 64
REPO = "bincfi/binCFI"


def test_checkout():
    catalog.validate_branch("release/" + catalog.version())
    for branch in ("main", "fix/docker", "release/1.2", "release/0.0.0-rc1", "release/999.999.0"):
        with pytest.raises(ValueError):
            catalog.validate_branch(branch)
    wheel = Path("dist/candidate.whl")
    recipe = candidate.recipe(wheel)
    assert "COPY candidate.whl /tmp/" in recipe and "/tmp/candidate.whl" in recipe
    assert "bincfi==" not in recipe and "COPY prepare launch" in recipe


@pytest.mark.parametrize("test,published", [(["fake"], []), (["nginx"], ["redis"]),
                                             (["nginx"], ["nginx", "nginx"]), (["nginx"], ["nginx"])])
def test_selection(monkeypatch, test, published):
    config = dict(test=test, publish=published, source_url="")
    monkeypatch.setattr(catalog.tomllib, "loads", lambda _: config)
    with pytest.raises(ValueError):
        catalog.selection()


@pytest.fixture
def release(tmp_path, monkeypatch):
    config = dict(test=["nginx"], publish=["nginx"], source_url="https://example.org/src")
    monkeypatch.setattr(publish, "selection", lambda: config)
    monkeypatch.setattr(publish, "version", lambda: "1.2.3")
    row = dict(id="sha256:" + DIGEST, application_version="1:2.0+ubuntu", size=120000000,
               startup_ms={"original": 210, "wait": 550})
    for ext, key in (("tar", "archive_sha256"), ("spdx.json", "sbom_sha256")):
        file = tmp_path / ("nginx." + ext)
        file.write_bytes(b"candidate")
        row[key] = candidate.sha(file)
    return dict(version="1.2.3", tree=TREE, revision=REV, release_commit=REV, wheel_sha256=DIGEST, catalog=config,
                images={"nginx": row, "toolkit": {}}, candidate_run=123)


def test_integrity(release, tmp_path):
    publish.verify(tmp_path, release, TREE, REV)
    for tree, rev in [(REV, REV), (TREE, TREE)]:
        with pytest.raises(ValueError, match="match release"):
            publish.verify(tmp_path, release, tree, rev)
    for name in ["nginx.tar", "nginx.spdx.json"]:
        (tmp_path / name).write_text("changed")
        with pytest.raises(ValueError, match="checksum"):
            publish.verify(tmp_path, release, TREE, REV)
        (tmp_path / name).write_text("candidate")


@pytest.mark.parametrize("case", ["success", "expired", "fork", "failure", "wrong branch", "wrong tree", "manual"])
def test_resolve(release, tmp_path, monkeypatch, case):
    out = tmp_path / "outputs"
    for key, value in dict(GITHUB_OUTPUT=str(out), GITHUB_REPOSITORY=REPO, GITHUB_REF="refs/tags/v1.2.3").items():
        monkeypatch.setenv(key, value)
    source = dict(id=123, conclusion="failure" if case == "failure" else "success",
                  path=".github/workflows/docker.yml", head_sha=REV,
                  head_repository=dict(full_name="other/fork" if case == "fork" else REPO),
                  event="pull_request", head_branch="feature" if case == "wrong branch" else "release/1.2.3")
    if case == "manual":
        source.update(event="workflow_dispatch", head_branch="main")
    artifact = dict(id=3, expired=case == "expired", name="images-" + TREE, workflow_run=dict(id=123))
    responses = {"environments/ghcr": dict(protection_rules=[dict(type="required_reviewers")]),
                 f"actions/artifacts?name=images-{TREE}&per_page=100": dict(artifacts=[artifact]),
                 "actions/runs/123": source, "git/commits/" + REV: dict(tree=dict(sha=REV if case == "wrong tree" else TREE))}
    monkeypatch.setattr(publish, "api", responses.__getitem__)
    monkeypatch.setattr(publish, "output", lambda *cmd: REV if cmd[-1] == "HEAD" else TREE)
    if case in {"success", "manual"}:
        publish.resolve()
        assert out.read_text() == f"artifact=3\nrun=123\nrevision={REV}\n"
    else:
        with pytest.raises(ValueError, match="matching candidate"):
            publish.resolve()
        assert not out.exists()


def test_immutable(monkeypatch):
    monkeypatch.setattr(publish, "existing", lambda _: "already published")
    with pytest.raises(ValueError, match="refusing"):
        publish.immutable("other build", "app:1.0.0")


def test_rollback(release, monkeypatch):
    tags = {"a:latest": "old1", "b:latest": "old2"}

    def push(image, ref):
        tags[ref] = image
        if image == "new2":
            raise RuntimeError("upload failed")

    monkeypatch.setattr(publish, "existing", tags.get)
    monkeypatch.setattr(publish, "output", lambda *args: "1.2.2")
    monkeypatch.setattr(publish, "push", push)
    with pytest.raises(RuntimeError):
        publish.promote({"a": "new1", "b": "new2"})
    assert tags == {"a:latest": "old1", "b:latest": "old2"}


def test_catalog(release):
    release["images"].pop("toolkit")
    row = release["images"]["nginx"]
    row["ref"] = f"ghcr.io/bincfi/nginx@sha256:{DIGEST}"
    page = render.render([(release, "2026-12-31")])
    assert "docker pull " + row["ref"] in page
    assert "cap_drop: [ALL]" in page and "550 ms" in page
    assert "1-2.0-ubuntu-bincfi1.2.3" in page
    row["ref"] = "untrusted"
    with pytest.raises(ValueError):
        render.render([(release, "2026-12-31")])
