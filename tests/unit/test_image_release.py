# SPDX-License-Identifier: BSD-2-Clause
"""Exercise the Docker release gates on ordinary PRs without running Docker."""

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "docker"))
try:
    candidate, catalog = map(importlib.import_module, ("candidate", "catalog"))
finally:
    sys.path.pop(0)


def test_checkout():
    catalog.validate_branch("release/" + catalog.version())
    for branch in ("main", "fix/docker", "release/1.2", "release/0.0.0-rc1", "release/999.999.0"):
        with pytest.raises(ValueError):
            catalog.validate_branch(branch)
    wheel = Path("dist/candidate.whl")
    recipe = candidate.recipe(wheel)
    assert "COPY candidate.whl /tmp/" in recipe and "/tmp/candidate.whl" in recipe
    assert "bincfi==" not in recipe and "COPY prepare launch" in recipe


@pytest.mark.parametrize("test", [["fake"], ["nginx", "nginx"], "nginx"])
def test_selection(monkeypatch, test):
    assert catalog.selection()["test"]
    monkeypatch.setattr(catalog.tomllib, "loads", lambda _: dict(test=test))
    with pytest.raises(ValueError):
        catalog.selection()
