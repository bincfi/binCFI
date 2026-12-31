# SPDX-License-Identifier: BSD-2-Clause
"""Docker command generation without access to a daemon."""

import json
import subprocess
import sys

import pytest

from bincfi import cli, docker_cli


@pytest.fixture
def image():
    return {"Os": "linux", "Architecture": "amd64", "RepoTags": ["app:latest"],
            "Config": {"Entrypoint": ["/srv/app", "two words"], "Cmd": ["", "$HOME", 'a"b', "x\nRUN false"],
                       "User": "1000:2000"}}


@pytest.fixture
def calls(monkeypatch, image):
    calls = []

    def docker(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps([image]))

    monkeypatch.setattr(subprocess, "run", docker)
    return calls


def test_generate(calls, image, capsys):
    assert cli.main(["docker", "generate", "app", "--prewarm", "lib a.so", "--prewarm", "/bin/sh"]) == 0
    recipe = capsys.readouterr().out
    assert "COPY bundle.sh" not in recipe and "pip install" in recipe
    assert "BINCFI_UNINSTRUMENTED=wait" in recipe
    assert "--chown=1000:2000" in recipe
    assert 'RUN ["/opt/bincfi/prepare", "/srv/app", "lib a.so", "/bin/sh"]' in recipe
    assert "\nRUN false" not in recipe
    entry, cmd = recipe.splitlines()[-2:]
    assert json.loads(entry.removeprefix("ENTRYPOINT ")) == [
        "/opt/bincfi/tini", "--", "/opt/bincfi/launch", *image["Config"]["Entrypoint"]]
    assert json.loads(cmd.removeprefix("CMD ")) == image["Config"]["Cmd"]
    assert len(calls) == 1


def test_deny(calls, tmp_path):
    out = tmp_path / "Dockerfile"
    argv = ["docker", "generate", "app", "--mode", "deny", "--toolkit", "local:kit", "-o", str(out)]
    assert cli.main(argv) == 0
    recipe = out.read_text()
    assert recipe.startswith("FROM local:kit AS build")
    final = recipe.split("FROM app AS protected")[1]
    assert "/opt/bincfi" not in final and "--chown" not in final
    assert 'ENTRYPOINT ["/lib64/ld-bincfi64.so.2", "/srv/app", "two words"]' in final
    assert "BINCFI_UNINSTRUMENTED=deny" in final
    out.write_text("existing")
    assert cli.main(argv) == 2
    assert out.read_text() == "existing"


def test_harden(calls, image):
    image["Config"] = {"Cmd": ["nginx", "-g", "daemon off;"]}
    assert cli.main(["docker", "harden", "app", "-t", "app:new", "--validate"]) == 0
    inspect, build, validate = calls
    assert inspect[0] == ["docker", "image", "inspect", "app"]
    assert build[0] == ["docker", "build", "-t", "app:new", "-"]
    recipe = build[1]["input"]
    assert 'RUN ["/opt/bincfi/prepare", "nginx"]' in recipe
    assert recipe.endswith('CMD ["nginx", "-g", "daemon off;"]\n')
    assert validate[0][:6] == ["docker", "run", "--rm", "--network", "none", "--cap-drop"]


@pytest.mark.parametrize("config", [
    {}, {"Cmd": ["-x"]}, {"Cmd": ["app"], "User": "0\nRUN false"},
    {"Cmd": ["app"], "Volumes": {"/var/lib": {}}}, {"Cmd": ["app"], "OnBuild": ["RUN false"]},
])
def test_bad_config(image, calls, config):
    image["Config"] = config
    assert cli.main(["docker", "harden", "app", "-t", "other"]) == 2
    assert len(calls) == 1


@pytest.mark.parametrize("extra", [
    ["-t", "app:latest"], ["-t", "docker.io/library/app"], ["-t", "other", "--toolkit", "a\nRUN false"],
    ["-t", "other", "--prewarm=--trace"],
])
def test_invalid_build(calls, extra):
    assert cli.main(["docker", "harden", "app", *extra]) == 2
    assert len(calls) == 1


def test_platform_and_deny(image, calls):
    image["Config"] = {"Cmd": ["redis-server"]}
    assert cli.main(["docker", "generate", "app", "--mode", "deny"]) == 2
    image["Architecture"] = "arm64"
    assert cli.main(["docker", "generate", "app"]) == 2
    assert cli.main(["docker", "generate", "app\nRUN false"]) == 2
    assert len(calls) == 2


def test_pull_missing(monkeypatch, image):
    commands = []

    def docker(cmd, **kwargs):
        commands.append(cmd)
        if len(commands) == 1:
            return subprocess.CompletedProcess(cmd, 1, stderr="Error: No such image: app")
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([image]))

    monkeypatch.setattr(subprocess, "run", docker)
    assert docker_cli.inspect("app") == image
    assert commands[1] == ["docker", "pull", "app"]
    assert commands[0] == commands[2]


def test_failed_build(monkeypatch, image):
    monkeypatch.setattr(docker_cli, "inspect", lambda image_name: image)

    def fail(cmd, **kwargs):
        assert cmd[1] == "build"
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(subprocess, "run", fail)
    assert cli.main(["docker", "harden", "app", "-t", "other", "--validate"]) == 1


def test_script_launcher(calls, image, capsys, tmp_path, monkeypatch):
    app = tmp_path / "entry.sh"
    app.write_text('#!/bin/sh\nexec "$@"\n')
    app.chmod(0o755)
    image["Config"] = {"Entrypoint": [str(app)], "Cmd": ["cat", "some data"]}
    assert cli.main(["docker", "generate", "app", "--toolkit", "kit"]) == 0
    recipe = capsys.readouterr().out
    prepare = next(json.loads(line[4:]) for line in recipe.splitlines() if line.startswith("RUN ") and "execv" in line)
    # Exercise the generated helper with an argument recorder in place of prepare.
    recorder = tmp_path / "record"
    recorder.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    recorder.chmod(0o755)
    prepare[0] = sys.executable
    prepare[prepare.index("/opt/bincfi/prepare")] = str(recorder)
    monkeypatch.undo()
    paths = subprocess.check_output(prepare, text=True).splitlines()
    assert paths[0] == str(app) and paths[1].endswith("/cat")
