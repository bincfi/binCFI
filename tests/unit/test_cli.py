# SPDX-License-Identifier: BSD-2-Clause
from __future__ import annotations

import pytest
from tests.system import system_prog

from bincfi import __version__
from bincfi.cli import _ACTION_COMMANDS, _VALUE_OPTIONS, _options_first, build_parser, main


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 1
    assert "usage" in capsys.readouterr().out


def test_analyze_summary_and_json(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    import json

    out = tmp_path / "ls.json"
    assert main(["analyze", str(system_prog("ls")), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "pie" in text and "jump tables" in text
    data = json.loads(out.read_text())
    assert data["kind"] == "pie" and data["disassembly"]["gaps"] == []
    assert set(data["targets"]) == {"RA", "EH", "ES", "CK", "CC"}
    assert data["targets"]["RA"] and data["jump_tables"]
    assert set(data["branches"]) == {"ret", "ijmp", "icall", "plt", "tail", "jtab"}


def test_analyze_rejects_non_elf(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "x"
    bad.write_text("not an elf")
    assert main(["analyze", str(bad)]) == 2
    assert "bincfi:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "line, want",
    [
        ("jit enable --store S P", {"action": "enable", "program": "P", "engines": []}),
        ("jit enable --store=S P e1", {"action": "enable", "program": "P", "engines": ["e1"]}),
        ("jit enable P --store S e1", {"action": "enable", "program": "P", "engines": ["e1"]}),
        ("jit enable P e1 --store S", {"action": "enable", "program": "P", "engines": ["e1"]}),
        ("jit --store S disable P", {"action": "disable", "program": "P", "engines": []}),
        ("jit status --sto S P", {"action": "status", "program": "P", "engines": []}),
        ("jit status --store S", {"action": "status", "program": None, "engines": []}),
        ("store put --store S --force F G", {"action": "put", "files": ["F", "G"], "force": True}),
        ("store put F --store S G", {"action": "put", "files": ["F", "G"], "force": False}),
        ("store put --store S -- -F", {"action": "put", "files": ["-F"]}),
        ("store gc -n --store S", {"action": "gc", "files": [], "dry_run": True}),
        ("override add P --store S 10 --reason why 20", {"action": "add", "original": "P", "sites": [16, 32], "reason": "why"}),
    ],
)
def test_options_anywhere_among_the_arguments(line: str, want: dict) -> None:
    """Issue #38: argparse before 3.12.7 (and 3.13.0) refused files after an option. Only such a
    Python shows a regression: CI runs this file on Ubuntu 24.04's 3.12.3 too."""
    args = vars(build_parser().parse_args(_options_first(line.split())))
    got = {k: [str(f) for f in v] if k == "files" else str(v) if k == "original" else v for k, v in args.items() if k in want}
    assert got == want
    assert str(args["store"]) == "S"


def test_options_first_leaves_other_commands_and_errors_alone(capsys: pytest.CaptureFixture[str]) -> None:
    run = ["run", "prog", "store", "--store", "x"]
    assert _options_first(run) == run
    with pytest.raises(SystemExit):
        main(["jit", "enable", "P", "--store"])
    assert "--store: expected one argument" in capsys.readouterr().err


def test_value_options_match_the_parsers() -> None:
    """_VALUE_OPTIONS names every option with a value of the commands _options_first reorders."""
    import argparse

    commands = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction)).choices
    found = {
        o for c in _ACTION_COMMANDS for a in commands[c]._actions if a.option_strings and a.nargs != 0 for o in a.option_strings
    }
    assert found == set(_VALUE_OPTIONS)
