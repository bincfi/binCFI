# SPDX-License-Identifier: BSD-2-Clause
"""Interface versions (src/bincfi/abi.py, docs/abi.md): the loader's rule, each rewritten
file's vector, and the guard that an interface's definitions do not change without a bump of
its field (the snapshot in abi_snapshot.json).

When test_interfaces_changed_only_with_a_bump fails: if the change alters what the loader and
a copy (or two copies) expect of each other, bump the field in abi.py (additive: CUR + 1;
breaking: CUR + 1 and MIN = CUR) and record it in docs/abi.md; either way, update the snapshot:
    BINCFI_ABI_SNAPSHOT=update uv run pytest tests/unit/test_abi.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path

import pytest
from tests.system import system_lib, system_prog

from bincfi import abi
from bincfi.rewrite.rewriter import rewrite
from bincfi.rewrite.sites import RewrittenModule

SRC = Path(abi.__file__).parent
SNAPSHOT = Path(__file__).with_name("abi_snapshot.json")


def vec(**fields: int) -> bytes:
    out = bytearray(abi.SIZE)
    for name, v in fields.items():
        out[abi.BY_NAME[name].byte if name in abi.BY_NAME else int(name[4:])] = v
    return bytes(out)


def test_the_loaders_rule():
    """A copy loads iff every interface it uses is inside the loader's [MIN, CUR] (rt.c
    abi_refused does the same); prewarm redoes a copy whose interfaces are not all at CUR."""
    core, jit = abi.BY_NAME["core"], abi.BY_NAME["jit"]
    current = vec(core=core.cur, jit=jit.cur)
    assert abi.refusal(current) is None and abi.outdated(current) == []
    assert abi.refusal(vec(core=core.cur)) is None  # an unused interface (0) never matters
    newer = vec(core=core.cur, jit=jit.cur + 1)
    assert abi.refusal(newer) == (
        f"needs a newer loader (interface jit {jit.cur + 1}, this loader serves {jit.min}-{jit.cur}):"
        " run `sudo bincfi install-loader`"
    )
    assert abi.outdated(newer) == [f"jit {jit.cur + 1} (now {jit.cur})"]
    # a byte no field of this binCFI names: a newer binCFI's interface, refused
    assert "interface byte7 1" in abi.refusal(vec(core=core.cur, byte7=1))
    assert abi.refusal(current, fmt=abi.FORMAT - 1).startswith(f"header format {abi.FORMAT - 1}, this loader reads")
    assert abi.outdated(current, fmt=abi.FORMAT - 1) == [f"format {abi.FORMAT - 1} (now {abi.FORMAT})"]
    if core.min > 1:  # older than the loader serves (after a breaking bump)
        assert abi.refusal(vec(core=core.min - 1)).startswith("made by an older binCFI")


def test_cflags_carry_every_byte():
    flags = dict(f[2:].split("=", 1) for f in abi.cflags())
    assert flags["FORMAT"] == str(abi.FORMAT)
    assert len(flags["ABI_CUR"].split(",")) == len(flags["ABI_MIN"].split(",")) == len(flags["ABI_NAMES"].split(",")) == abi.SIZE
    assert all(len(n.strip('"')) < 8 for n in flags["ABI_NAMES"].split(","))  # rt.c abi_names: char[8][8]


@pytest.fixture(scope="module")
def vectors(cfi_runtime, tmp_path_factory) -> dict[str, RewrittenModule]:
    """Rewritten files of each kind: a plain C program, libc (system calls, M5d's anchors),
    libffi, a JIT engine's module (PCRE2)."""
    out = {"libc": RewrittenModule.from_path(cfi_runtime.put(system_lib("libc.so.6")))}
    d = tmp_path_factory.mktemp("abi")
    for name, path in [("true", system_prog("true")), ("libffi", system_lib("libffi.so.8")), ("pcre2", system_lib("libpcre2-8.so.0"))]:
        if path is None or not Path(path).exists():
            continue
        rewrite(path, d / name)
        out[name] = RewrittenModule.from_path(d / name)
    return out


def test_each_copy_names_the_interfaces_it_uses(vectors):
    """The rewriter sets a field from what it emitted (rewrite/emit.py _abi_line): libc's
    system-call sites and anchors, libffi's closures, an engine's JIT record."""
    used = {k: {abi.name_of(i) for i, v in enumerate(m.abi) if v} for k, m in vectors.items()}
    assert used["true"] == {"core"}
    assert used["libc"] == {"core", "sys", "hooks"}
    if "libffi" in used:
        assert "ffi" in used["libffi"] and "jit" not in used["libffi"]
    if "pcre2" in used:
        assert "jit" in used["pcre2"] and "ffi" not in used["pcre2"]
    for m in vectors.values():
        assert m.format == abi.FORMAT and abi.outdated(m.abi) == [] and m.made == abi.made_by()


def test_opt_in_word_uses_the_jit_interface(vectors, tmp_path):
    """`bincfi jit enable` sets a program's opt-in word, which the loader reads: the program
    then uses the jit interface (jit/optin.py with_word); disabling clears it again."""
    from bincfi.jit import optin

    path = tmp_path / "true"
    shutil.copy(vectors["true"].label, path)
    data = optin.with_word(bytearray(path.read_bytes()), 1, str(path))
    assert RewrittenModule(data).abi == vec(core=abi.BY_NAME["core"].cur, jit=abi.BY_NAME["jit"].cur)
    assert RewrittenModule(optin.with_word(bytearray(data), 0, str(path))).abi == vec(core=abi.BY_NAME["core"].cur)


# -- the snapshot ----------------------------------------------------------------------------

# Where each interface is defined: (file under src/bincfi, regular expression). What they match,
# without comments and blank space, is hashed per field.
DEFINITIONS = {
    "core": [
        ("runtime/ldso/rt.c", r"struct hdr \{.*?\};"),
        ("runtime/ldso/rt.c", r"SS_SSP = [^;]*;"),
        ("runtime/lookup.s", r"\.set\s+BINCFI_SS_\w+,[^\n]*"),
        ("rewrite/emit.py", r"\.set __bincfi_link_\w+, __bincfi_base\+\{self\.layout\.data(?: \+ \d+)?:#x\}"),
        ("rewrite/emit.py", r"def _header\(self.*?\n    def emit\("),
        ("rewrite/mtt.py", r"def build_table.*"),
    ],
    "sys": [
        ("runtime/ldso/rt.c", r"struct syssite \{[^}]*\};"),
        ("rewrite/emit.py", r"__bincfi_systab:.*?for a in self\.sys_sites"),
        ("runtime/lookup.s", r"[^\n]*__bincfi_link_(?:sys|child)[^\n]*"),
        ("rewrite/rseq.py", r"def link_offset.*?\n    def "),
    ],
    "hooks": [
        ("analysis/anchors.py", r"(?:HOOK_STACK|RET_CTX|RET_JUMP) = [^\n]*"),
        ("runtime/lookup.s", r"[^\n]*__bincfi_link_ss\b[^\n]*"),
        ("rewrite/emit.py", r"__bincfi_lptab:.*?self\._landing_pads\(\)\]"),
    ],
    "ffi": [
        ("rewrite/emit.py", r"FLAG_FFI(?:_CARRY)? = \d+"),
        ("runtime/ldso/rt.c", r"#define (?:FLAG_FFI\w*|MAP_FFI) \w+"),
        ("rewrite/libffi.py", r"(?:MAP_FFI|MAX_ENTRIES) = [^\n]*"),
    ],
    "jit": [
        ("jit/emit.py", r"(?:HEADER_JIT\w*|RECORD_SIZE) = [^\n]*"),
        ("runtime/ldso/jit.c", r"struct jitrec \{.*?\};"),
        ("runtime/jit.s", r"[^\n]*(?:__bincfi_link_j\w+|\bBINCFI_SS_HOOK\b)[^\n]*"),
    ],
}


def _normalized(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    lines = []
    for line in text.splitlines():
        line = re.sub(r"(?:\s#|^\s*#(?!define|include|if|endif|error)|//).*", "", line)
        if line.strip():
            lines.append(" ".join(line.split()))
    return "\n".join(lines)


def fingerprints() -> dict[str, dict]:
    out = {}
    for f in abi.FIELDS:
        h = hashlib.sha256()
        for rel, pattern in DEFINITIONS[f.name]:
            matches = re.findall(pattern, (SRC / rel).read_text(), flags=re.S)
            assert matches, f"{rel}: nothing matches {pattern!r} (DEFINITIONS of {f.name} must follow the code)"
            for m in matches:
                h.update(_normalized(m).encode() + b"\0")
        out[f.name] = {"min": f.min, "cur": f.cur, "definitions": h.hexdigest()[:16]}
    return {"format": abi.FORMAT, "fields": out}


def test_interfaces_changed_only_with_a_bump():
    now = fingerprints()
    if os.environ.get("BINCFI_ABI_SNAPSHOT") == "update":
        SNAPSHOT.write_text(json.dumps(now, indent=2) + "\n")
    was = json.loads(SNAPSHOT.read_text())
    assert set(DEFINITIONS) == set(abi.BY_NAME), "every field has its definitions here"
    problems = []
    for name, f in now["fields"].items():
        old = was["fields"].get(name)
        if old is None:
            problems.append(f"{name}: a new field: record it in docs/abi.md")
        elif f["definitions"] != old["definitions"] and (f["min"], f["cur"]) == (old["min"], old["cur"]) and now["format"] == was["format"]:
            problems.append(
                f"{name}: its definitions changed without a bump: bump it in abi.py (additive: CUR + 1; breaking: also"
                " MIN = CUR) and record it in docs/abi.md, or, if no interface changed, update the snapshot"
            )
        elif f != old:
            problems.append(f"{name}: bumped: update the snapshot")
    assert not problems, "\n".join(problems) + "\n(BINCFI_ABI_SNAPSHOT=update uv run pytest tests/unit/test_abi.py)"
