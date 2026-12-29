# SPDX-License-Identifier: BSD-2-Clause
"""The store's contract for every writer (M6, docs/design.md "wait mode"): the module lock,
verification before a copy is published, meta, bincfid's failure cache, and the maintenance
commands (`bincfi store ls|verify|gc|forget`)."""

from __future__ import annotations

import json
import re
import shutil
import threading
import time
from pathlib import Path

import pytest

from bincfi import abi, store
from bincfi.cli import main
from bincfi.elf import ElfImage
from tests.conftest import SYSTEM_LIBC

SOURCE = """
    .text
    .globl f
    .type f, @function
f:  mov $%d, %%eax
    ret
    .size f, .-f
"""


@pytest.fixture
def lib(assemble):
    """Two small shared libraries with build-ids."""

    def make(value: int = 1) -> Path:
        return assemble(SOURCE % value, "shared", ("--build-id",))

    return make


def test_put_records_meta_and_verifies(lib, tmp_path):
    original = lib(1)
    root = tmp_path / "store"
    bid = ElfImage.from_path(original).build_id
    store.record_failure(root, bid, "an old failure")
    copy = store.put(root, original)
    assert copy == store.path_for(root, bid)
    store.verify_copy(copy, bid)
    meta = store.read_meta(root, bid)
    assert meta["paths"] == [str(original)]
    assert meta["sha256"] == store.hashlib.sha256(original.read_bytes()).hexdigest()
    assert meta["copy"]["format"] == abi.FORMAT and meta["copy"]["made_by"] == abi.made_by()
    assert meta["copy"]["sha256"] == store.sha256_file(copy)
    assert store.failure(root, bid) is None  # a copy made clears the failure entry
    assert not store.locked(store.lock_path(root, bid))  # released


def test_put_from_bytes_uses_the_path_as_a_name_only(lib, tmp_path):
    """bincfid reads the original through the requesting process's descriptor (no snapshot):
    the path is only the module's name, and may no longer exist."""
    original = lib(2)
    data = original.read_bytes()
    gone = tmp_path / "gone" / "libgone.so"
    copy = store.put(tmp_path / "store", gone, data=data, mode=0o644)
    bid = ElfImage(data).build_id
    store.verify_copy(copy, bid)
    assert store.read_meta(tmp_path / "store", bid)["paths"] == [str(gone)]


def test_verify_copy_refuses(lib, tmp_path):
    a, b = lib(3), lib(4)
    root = tmp_path / "store"
    copy_a = store.put(root, a)
    bid_b = ElfImage.from_path(b).build_id
    with pytest.raises(store.CopyError, match="build-id"):
        store.verify_copy(copy_a, bid_b)  # a copy of another module
    with pytest.raises(store.CopyError, match="not a rewritten module"):
        store.verify_copy(b, bid_b)  # the original itself
    junk = tmp_path / "junk"
    junk.write_bytes(b"not an ELF file")
    with pytest.raises(store.CopyError):
        store.verify_copy(junk, bid_b)


def test_a_refused_copy_is_never_published(lib, tmp_path, monkeypatch):
    original = lib(5)
    root = tmp_path / "store"

    def refuse(tmp, bid):
        raise store.CopyError("refused")

    monkeypatch.setattr(store, "verify_copy", refuse)
    with pytest.raises(store.CopyError):
        store.put(root, original)
    dst = store.path_for(root, ElfImage.from_path(original).build_id)
    assert not dst.exists() and not list(dst.parent.iterdir())  # no temporary file left either


def test_put_takes_a_copy_published_while_it_waited(lib, tmp_path, monkeypatch):
    """Two writers never rewrite one module at once: the second waits for the lock, then takes
    the copy the first published."""
    original = lib(6)
    root = tmp_path / "store"
    bid = ElfImage.from_path(original).build_id
    made = store.put(tmp_path / "other", original)
    result = {}
    with store.module_lock(root, bid):
        t = threading.Thread(target=lambda: result.update(path=store.put(root, original)))
        t.start()
        time.sleep(0.3)
        assert t.is_alive()  # waiting for the lock
        import bincfi.rewrite.rewriter as rewriter

        monkeypatch.setattr(rewriter, "rewrite", lambda *a, **k: pytest.fail("rewrote it again"))
        dst = store.path_for(root, bid)
        dst.parent.mkdir(parents=True)
        shutil.copy(made, dst)
        dst.chmod(0o755)
    t.join(10)
    assert result["path"] == dst


def test_module_lock_is_visible(tmp_path):
    bid = "ab" * 20
    with store.module_lock(tmp_path, bid) as held:
        assert held and store.locked(store.lock_path(tmp_path, bid))
        with store.module_lock(tmp_path, bid, wait=False) as again:
            assert not again
    assert not store.locked(store.lock_path(tmp_path, bid))


def test_failure_cache(tmp_path, monkeypatch):
    bid = "cd" * 20
    assert store.failure(tmp_path, bid) is None
    store.record_failure(tmp_path, bid, "kCFI build", "/lib/libx.so", "00")
    assert store.failure(tmp_path, bid) == "kCFI build"
    monkeypatch.setattr(abi, "made_by", lambda: "binCFI another")
    assert store.failure(tmp_path, bid) is None  # another binCFI may rewrite it
    monkeypatch.undo()
    store.forget_failure(tmp_path, bid)
    assert store.failure(tmp_path, bid) is None


def test_read_build_id():
    assert store.read_build_id(SYSTEM_LIBC) == ElfImage.from_path(SYSTEM_LIBC).build_id
    assert store.read_build_id("/etc/passwd") is None
    assert store.read_build_id("/no/such/file") is None


def test_gc(lib, tmp_path):
    root = tmp_path / "store"
    kept, orphan = lib(7), lib(8)
    store.put(root, kept)
    orphan_bid = ElfImage.from_path(orphan).build_id
    store.put(root, orphan)
    orphan.unlink()  # its original is gone
    bare = store.path_for(root, "ee" * 20)  # a copy without meta: kept
    bare.parent.mkdir(parents=True)
    bare.write_bytes(b"x")
    old = root / f"f{abi.FORMAT - 1}" / "aa"
    old.mkdir(parents=True)
    (old / "bb").write_bytes(b"x")
    (root / store.LOCK_DIR / ("12" * 20)).write_text("")
    held = "34" * 20
    store.record_failure(root, "56" * 20, "x")
    other = root / store.FAILED_DIR / ("78" * 20)
    other.write_text(json.dumps({"made_by": "binCFI another", "reason": "x"}))
    with store.module_lock(root, held):
        dry = store.gc(root, dry_run=True)
        assert (root / f"f{abi.FORMAT - 1}").exists()
        gone = store.gc(root)
    assert {p for p, _ in dry} == {p for p, _ in gone}
    removed = {p for p, _ in gone}
    assert root / f"f{abi.FORMAT - 1}" in removed
    assert store.path_for(root, orphan_bid) in removed and store.meta_path(root, orphan_bid) in removed
    assert other in removed and root / store.FAILED_DIR / ("56" * 20) not in removed
    assert root / store.LOCK_DIR / ("12" * 20) in removed
    assert root / store.LOCK_DIR / held not in removed
    assert store.lookup(root, kept) is not None and bare.exists()


def test_store_commands(lib, tmp_path, capsys):
    root = tmp_path / "store"
    original = lib(9)
    bid = ElfImage.from_path(original).build_id
    assert main(["store", "put", str(original), "--store", str(root)]) == 0
    assert main(["store", "ls", "--store", str(root)]) == 0
    assert bid in capsys.readouterr().out
    assert main(["store", "verify", "--store", str(root)]) == 0
    copy = store.path_for(root, bid)
    data = bytearray(copy.read_bytes())
    data[-1] ^= 1  # changed after it was made
    copy.write_bytes(data)
    assert main(["store", "verify", "--store", str(root)]) == 1
    assert "sha256 differs" in capsys.readouterr().out
    assert main(["store", "forget", str(original), "--store", str(root)]) == 0
    assert not copy.exists() and not store.meta_path(root, bid).exists()
    with store.module_lock(root, bid):  # stands in for a running bincfid's lock
        pass
    (root / store.SERVICE_LOCK).parent.mkdir(parents=True, exist_ok=True)
    import fcntl
    import os

    fd = os.open(root / store.SERVICE_LOCK, os.O_RDWR | os.O_CREAT, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert main(["store", "gc", "--store", str(root)]) == 2  # never while bincfid serves the store
    finally:
        os.close(fd)


def test_refresh(lib, tmp_path, capsys):
    """An upgrade replaces an original: `store refresh` rewrites the new file at the path meta
    recorded; once its copy is there, there is nothing left to refresh."""
    import shutil

    root = tmp_path / "store"
    path = tmp_path / "libx.so"
    shutil.copy2(lib(1), path)
    store.put(root, path)
    old = ElfImage.from_path(path).build_id
    shutil.copy2(lib(2), tmp_path / "new.so")
    (tmp_path / "new.so").replace(path)  # as dpkg does
    new = ElfImage.from_path(path).build_id
    assert store.refresh_candidates(root) == [(str(path), old, new)]
    assert main(["store", "refresh", "-n", "--store", str(root)]) == 0
    assert store.lookup_id(root, new) is None
    assert main(["store", "refresh", "--store", str(root)]) == 0
    assert store.lookup_id(root, new) is not None
    assert store.refresh_candidates(root) == []
    assert "rewriting" in capsys.readouterr().out


def test_no_literal_format_directory():
    """The store's format directory comes from abi.FORMAT (store.FORMAT_DIR, rt.c's STR(FORMAT)):
    a literal would go stale when the format changes (user, 2026-12-28)."""
    top = Path(__file__).resolve().parents[2]
    pattern = re.compile(r"""[/"']f\d{1,3}/""")
    hits = []
    for base in ("src/bincfi", "tests", "scripts"):
        for p in (top / base).rglob("*"):
            if p.suffix in (".py", ".c", ".s", ".h") and p.is_file():
                for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    if pattern.search(line) and "pattern = re.compile" not in line:
                        hits.append(f"{p.relative_to(top)}:{n}: {line.strip()}")
    assert not hits, "\n".join(hits)
