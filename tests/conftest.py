"""
Shared pytest setup.

pytest loads conftest.py automatically before the tests in this folder.
"""

from collections.abc import Iterator

import pytest

from pwgen import clipboard, storage

# Argon2id with the smallest sensible cost. Real vaults use 64 MiB and
# 3 passes (storage.ARGON2ID_DEFAULTS); tests create hundreds of vaults
# and don't need the real cost to check the logic.
FAST_KDF = storage.KdfParams(storage.ARGON2ID, iterations=1, memory_kib=1024, lanes=1)


@pytest.fixture(autouse=True)
def fast_kdf(request: pytest.FixtureRequest) -> Iterator[None]:
    """
    Make every test create vaults with FAST_KDF, unless marked `real_kdf`.

    Saved and restored by hand rather than with `monkeypatch`, so a test
    that calls monkeypatch.undo() for its own patches doesn't also undo
    this one halfway through.
    """
    if request.node.get_closest_marker("real_kdf"):
        yield
        return
    original = storage.KDF_FOR_NEW_VAULTS
    storage.KDF_FOR_NEW_VAULTS = FAST_KDF
    try:
        yield
    finally:
        storage.KDF_FOR_NEW_VAULTS = original


@pytest.fixture
def keep_clipboard() -> Iterator[None]:
    """
    Put the user's clipboard text back after a test that copies.

    Only on Windows (pwgen.clipboard); elsewhere the tests that copy run
    on CI machines where nothing is lost.
    """
    before = clipboard.read_text()
    yield
    if before is None:
        clipboard.clear()
    else:
        clipboard.copy_private(before)
