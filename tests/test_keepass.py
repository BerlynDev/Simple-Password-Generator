"""
Tests for pwgen.keepass, the KeePass (.kdbx) export.

Every file is read back with pykeepass, an independent KDBX implementation
(a dev-only dependency). If pykeepass can open it, so can KeePassDX and
KeePassXC: that's what proves the format is right, not our own reader.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

from pwgen import storage
from pwgen.keepass import (
    KDF_ARGON2ID,
    _Protector,
    _xml,
    build_kdbx,
    export_kdbx,
    split_url,
)
from pwgen.storage import PBKDF2_SHA256, Entry, KdfParams

ENTRIES = [
    Entry(label="github.com", username="me", password="gh-secret",
          notes="URL: https://github.com/login\nwork account"),
    Entry(label="wifi", password="correct horse battery staple", notes="router in the hall"),
    Entry(label="ñandú ✓", username="josé", password="contraseña 🔑", notes=""),
]


def _open(path: Path, password: str = "export-pw") -> PyKeePass:
    return PyKeePass(str(path), password=password)


def _export(tmp_path: Path, entries: list[Entry] = ENTRIES, password: str = "export-pw") -> Path:
    path = tmp_path / "export.kdbx"
    export_kdbx(path, entries, password)
    return path


def test_round_trip_through_pykeepass(tmp_path: Path):
    kp = _open(_export(tmp_path))
    got = {e.title: (e.username or "", e.password, e.url or "", e.notes or "")
           for e in kp.entries}
    assert got == {
        "github.com": ("me", "gh-secret", "https://github.com/login", "work account"),
        "wifi": ("", "correct horse battery staple", "", "router in the hall"),
        "ñandú ✓": ("josé", "contraseña 🔑", "", ""),
    }


def test_wrong_password_is_rejected(tmp_path: Path):
    with pytest.raises(CredentialsError):
        _open(_export(tmp_path), "wrong")


def test_tampering_is_detected(tmp_path: Path):
    path = _export(tmp_path)
    data = bytearray(path.read_bytes())
    data[-100] ^= 0x01                      # flip one bit in the encrypted payload
    path.write_bytes(bytes(data))
    with pytest.raises(Exception):  # noqa: B017 - pykeepass raises various types
        _open(path)


def test_passwords_are_protected_in_the_xml():
    # KeePass hides passwords inside the decrypted XML with a stream
    # cipher; they mustn't appear there in plain text. (Checked on the XML
    # we write: pykeepass's .xml() shows it already unprotected.)
    xml = _xml(ENTRIES, _Protector(b"k" * 64), datetime.now(UTC)).decode("utf-8")
    assert "gh-secret" not in xml
    assert "correct horse" not in xml
    assert xml.count('Protected="True"') == len(ENTRIES)
    assert "github.com" in xml          # titles aren't protected


def test_uses_argon2id_with_vault_settings(tmp_path: Path):
    kp = _open(_export(tmp_path))
    params = kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    assert params["$UUID"].value == KDF_ARGON2ID
    kdf = storage.KDF_FOR_NEW_VAULTS
    assert params["I"].value == kdf.iterations
    assert params["M"].value == kdf.memory_kib * 1024
    assert params["P"].value == kdf.lanes


def test_times_are_kept(tmp_path: Path):
    entry = Entry(label="x", password="y",
                  created_at="2024-01-02T03:04:05+00:00",
                  updated_at="2025-06-07T08:09:10+00:00")
    [got] = _open(_export(tmp_path, [entry])).entries
    assert got.ctime.isoformat() == "2024-01-02T03:04:05+00:00"
    assert got.mtime.isoformat() == "2025-06-07T08:09:10+00:00"


def test_never_edited_entry_uses_creation_time(tmp_path: Path):
    entry = Entry(label="x", password="y", created_at="2024-01-02T03:04:05+00:00")
    [got] = _open(_export(tmp_path, [entry])).entries
    assert got.mtime == got.ctime


def test_control_characters_dont_break_the_file(tmp_path: Path):
    # XML can't hold most control characters; a stray one in a note must
    # not make the whole export unreadable. They're dropped; tabs stay.
    entry = Entry(label="x\x01", password="pw", notes="a\x07b\tc")
    [got] = _open(_export(tmp_path, [entry])).entries
    assert (got.title, got.password, got.notes) == ("x", "pw", "ab\tc")


def test_empty_vault_exports(tmp_path: Path):
    assert _open(_export(tmp_path, [])).entries == []


def test_large_export_spans_several_blocks(tmp_path: Path):
    # The payload is split into 1 MiB blocks, each with its own HMAC.
    entries = [Entry(label=f"e{i}", password=f"pw{i}", notes="x" * 3000)
               for i in range(800)]
    kp = _open(_export(tmp_path, entries))
    assert len(kp.entries) == 800
    assert kp.find_entries(title="e799", first=True).password == "pw799"


def test_each_export_uses_fresh_randomness():
    assert build_kdbx(ENTRIES, "pw") != build_kdbx(ENTRIES, "pw")


def test_empty_password_is_refused():
    with pytest.raises(ValueError, match="empty"):
        build_kdbx(ENTRIES, "")


def test_non_argon2_kdf_is_refused():
    with pytest.raises(ValueError, match="Argon2id"):
        build_kdbx(ENTRIES, "pw", KdfParams(PBKDF2_SHA256, 1000))


def test_failed_write_leaves_existing_file_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "export.kdbx"
    path.write_bytes(b"previous")

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        export_kdbx(path, ENTRIES, "pw")
    monkeypatch.undo()

    assert path.read_bytes() == b"previous"
    assert not (tmp_path / "export.kdbx.tmp").exists()


@pytest.mark.parametrize(("notes", "expected"), [
    ("URL: https://a.com\nhello", ("https://a.com", "hello")),
    ("URL: https://a.com", ("https://a.com", "")),
    ("hello\nURL: https://a.com", ("", "hello\nURL: https://a.com")),  # only the 1st line
    ("", ("", "")),
])
def test_split_url(notes: str, expected: tuple[str, str]):
    assert split_url(notes) == expected


@pytest.mark.real_kdf
def test_real_settings_open_in_pykeepass(tmp_path: Path):
    # With the real 64 MiB Argon2id, as users get it.
    kp = _open(_export(tmp_path))
    assert len(kp.entries) == 3
