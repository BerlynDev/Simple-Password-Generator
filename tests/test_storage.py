"""
Tests for pwgen.storage.

Covers:
- round trip (save then open returns the same data)
- wrong master password is rejected
- tampering with the file is detected
- atomic save doesn't corrupt on crash mid-write
- empty / freshly created vault behaves sensibly

`tmp_path` is a pytest built-in fixture: a clean temp directory per test.
"""

import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from pwgen import storage
from pwgen.storage import (
    CorruptedVault,
    DuplicateLabel,
    Entry,
    NothingToChange,
    Vault,
    VaultError,
    WrongMasterPassword,
)

MASTER = "correct horse battery staple"  # what we use across tests


def _add_legacy_duplicates(v: Vault, *entries: Entry) -> None:
    """
    Put entries straight into the vault, skipping add()'s uniqueness check.

    Simulates a vault saved before labels had to be unique, which may
    still contain duplicates. The code must keep handling those safely.
    """
    v._entries.extend(entries)


# --- happy path ---

def test_create_then_open_returns_same_entries(tmp_path: Path):
    path = tmp_path / "vault.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="github", username="me", password="pw1"))
    v.add(Entry(label="gmail", username="me@x.com", password="pw2", notes="work"))
    v.save()

    # Reopen as if from a fresh process.
    v2 = Vault.open(path, MASTER)
    entries = v2.list_all()
    assert len(entries) == 2
    assert entries[0].label == "github"
    assert entries[0].password == "pw1"
    assert entries[1].notes == "work"


def test_empty_vault_round_trips(tmp_path: Path):
    # Edge case: no entries at all should still encrypt/decrypt cleanly.
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    v = Vault.open(path, MASTER)
    assert v.list_all() == []


def test_find_is_case_insensitive_substring(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="GitHub-Personal", password="x"))
    v.add(Entry(label="github-work", password="y"))
    v.add(Entry(label="gmail", password="z"))
    assert len(v.find("github")) == 2
    assert len(v.find("MAIL")) == 1


def test_remove_returns_count_and_drops_entries(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="GitHub", password="a"))
    v.add(Entry(label="other", password="c"))
    assert v.remove("github") == 1            # case-insensitive
    assert [e.label for e in v.list_all()] == ["other"]
    assert v.remove("github") == 0


def test_remove_drops_all_legacy_duplicates(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    _add_legacy_duplicates(
        v, Entry(label="dup", password="a"), Entry(label="DUP", password="b"),
    )
    v.add(Entry(label="other", password="c"))
    assert v.remove("dup") == 2
    assert len(v.list_all()) == 1


def test_remove_at_drops_only_the_selected_entry(tmp_path: Path):
    # Regression: the GUI used remove(label), which deleted EVERY entry
    # sharing that label even though the user selected a single row.
    v = Vault.create(tmp_path / "v.json", MASTER)
    _add_legacy_duplicates(
        v, Entry(label="dup", password="a"), Entry(label="dup", password="b"),
    )
    v.add(Entry(label="other", password="c"))

    removed = v.remove_at(1)

    assert removed.password == "b"
    assert [e.password for e in v.list_all()] == ["a", "c"]


@pytest.mark.parametrize("index", [-1, 3])
def test_remove_at_out_of_range_raises(tmp_path: Path, index: int):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="a", password="1"))
    v.add(Entry(label="b", password="2"))
    v.add(Entry(label="c", password="3"))
    with pytest.raises(IndexError):
        v.remove_at(index)
    assert len(v.list_all()) == 3


def test_save_keeps_the_iteration_count_the_vault_was_opened_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    # Regression: save() used to always write the KDF_ITERATIONS constant,
    # even though the cached key was derived with the count from the file.
    # A vault created with a different count became unopenable after one save.
    path = tmp_path / "v.json"
    monkeypatch.setattr(storage, "KDF_ITERATIONS", 1_000)   # "older" vault
    Vault.create(path, MASTER)
    monkeypatch.undo()                                      # app "upgraded"

    v = Vault.open(path, MASTER)
    v.add(Entry(label="x", password="secret"))
    v.save()

    assert json.loads(path.read_text())["iterations"] == 1_000
    reopened = Vault.open(path, MASTER)
    assert reopened.list_all()[0].password == "secret"


# --- security properties ---

def test_wrong_master_password_is_rejected(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="x", password="secret"))
    v.save()

    with pytest.raises(WrongMasterPassword):
        Vault.open(path, "wrong password")


def test_tampered_ciphertext_is_detected(tmp_path: Path):
    # This is what AEAD buys us: flipping bits in the ciphertext doesn't
    # silently corrupt our data — Fernet refuses to decrypt at all.
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="x", password="secret"))
    v.save()

    envelope = json.loads(path.read_text())
    # Replace the last few chars of the ciphertext with garbage.
    envelope["ciphertext"] = envelope["ciphertext"][:-4] + "XXXX"
    path.write_text(json.dumps(envelope))

    with pytest.raises(WrongMasterPassword):
        Vault.open(path, MASTER)


def test_two_vaults_with_same_password_have_different_ciphertext(tmp_path: Path):
    # The salt should make this so. If two vaults with the same password
    # produced byte-identical files, the salt isn't doing its job.
    p1, p2 = tmp_path / "a.json", tmp_path / "b.json"
    Vault.create(p1, MASTER)
    Vault.create(p2, MASTER)
    e1 = json.loads(p1.read_text())
    e2 = json.loads(p2.read_text())
    assert e1["salt"] != e2["salt"]
    assert e1["ciphertext"] != e2["ciphertext"]


def test_envelope_contains_no_plaintext_passwords(tmp_path: Path):
    # Sanity: the on-disk file should have NO trace of our passwords.
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="x", password="MyVeryDistinctivePassword123"))
    v.save()
    on_disk = path.read_text()
    assert "MyVeryDistinctivePassword123" not in on_disk
    assert MASTER not in on_disk


# --- error paths ---

def test_create_refuses_to_overwrite_existing_file(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    with pytest.raises(VaultError):
        Vault.create(path, MASTER)


def test_corrupted_envelope_raises_corrupted_vault(tmp_path: Path):
    path = tmp_path / "v.json"
    path.write_text("this is not json")
    with pytest.raises(CorruptedVault):
        Vault.open(path, MASTER)


def test_envelope_missing_field_raises_corrupted_vault(tmp_path: Path):
    path = tmp_path / "v.json"
    path.write_text(json.dumps({"version": 1}))  # missing salt, ciphertext, etc.
    with pytest.raises(CorruptedVault):
        Vault.open(path, MASTER)


def test_failed_save_keeps_original_and_removes_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Simulate a crash at the worst moment: data written, rename fails.
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="kept", password="old"))
    v.save()
    before = path.read_bytes()

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)

    v.add(Entry(label="lost", password="new"))
    with pytest.raises(OSError):
        v.save()
    monkeypatch.undo()

    assert path.read_bytes() == before                 # original untouched
    assert list(tmp_path.glob("*.tmp")) == []          # no leftover temp file
    assert [e.label for e in Vault.open(path, MASTER).list_all()] == ["kept"]


def test_save_fsyncs_before_replacing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Order matters: the data must be on disk BEFORE the rename publishes it.
    calls: list[str] = []
    real_fsync, real_replace = storage.os.fsync, storage.os.replace
    monkeypatch.setattr(storage.os, "fsync",
                        lambda fd: (calls.append("fsync"), real_fsync(fd))[1])
    monkeypatch.setattr(storage.os, "replace",
                        lambda a, b: (calls.append("replace"), real_replace(a, b))[1])

    Vault.create(tmp_path / "v.json", MASTER)

    assert calls[:2] == ["fsync", "replace"]


# --- editing --------------------------------------------------------------

def test_update_at_changes_only_given_fields(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="github", username="me", password="old", notes="n"))
    created = v.list_all()[0].created_at

    updated = v.update_at(0, password="new", notes="")   # "" clears notes
    v.save()

    assert updated.password == "new"
    assert updated.notes == ""
    assert updated.username == "me"          # untouched (None = leave as is)
    assert updated.label == "github"
    assert updated.created_at == created     # creation time is kept
    assert updated.updated_at > created      # ISO-8601 strings sort by time

    # And it survives a round trip through the encrypted file.
    assert Vault.open(path, MASTER).list_all()[0] == updated


def test_update_at_edits_only_the_given_index(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    _add_legacy_duplicates(
        v, Entry(label="dup", password="a"), Entry(label="dup", password="b"),
    )
    v.update_at(1, password="B")
    assert [e.password for e in v.list_all()] == ["a", "B"]


# --- unique labels --------------------------------------------------------

@pytest.mark.parametrize("second", ["github", "GitHub", "  github  ", "GITHUB"])
def test_add_rejects_duplicate_label(tmp_path: Path, second: str):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="github", password="a"))
    with pytest.raises(DuplicateLabel):
        v.add(Entry(label=second, password="b"))
    assert len(v.list_all()) == 1


def test_add_strips_label_and_rejects_empty(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="  gmail  ", password="a"))
    assert v.list_all()[0].label == "gmail"
    with pytest.raises(ValueError):
        v.add(Entry(label="   ", password="b"))


def test_has_label_and_indexes_of_are_case_insensitive(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="GitHub", password="a"))
    v.add(Entry(label="gmail", password="b"))
    assert v.has_label("github")
    assert not v.has_label("git")             # whole label, not substring
    assert v.indexes_of(" GMAIL ") == [1]
    assert v.indexes_of("nope") == []


def test_update_at_rejects_renaming_onto_another_label(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="github", password="a"))
    v.add(Entry(label="gmail", password="b"))
    with pytest.raises(DuplicateLabel):
        v.update_at(1, label="GitHub")
    assert v.list_all()[1].label == "gmail"


def test_update_at_allows_changing_case_of_own_label(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="github", password="a"))
    assert v.update_at(0, label="GitHub").label == "GitHub"


def test_update_at_strips_label(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="x", password="p"))
    assert v.update_at(0, label="  renamed  ").label == "renamed"


@pytest.mark.parametrize("kwargs", [{"label": "   "}, {"password": ""}])
def test_update_at_rejects_empty_label_or_password(tmp_path: Path, kwargs: dict):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="x", password="p"))
    before = v.list_all()[0]
    with pytest.raises(ValueError):
        v.update_at(0, **kwargs)
    assert v.list_all()[0] == before          # nothing changed


@pytest.mark.parametrize("kwargs", [{}, {"label": "x", "password": "p"}])
def test_update_at_with_no_real_change_raises(tmp_path: Path, kwargs: dict):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="x", password="p"))
    with pytest.raises(NothingToChange):
        v.update_at(0, **kwargs)
    assert v.list_all()[0].updated_at == ""


def test_update_at_out_of_range_raises(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    with pytest.raises(IndexError):
        v.update_at(0, password="x")


def test_vault_from_before_updated_at_existed_still_opens(tmp_path: Path):
    # Simulate an old vault: an entry saved without the `updated_at` key.
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    old_row = {
        "label": "old", "password": "p", "username": "", "notes": "",
        "created_at": "2026-01-01T00:00:00+00:00",
    }
    plaintext = json.dumps({"entries": [old_row]}).encode()
    envelope = json.loads(path.read_text())
    envelope["ciphertext"] = Fernet(v._key).encrypt(plaintext).decode()
    path.write_text(json.dumps(envelope))

    entry = Vault.open(path, MASTER).list_all()[0]
    assert entry.label == "old"
    assert entry.updated_at == ""


# --- master password ------------------------------------------------------

NEW_MASTER = "a completely different passphrase"


def test_check_master_password(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    assert v.check_master_password(MASTER)
    assert not v.check_master_password("nope")


def test_change_master_password_reencrypts_with_new_password(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="github", password="secret"))
    v.save()
    old_salt = json.loads(path.read_text())["salt"]

    v.change_master_password(NEW_MASTER)      # saves by itself

    with pytest.raises(WrongMasterPassword):
        Vault.open(path, MASTER)
    reopened = Vault.open(path, NEW_MASTER)
    assert reopened.list_all()[0].password == "secret"
    # A fresh salt, so the old key derivation can't be reused.
    assert json.loads(path.read_text())["salt"] != old_salt
    # The open instance keeps working with the new key.
    assert v.check_master_password(NEW_MASTER)
    assert not v.check_master_password(MASTER)


def test_change_master_password_upgrades_iteration_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    monkeypatch.setattr(storage, "KDF_ITERATIONS", 1_000)   # an "old" vault
    Vault.create(path, MASTER)
    monkeypatch.undo()

    Vault.open(path, MASTER).change_master_password(NEW_MASTER)

    assert json.loads(path.read_text())["iterations"] == storage.KDF_ITERATIONS
    assert Vault.open(path, NEW_MASTER).list_all() == []


def test_change_master_password_rejects_empty(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    with pytest.raises(ValueError):
        v.change_master_password("")
    assert v.check_master_password(MASTER)


def test_failed_change_keeps_old_password_working(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="x", password="p"))
    v.save()

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        v.change_master_password(NEW_MASTER)
    monkeypatch.undo()

    # On disk: still the old password.
    assert Vault.open(path, MASTER).list_all()[0].password == "p"
    # In memory: rolled back, so a later save doesn't switch keys silently.
    assert v.check_master_password(MASTER)
    v.save()
    assert Vault.open(path, MASTER).list_all()[0].password == "p"
