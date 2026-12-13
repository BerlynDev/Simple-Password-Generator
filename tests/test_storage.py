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

import base64
import json
import os
import threading
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from pwgen import storage
from pwgen.storage import (
    ARGON2ID,
    ARGON2ID_DEFAULTS,
    PBKDF2_SHA256,
    CorruptedVault,
    DuplicateLabel,
    Entry,
    KdfParams,
    NothingToChange,
    Vault,
    VaultChanged,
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


LEGACY_PBKDF2 = KdfParams(PBKDF2_SHA256, iterations=1_000)


def _create_legacy_vault(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Create a vault the way older versions did: PBKDF2 instead of Argon2id."""
    current = storage.KDF_FOR_NEW_VAULTS
    monkeypatch.setattr(storage, "KDF_FOR_NEW_VAULTS", LEGACY_PBKDF2)
    v = Vault.create(path, MASTER)
    v.add(Entry(label="kept", password="secret"))
    v.save()
    monkeypatch.setattr(storage, "KDF_FOR_NEW_VAULTS", current)   # app "upgraded"


def test_save_keeps_the_kdf_settings_the_vault_was_opened_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    # Regression: save() used to always write the current KDF constant,
    # even though the cached key was derived with the settings from the
    # file. Such a vault became unopenable after one save.
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)

    v = Vault.open(path, MASTER)
    v.add(Entry(label="x", password="secret"))
    v.save()

    envelope = json.loads(path.read_text())
    assert (envelope["kdf"], envelope["iterations"]) == (PBKDF2_SHA256, 1_000)
    assert "memory_kib" not in envelope
    assert Vault.open(path, MASTER).list_all()[1].password == "secret"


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


def test_change_master_password_upgrades_the_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)

    Vault.open(path, MASTER).change_master_password(NEW_MASTER)

    reopened = Vault.open(path, NEW_MASTER)
    assert reopened.kdf == storage.KDF_FOR_NEW_VAULTS
    assert json.loads(path.read_text())["kdf"] == ARGON2ID
    assert reopened.list_all()[0].password == "secret"


# --- Argon2id / KDF upgrade --------------------------------------------------

@pytest.mark.real_kdf
def test_new_vaults_use_argon2id_with_rfc_9106_settings(tmp_path: Path):
    # The real, slow settings: RFC 9106's second recommended option.
    assert ARGON2ID_DEFAULTS == KdfParams(ARGON2ID, iterations=3, memory_kib=65536, lanes=4)
    assert storage.KDF_FOR_NEW_VAULTS == ARGON2ID_DEFAULTS

    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    envelope = json.loads(path.read_text())
    assert envelope["kdf"] == "argon2id"
    assert (envelope["iterations"], envelope["memory_kib"], envelope["lanes"]) == (3, 65536, 4)
    assert not Vault.open(path, MASTER).needs_kdf_upgrade


@pytest.mark.real_kdf
def test_real_pbkdf2_vault_from_older_versions_still_opens(tmp_path: Path):
    # Exactly what older versions wrote: PBKDF2-SHA256, 600 000 iterations.
    path = tmp_path / "v.json"
    salt = os.urandom(16)
    key = KdfParams(PBKDF2_SHA256, 600_000).derive(MASTER, salt)
    plaintext = json.dumps({"entries": [{"label": "old", "password": "p"}]}).encode()
    path.write_text(json.dumps({
        "version": 1, "kdf": "pbkdf2-sha256", "iterations": 600000,
        "salt": base64.b64encode(salt).decode(),
        "ciphertext": Fernet(key).encrypt(plaintext).decode(),
    }))

    v = Vault.open(path, MASTER)
    assert v.list_all()[0].label == "old"
    assert v.needs_kdf_upgrade


def test_upgrade_kdf_moves_legacy_vault_to_argon2id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)
    old_salt = json.loads(path.read_text())["salt"]

    v = Vault.open(path, MASTER)
    assert v.needs_kdf_upgrade
    v.upgrade_kdf(MASTER)

    assert not v.needs_kdf_upgrade
    envelope = json.loads(path.read_text())
    assert envelope["kdf"] == ARGON2ID
    assert envelope["salt"] != old_salt                  # fresh salt
    reopened = Vault.open(path, MASTER)                   # same password
    assert reopened.list_all()[0].password == "secret"
    assert not reopened.needs_kdf_upgrade


def test_upgrade_kdf_refuses_wrong_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)
    v = Vault.open(path, MASTER)
    with pytest.raises(ValueError):
        v.upgrade_kdf("typo")
    assert Vault.open(path, MASTER).kdf == LEGACY_PBKDF2


def test_failed_upgrade_keeps_legacy_vault_working(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)
    v = Vault.open(path, MASTER)

    real_replace = os.replace       # storage.os IS os: save it before patching
    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        v.upgrade_kdf(MASTER)
    monkeypatch.setattr(storage.os, "replace", real_replace)

    assert v.kdf == LEGACY_PBKDF2                         # rolled back in memory
    v.save()                                              # still consistent
    assert Vault.open(path, MASTER).kdf == LEGACY_PBKDF2


@pytest.mark.parametrize("field, value", [
    ("kdf", "scrypt"),                    # unknown KDF
    ("memory_kib", 64 * 1024 * 1024),     # 64 GiB: would exhaust RAM
    ("memory_kib", 4),                    # below Argon2's minimum
    ("lanes", 0),
    ("iterations", 0),
    ("iterations", "three"),
])
def test_tampered_kdf_settings_are_rejected_before_deriving(
    tmp_path: Path, field: str, value: object
):
    # The vault file is untrusted input: absurd settings must fail fast
    # as CorruptedVault, not crash or hang the app.
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    envelope = json.loads(path.read_text())
    envelope[field] = value
    path.write_text(json.dumps(envelope))
    with pytest.raises(CorruptedVault):
        Vault.open(path, MASTER)


def test_pbkdf2_iteration_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "v.json"
    _create_legacy_vault(path, monkeypatch)
    envelope = json.loads(path.read_text())
    envelope["iterations"] = 10**9
    path.write_text(json.dumps(envelope))
    with pytest.raises(CorruptedVault):
        Vault.open(path, MASTER)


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


# --- import_entries: several entries, all or nothing ----------------------

def test_import_entries_adds_all_and_saves(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.import_entries([Entry(label="a", password="1"), Entry(label="b", password="2")])

    reopened = Vault.open(path, MASTER)
    assert [(e.label, e.password) for e in reopened.list_all()] == [("a", "1"), ("b", "2")]


def test_import_entries_rejects_all_if_one_label_is_taken(tmp_path: Path):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="b", password="old"))
    with pytest.raises(DuplicateLabel):
        v.import_entries([Entry(label="a", password="1"), Entry(label="B", password="2")])
    assert [e.label for e in v.list_all()] == ["b"]


def test_import_entries_rolls_back_if_saving_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        v.import_entries([Entry(label="a", password="1")])
    monkeypatch.undo()

    assert v.list_all() == []                          # memory unchanged
    assert Vault.open(path, MASTER).list_all() == []   # file unchanged


# --- another program changed the file (GUI open + `pg` in a terminal) ------

def test_save_refuses_to_overwrite_a_vault_changed_elsewhere(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    gui = Vault.open(path, MASTER)          # stays open, like the GUI
    cli = Vault.open(path, MASTER)
    cli.add(Entry(label="from-cli", password="a"))
    cli.save()

    gui.add(Entry(label="from-gui", password="b"))
    with pytest.raises(VaultChanged):
        gui.save()

    # The other program's entry is still on disk.
    assert [e.label for e in Vault.open(path, MASTER).list_all()] == ["from-cli"]


def test_change_master_elsewhere_is_not_undone(tmp_path: Path):
    # The bug this guards against: the GUI re-encrypted the file with the
    # OLD key on its next save, so a rotated (maybe leaked) password
    # silently worked again.
    path = tmp_path / "v.json"
    Vault.create(path, "old")
    gui = Vault.open(path, "old")
    Vault.open(path, "old").change_master_password("new")

    gui.add(Entry(label="x", password="p"))
    with pytest.raises(VaultChanged):
        gui.save()

    Vault.open(path, "new")
    with pytest.raises(WrongMasterPassword):
        Vault.open(path, "old")


def test_reload_picks_up_changes_without_the_password(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    gui = Vault.open(path, MASTER)
    cli = Vault.open(path, MASTER)
    cli.add(Entry(label="from-cli", password="a"))
    cli.save()

    assert gui.reload() is True
    assert [e.label for e in gui.list_all()] == ["from-cli"]
    gui.add(Entry(label="from-gui", password="b"))
    gui.save()                              # in step again: allowed
    labels = [e.label for e in Vault.open(path, MASTER).list_all()]
    assert labels == ["from-cli", "from-gui"]


def test_reload_says_no_after_a_master_password_change(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, "old")
    gui = Vault.open(path, "old")
    gui.add(Entry(label="unsaved", password="p"))
    Vault.open(path, "old").change_master_password("new")

    assert gui.reload() is False            # needs the new password
    assert [e.label for e in gui.list_all()] == ["unsaved"]   # left alone


def test_reload_of_a_garbage_file_raises_corrupted(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(CorruptedVault):
        v.reload()


def test_save_refuses_if_the_file_was_deleted(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    path.unlink()
    with pytest.raises(VaultChanged):
        v.save()
    assert not path.exists()


def test_saving_twice_in_a_row_is_fine(tmp_path: Path):
    # Our own writes update the fingerprint: they don't count as "changed elsewhere".
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="a", password="1"))
    v.save()
    v.change_master_password("other")
    v.add(Entry(label="b", password="2"))
    v.save()
    assert len(Vault.open(path, "other").list_all()) == 2


def test_changes_saves_at_the_end_of_the_block(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    with v.changes():
        v.add(Entry(label="a", password="1"))
    assert [e.label for e in Vault.open(path, MASTER).list_all()] == ["a"]


def test_changes_rolls_back_when_the_save_is_refused(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.add(Entry(label="kept", password="1"))
    v.save()
    other = Vault.open(path, MASTER)
    other.add(Entry(label="other", password="2"))
    other.save()

    with pytest.raises(VaultChanged), v.changes():
        v.remove_at(0)
    assert [e.label for e in v.list_all()] == ["kept"]


def test_changes_rolls_back_edits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    v = Vault.create(tmp_path / "v.json", MASTER)
    v.add(Entry(label="a", password="old"))
    v.save()

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError), v.changes():
        v.update_at(0, password="new")
    monkeypatch.undo()
    assert v.list_all()[0].password == "old"


@pytest.mark.skipif(os.name != "posix", reason="file modes are a POSIX thing")
def test_vault_file_is_private_to_its_owner(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    assert path.stat().st_mode & 0o777 == 0o600


# --- Unicode normalization of the master password ---------------------------

# The same text, encoded two ways: "ñ" as one character, or as "n" plus a
# combining tilde. They look identical but are different strings.
COMPOSED = "contraseña café"
DECOMPOSED = "contraseña café"


def _vault_made_before_normalization(
    path: Path, password: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vault whose key came from `password` exactly as typed."""
    monkeypatch.setattr(storage, "normalize_master_password", lambda p: p)
    v = Vault.create(path, password)
    v.add(Entry(label="github", password="secret"))
    v.save()
    monkeypatch.undo()


def test_the_two_spellings_really_differ():
    assert COMPOSED != DECOMPOSED
    assert COMPOSED.encode("utf-8") != DECOMPOSED.encode("utf-8")


@pytest.mark.parametrize(("created_with", "opened_with"), [
    (COMPOSED, DECOMPOSED), (DECOMPOSED, COMPOSED),
])
def test_either_spelling_opens_the_vault(
    tmp_path: Path, created_with: str, opened_with: str,
):
    path = tmp_path / "v.json"
    Vault.create(path, created_with)
    v = Vault.open(path, opened_with)
    assert not v.needs_kdf_upgrade               # already keyed from the NFC form
    assert v.check_master_password(created_with)
    assert v.check_master_password(opened_with)


def test_change_master_password_normalizes_too(tmp_path: Path):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    v.change_master_password(DECOMPOSED)
    assert not Vault.open(path, COMPOSED).needs_kdf_upgrade


@pytest.mark.parametrize("created_with", [COMPOSED, DECOMPOSED])
def test_old_vault_opens_with_either_spelling_and_is_rekeyed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, created_with: str,
):
    path = tmp_path / "v.json"
    _vault_made_before_normalization(path, created_with, monkeypatch)
    other = DECOMPOSED if created_with == COMPOSED else COMPOSED

    v = Vault.open(path, other)
    assert v.list_all()[0].password == "secret"
    if created_with == DECOMPOSED:
        # Keyed from a non-NFC form: re-key it, like an older KDF.
        assert v.needs_normalization and v.needs_kdf_upgrade
        v.upgrade_kdf(other)
        assert not v.needs_normalization and not v.needs_kdf_upgrade
    else:
        assert not v.needs_kdf_upgrade           # NFC already: nothing to do

    reopened = Vault.open(path, created_with)
    assert not reopened.needs_kdf_upgrade
    assert reopened.list_all()[0].password == "secret"


def test_wrong_password_with_accents_is_still_wrong(tmp_path: Path):
    path = tmp_path / "v.json"
    Vault.create(path, COMPOSED)
    with pytest.raises(WrongMasterPassword):
        Vault.open(path, "contraseña cafe")
    with pytest.raises(WrongMasterPassword):
        Vault.open(path, "contrasena cafe")      # accents aren't optional


def test_ascii_password_is_derived_only_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    path = tmp_path / "v.json"
    Vault.create(path, MASTER)
    calls: list[str] = []
    real_derive = KdfParams.derive

    def counting_derive(self: KdfParams, password: str, salt: bytes) -> bytes:
        calls.append(password)
        return real_derive(self, password, salt)

    monkeypatch.setattr(KdfParams, "derive", counting_derive)
    with pytest.raises(WrongMasterPassword):
        Vault.open(path, "wrong")
    assert calls == ["wrong"]                    # no extra cost without accents


def test_failed_rekey_keeps_the_old_key_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    path = tmp_path / "v.json"
    _vault_made_before_normalization(path, DECOMPOSED, monkeypatch)
    v = Vault.open(path, DECOMPOSED)

    def boom(*_args, **_kwargs):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        v.upgrade_kdf(DECOMPOSED)
    monkeypatch.undo()
    assert v.needs_normalization                 # still the old key: retry next time
    v.add(Entry(label="b", password="x"))
    v.save()                                     # and saving with it still works
    assert len(Vault.open(path, COMPOSED).list_all()) == 2


# --- the lock around check-and-write ----------------------------------------------

def _two_programs(path: Path) -> tuple[Vault, Vault]:
    """The same vault opened twice, like the GUI and `pg` at the same time."""
    Vault.create(path, MASTER)
    return Vault.open(path, MASTER), Vault.open(path, MASTER)


def test_simultaneous_saves_are_taken_in_turn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    # Both programs check "unchanged?" and write. Slow writes make them
    # overlap: without the lock, both checks pass and one entry is lost.
    path = tmp_path / "v.json"
    gui_side, cli_side = _two_programs(path)
    real_write = storage.write_atomically

    def slow_write(target: Path, data: bytes) -> None:
        time.sleep(0.2)
        real_write(target, data)
    monkeypatch.setattr(storage, "write_atomically", slow_write)

    results: dict[str, str] = {}

    def save(name: str, vault: Vault) -> None:
        vault.add(Entry(label=name, password="x"))
        try:
            vault.save()
            results[name] = "saved"
        except VaultChanged:
            results[name] = "refused"

    threads = [threading.Thread(target=save, args=args)
               for args in (("from-gui", gui_side), ("from-cli", cli_side))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(results.values()) == ["refused", "saved"]
    saved = next(name for name, r in results.items() if r == "saved")
    assert [e.label for e in Vault.open(path, MASTER).list_all()] == [saved]


def test_a_held_lock_makes_save_wait_then_give_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    path = tmp_path / "v.json"
    v = Vault.create(path, MASTER)
    before = path.read_bytes()
    monkeypatch.setattr(storage, "LOCK_TIMEOUT_SECONDS", 0.2)
    with storage._vault_lock(path):              # "another program" is saving
        v.add(Entry(label="a", password="x"))
        with pytest.raises(TimeoutError, match="another program is saving"):
            v.save()
    assert path.read_bytes() == before


def test_the_lock_is_released_after_saves_and_failures(tmp_path: Path):
    path = tmp_path / "v.json"
    first, second = _two_programs(path)
    first.add(Entry(label="a", password="x"))
    first.save()
    second.add(Entry(label="b", password="x"))
    with pytest.raises(VaultChanged):            # raised while holding the lock
        second.save()
    first.add(Entry(label="c", password="x"))
    first.save()                                 # would time out if still held
    assert storage.lock_path(path).exists()      # left in place: harmless


def test_a_leftover_lock_file_doesnt_block(tmp_path: Path):
    # The OS releases locks when a program exits, even if it crashed; the
    # file itself doesn't mean "locked".
    path = tmp_path / "v.json"
    storage.lock_path(path).write_bytes(b"left by a crashed program")
    v = Vault.create(path, MASTER)
    v.add(Entry(label="a", password="x"))
    v.save()
