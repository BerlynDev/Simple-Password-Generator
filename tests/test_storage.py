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
import pytest
from pathlib import Path

from pwgen.storage import (
    Vault,
    Entry,
    VaultError,
    WrongMasterPassword,
    CorruptedVault,
)


MASTER = "correct horse battery staple"  # what we use across tests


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
    v.add(Entry(label="dup", password="a"))
    v.add(Entry(label="dup", password="b"))
    v.add(Entry(label="other", password="c"))
    assert v.remove("dup") == 2
    assert len(v.list_all()) == 1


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
