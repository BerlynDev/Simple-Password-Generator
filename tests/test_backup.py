"""
Tests for pwgen.backup: one automatic backup a day, pruning, what changing
the master password does to them, and copies made by hand.

The "day" is faked with the `on_day` fixture, so a test can move through
several days in a few milliseconds.
"""

from collections.abc import Callable
from datetime import date
from pathlib import Path

import pytest

from pwgen import backup, storage
from pwgen.storage import CorruptedVault, Entry, Vault, WrongMasterPassword

MASTER = "correct horse battery staple"


@pytest.fixture
def on_day(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    """Make date.today() (as pwgen.backup sees it) return the given day."""
    def set_day(iso: str) -> None:
        day = date.fromisoformat(iso)

        class FakeDate(date):
            @classmethod
            def today(cls) -> date:
                return day
        monkeypatch.setattr(backup, "date", FakeDate)
    return set_day


def _vault(path: Path, *labels: str) -> Vault:
    v = Vault.create(path, MASTER)
    for label in labels:
        with v.changes():
            v.add(Entry(label=label, password=f"pw-{label}"))
    return v


def _labels(path: Path, password: str = MASTER) -> list[str]:
    return [e.label for e in Vault.open(path, password).list_all()]


# --- automatic, one a day ------------------------------------------------------

def test_creating_a_vault_makes_no_backup(tmp_path: Path):
    path = tmp_path / "vault.json"
    Vault.create(path, MASTER)
    assert backup.list_backups(path) == []


def test_first_save_of_the_day_keeps_the_vault_as_it_was(
    tmp_path: Path, on_day: Callable[[str], None],
):
    path = tmp_path / "vault.json"
    on_day("2026-12-12")
    v = _vault(path, "github")                   # created, then saved once

    on_day("2026-12-13")
    with v.changes():
        v.add(Entry(label="bank", password="x"))
    with v.changes():
        v.add(Entry(label="mail", password="y"))  # second save that day

    (kept,) = [p for p in backup.list_backups(path) if "12-13" in p.name]
    assert kept.name == "vault-2026-12-13.json"
    assert _labels(kept) == ["github"]           # before the day's first change
    assert _labels(path) == ["github", "bank", "mail"]


def test_backups_are_named_after_the_vault(tmp_path: Path, on_day: Callable[[str], None]):
    path = tmp_path / "work.json"
    on_day("2026-12-13")
    _vault(path, "a")
    assert [p.name for p in backup.list_backups(path)] == ["work-2026-12-13.json"]
    assert backup.backups_dir(path) == tmp_path / "backups"


def test_only_the_newest_are_kept(
    tmp_path: Path, on_day: Callable[[str], None], monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(backup, "BACKUPS_TO_KEEP", 3)
    path = tmp_path / "vault.json"
    on_day("2026-12-01")
    v = Vault.create(path, MASTER)
    mine = backup.backups_dir(path) / "my notes.txt"   # not ours: left alone
    mine.parent.mkdir()
    mine.write_text("keep me")
    for day in range(1, 6):
        on_day(f"2026-12-{day:02}")
        with v.changes():
            v.add(Entry(label=f"day{day}", password="x"))

    assert [p.name for p in backup.list_backups(path)] == [
        "vault-2026-12-05.json", "vault-2026-12-04.json", "vault-2026-12-03.json",
    ]
    assert mine.read_text() == "keep me"


def test_zero_to_keep_turns_them_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(backup, "BACKUPS_TO_KEEP", 0)
    path = tmp_path / "vault.json"
    _vault(path, "a", "b")
    assert not backup.backups_dir(path).exists()


def test_a_backup_that_cant_be_written_stops_the_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on_day: Callable[[str], None],
):
    path = tmp_path / "vault.json"
    on_day("2026-12-12")
    v = _vault(path, "github")
    before = path.read_bytes()

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")
    monkeypatch.setattr(backup, "daily_backup", boom)
    with pytest.raises(OSError), v.changes():
        v.add(Entry(label="bank", password="x"))
    assert path.read_bytes() == before          # nothing half-done
    assert v.list_all()[-1].label == "github"   # and memory rolled back


def test_upgrading_the_kdf_keeps_the_backups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on_day: Callable[[str], None],
):
    # Same password, so the backups are still yours to open.
    path = tmp_path / "vault.json"
    on_day("2026-12-12")
    old_kdf = storage.KdfParams(storage.PBKDF2_SHA256, 1_000)
    monkeypatch.setattr(storage, "KDF_FOR_NEW_VAULTS", old_kdf)
    v = _vault(path, "github")
    monkeypatch.undo()

    on_day("2026-12-13")
    v.add(Entry(label="bank", password="x"))
    v.save()
    v = Vault.open(path, MASTER)
    v.upgrade_kdf(MASTER)
    assert len(backup.list_backups(path)) == 2


# --- changing the master password -----------------------------------------------

def test_changing_the_master_replaces_the_backups(
    tmp_path: Path, on_day: Callable[[str], None],
):
    path = tmp_path / "vault.json"
    on_day("2026-12-10")
    v = _vault(path, "a", "b")
    on_day("2026-12-11")
    with v.changes():
        v.add(Entry(label="c", password="x"))
    assert len(backup.list_backups(path)) == 2     # both open with the old master

    on_day("2026-12-12")
    assert v.change_master_password("new master") == []

    (only,) = backup.list_backups(path)
    assert only.name == "vault-2026-12-12.json"
    assert _labels(only, "new master") == _labels(path, "new master")
    with pytest.raises(WrongMasterPassword):
        Vault.open(only, MASTER)                 # the old password opens no copy


def test_backups_that_cant_be_deleted_are_reported(
    tmp_path: Path, on_day: Callable[[str], None], monkeypatch: pytest.MonkeyPatch,
):
    path = tmp_path / "vault.json"
    on_day("2026-12-10")
    v = _vault(path, "a")
    on_day("2026-12-11")
    with v.changes():
        v.add(Entry(label="b", password="x"))
    stuck = backup.list_backups(path)[0]

    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self == stuck:
            raise PermissionError("in use")
        real_unlink(self, missing_ok=missing_ok)
    monkeypatch.setattr(Path, "unlink", unlink)

    on_day("2026-12-12")
    assert v.change_master_password("new master") == [stuck]
    assert _labels(path, "new master") == ["a", "b"]    # the change itself worked


# --- by hand: pg backup / Back up to... -----------------------------------------

def test_copy_to_a_folder_names_it_by_date(tmp_path: Path):
    path = tmp_path / "vault.json"
    _vault(path, "github")
    usb = tmp_path / "usb"
    usb.mkdir()
    copy = backup.copy_to(path, usb, today=date(2026, 12, 13))
    assert copy == usb / "vault-backup-2026-12-13.json"
    assert copy.read_bytes() == path.read_bytes()
    assert _labels(copy) == ["github"]


def test_copy_to_a_file_refuses_to_overwrite_unless_asked(tmp_path: Path):
    path = tmp_path / "vault.json"
    _vault(path, "github")
    target = tmp_path / "copy.json"
    target.write_text("something else")
    with pytest.raises(FileExistsError):
        backup.copy_to(path, target)
    assert target.read_text() == "something else"
    backup.copy_to(path, target, overwrite=True)
    assert target.read_bytes() == path.read_bytes()


def test_copy_onto_the_vault_itself_is_refused(tmp_path: Path):
    path = tmp_path / "vault.json"
    _vault(path, "github")
    with pytest.raises(FileExistsError):
        backup.copy_to(path, path, overwrite=True)


def test_a_damaged_vault_is_not_copied_over_a_good_backup(tmp_path: Path):
    path = tmp_path / "vault.json"
    path.write_text("not a vault")
    good = tmp_path / "good-backup.json"
    good.write_text("the good one")
    with pytest.raises(CorruptedVault):
        backup.copy_to(path, good, overwrite=True)
    assert good.read_text() == "the good one"
