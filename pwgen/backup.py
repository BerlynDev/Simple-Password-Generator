"""
Backups of the vault file.

Two kinds:

- Automatic, one a day: the first time the vault is saved on a given day,
  the file as it was BEFORE that save is copied to a `backups` folder next
  to the vault (vault-2026-12-13.json). Only the newest BACKUPS_TO_KEEP are
  kept. So after a bad edit, a deleted entry or a damaged file, you can go
  back to how the vault was at the start of any of the last days you used it.

- By hand (`pg backup <folder>`, or Vault > Back up to... in the GUI): a
  copy anywhere you like, ideally another disk or a USB stick. The
  automatic ones live on the same disk as the vault, so they don't help if
  that disk fails.

Every backup is the encrypted vault file itself, byte for byte: it opens
with the master password the vault had when the copy was made. That's
why changing the master password deletes the automatic backups (see
Vault.change_master_password): otherwise the old password, perhaps the
one that leaked, would still open a copy of everything.
"""

import re
from datetime import date
from pathlib import Path

# Imported as a module (not `from ... import`) because storage imports
# this module too: names are looked up when the functions run, by which
# time both modules are fully loaded.
from pwgen import storage

# How many automatic backups to keep: one per day the vault was changed.
BACKUPS_TO_KEEP = 10

BACKUPS_FOLDER = "backups"


def backups_dir(vault_path: Path) -> Path:
    """Where the automatic backups of `vault_path` go."""
    return vault_path.parent / BACKUPS_FOLDER


def backup_name(vault_path: Path, day: date) -> str:
    """vault.json on 2026-12-13 -> vault-2026-12-13.json"""
    return f"{vault_path.stem}-{day.isoformat()}{vault_path.suffix}"


def list_backups(vault_path: Path) -> list[Path]:
    """The automatic backups of `vault_path`, newest first."""
    folder = backups_dir(vault_path)
    if not folder.is_dir():
        return []
    # Only files we named: vault-YYYY-MM-DD.json. Anything else the user
    # put in the folder is never listed, pruned or deleted.
    pattern = re.compile(
        re.escape(vault_path.stem) + r"-\d{4}-\d{2}-\d{2}" + re.escape(vault_path.suffix)
    )
    found = [p for p in folder.iterdir() if p.is_file() and pattern.fullmatch(p.name)]
    # The date in the name sorts the same as the date itself.
    return sorted(found, key=lambda p: p.name, reverse=True)


def daily_backup(vault_path: Path, current: bytes, today: date | None = None) -> Path | None:
    """
    Keep `current` (the vault file's bytes before a save) as today's
    backup, unless today already has one. Then drop the oldest backups
    beyond BACKUPS_TO_KEEP.

    Called by Vault.save(). Returns the backup written, or None.

    Raises:
        OSError: the backup couldn't be written. save() lets this stop the
            save: a vault you can't back up is also likely one you can't
            write, and failing loudly beats silently having no backups.
    """
    if BACKUPS_TO_KEEP <= 0:
        return None
    target = backups_dir(vault_path) / backup_name(vault_path, today or date.today())
    if target.exists():
        return None                       # today's "before" is already kept
    target.parent.mkdir(exist_ok=True)
    storage.write_atomically(target, current)
    for old in list_backups(vault_path)[BACKUPS_TO_KEEP:]:
        old.unlink(missing_ok=True)
    return target


def write_backup(vault_path: Path, data: bytes, today: date | None = None) -> Path:
    """
    Write `data` as today's automatic backup, replacing one from earlier
    today. Used right after the master password changes, so the vault
    still has a backup (one that opens with the NEW password).
    """
    target = backups_dir(vault_path) / backup_name(vault_path, today or date.today())
    target.parent.mkdir(exist_ok=True)
    storage.write_atomically(target, data)
    return target


def remove_all(vault_path: Path) -> list[Path]:
    """
    Delete every automatic backup of `vault_path`.

    Returns the ones that couldn't be deleted (normally none), so the
    caller can tell the user: those still open with the old password.
    """
    left: list[Path] = []
    for path in list_backups(vault_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            left.append(path)
    return left


def copy_to(vault_path: Path, destination: Path, *, overwrite: bool = False,
            today: date | None = None) -> Path:
    """
    Copy the vault file to `destination`: a folder (the copy is named
    vault-backup-YYYY-MM-DD.json) or a file path.

    The file is checked to be a readable vault first, so a damaged vault
    isn't copied over a good backup. No master password is needed: the
    copy is the encrypted file.

    Raises:
        storage.CorruptedVault: the vault file isn't readable or valid.
        FileExistsError: the destination exists and `overwrite` is False.
        OSError: the copy couldn't be written.
    """
    raw, *_ = storage._read_envelope(vault_path)
    if destination.is_dir():
        day = (today or date.today()).isoformat()
        destination = destination / f"{vault_path.stem}-backup-{day}{vault_path.suffix}"
    if destination.resolve() == vault_path.resolve():
        raise FileExistsError(f"{destination} is the vault itself")
    if destination.exists() and not overwrite:
        raise FileExistsError(f"{destination} already exists")
    storage.write_atomically(destination, raw)
    return destination
