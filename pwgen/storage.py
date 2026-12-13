"""
Encrypted vault.

File format on disk (JSON), for vaults created now:
    {
      "version": 1,
      "kdf": "argon2id",
      "iterations": 3,
      "memory_kib": 65536,
      "lanes": 4,
      "salt": "<base64>",
      "ciphertext": "<base64 Fernet token>"
    }

Older vaults use "kdf": "pbkdf2-sha256" with only "iterations" (600000).
They still open, and are upgraded to Argon2id the next time they're
unlocked (see Vault.needs_kdf_upgrade / upgrade_kdf).

The `ciphertext` decrypts to a JSON blob:
    {"entries": [{"label": "...", "username": "...", ...}, ...]}

Master password is never stored. If lost, the vault is unrecoverable —
that is the correct behavior, not a bug. It's normalized to Unicode NFC
before use, so an accented letter unlocks the vault however the keyboard
or system encoded it (see normalize_master_password).

Several programs may have the same vault open (the GUI, and `pg` in a
terminal). Each one remembers a fingerprint of the file as it read or
wrote it, and save() refuses to overwrite a file someone else has changed
since (VaultChanged). See Vault.save.

The first save of each day also keeps a copy of the file as it was before
it, in a `backups` folder next to the vault (see pwgen.backup).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from pwgen import backup

# --- constants ------------------------------------------------------------

VAULT_VERSION = 1                  # bump if the on-disk format changes
KDF_KEY_LENGTH = 32                # 256 bits — what Fernet expects (after b64)
SALT_LENGTH = 16                   # 128 bits of salt — collisions are impossible

ARGON2ID = "argon2id"
PBKDF2_SHA256 = "pbkdf2-sha256"


# --- exceptions -----------------------------------------------------------
# Custom exceptions let callers handle "wrong password" differently from
# "file is corrupted" without parsing strings.

class VaultError(Exception):
    """Base class for all vault problems."""


class WrongMasterPassword(VaultError):
    """The master password didn't decrypt the vault. Could also be a corrupted file."""


class CorruptedVault(VaultError):
    """The vault file isn't structured the way we expect."""


class VaultChanged(VaultError):
    """
    The vault file was changed by another program since we read it, so
    saving would overwrite (and lose) that program's changes.

    Nothing was written. Reload the vault (Vault.reload, or unlock it
    again) and redo the change.
    """

    def __init__(self) -> None:
        super().__init__(
            "the vault file was changed by another program since it was opened; "
            "nothing was saved"
        )


class NothingToChange(ValueError):
    """update_at() was called with values identical to the current ones."""


class DuplicateLabel(VaultError):
    """Another entry already uses this label (compared case-insensitively)."""

    def __init__(self, label: str):
        super().__init__(f"an entry labelled '{label}' already exists")
        self.label = label


def label_key(label: str) -> str:
    """
    What two labels are compared by: surrounding spaces ignored, case ignored.

    "GitHub", "github" and " github " are the same label. Allowing them as
    three entries would bring back the ambiguity unique labels exist to
    remove — `get github` would show all three.

    casefold() is lower() done properly for every language (e.g. German
    "ß" casefolds to "ss"), so it's the right tool for case-insensitive
    comparison.
    """
    return label.strip().casefold()


# --- data model -----------------------------------------------------------

def _now_iso() -> str:
    """Current time as ISO-8601 UTC, e.g. "2026-05-07T14:23:11.123456+00:00"."""
    return datetime.now(UTC).isoformat()


@dataclass
class Entry:
    """
    One stored credential. `password` is plaintext IN MEMORY only;
    it never touches disk except inside the encrypted blob.

    Why a dataclass: free __init__, __repr__, __eq__, plus dict conversion.
    """
    label: str                            # e.g. "github", "gmail-personal"
    password: str
    username: str = ""
    notes: str = ""
    created_at: str = field(              # ISO-8601 UTC, e.g. "2026-05-07T14:23:11+00:00"
        default_factory=_now_iso
    )
    # ISO-8601 UTC of the last edit, "" if never edited. Has a default so
    # vaults written before this field existed still load: Entry(**row)
    # just fills it in.
    updated_at: str = ""

    @property
    def length(self) -> int:
        """Derived, not stored — length is always knowable from the password."""
        return len(self.password)


# --- key derivation -------------------------------------------------------
#
# A KDF (key derivation function) turns the master password into the
# encryption key. It's deliberately expensive, so that someone who steals
# the vault file can only try a few guesses per second per core.
#
# PBKDF2 is expensive in CPU time only — and GPUs have thousands of cores,
# so they test guesses massively in parallel. Argon2id (winner of the
# Password Hashing Competition, RFC 9106) is also expensive in MEMORY:
# every guess needs 64 MiB, which GPUs can't provide to thousands of
# guesses at once. That's why new vaults use Argon2id.

@dataclass(frozen=True)
class KdfParams:
    """
    Which KDF a vault uses, with its cost settings. Stored in the envelope,
    so each vault remembers exactly how its key was derived.
    """
    name: str                  # ARGON2ID or PBKDF2_SHA256
    iterations: int            # Argon2id passes over memory, or PBKDF2 rounds
    memory_kib: int = 0        # Argon2id only: memory per guess, in KiB
    lanes: int = 0             # Argon2id only: parallel lanes

    def derive(self, password: str, salt: bytes) -> bytes:
        """
        Turn a (low-entropy) password into a (high-entropy) Fernet key.

        Fernet wants a 32-byte key, URL-safe-base64-encoded; the KDF gives
        us 32 raw bytes, which we base64-encode for Fernet's API.
        """
        secret = password.encode("utf-8")
        if self.name == ARGON2ID:
            raw = Argon2id(
                salt=salt,
                length=KDF_KEY_LENGTH,
                iterations=self.iterations,
                lanes=self.lanes,
                memory_cost=self.memory_kib,
            ).derive(secret)
        else:
            raw = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=KDF_KEY_LENGTH,
                salt=salt,
                iterations=self.iterations,
            ).derive(secret)
        return base64.urlsafe_b64encode(raw)

    def to_envelope(self) -> dict[str, object]:
        if self.name == ARGON2ID:
            return {
                "kdf": self.name,
                "iterations": self.iterations,
                "memory_kib": self.memory_kib,
                "lanes": self.lanes,
            }
        return {"kdf": self.name, "iterations": self.iterations}

    @classmethod
    def from_envelope(cls, envelope: dict[str, Any]) -> "KdfParams":
        """
        Read and VALIDATE the KDF settings of a vault file.

        The bounds matter: the file is untrusted input. Without an upper
        limit, a tampered file asking for 1 TiB of memory would crash the
        app before the password is even checked.

        Raises:
            CorruptedVault: unknown KDF or settings out of range.
            KeyError / TypeError / ValueError: missing or non-numeric fields
                (Vault.open turns these into CorruptedVault too).
        """
        name = envelope["kdf"]
        iterations = int(envelope["iterations"])
        if name == PBKDF2_SHA256:
            if not 1 <= iterations <= 10_000_000:
                raise CorruptedVault(f"PBKDF2 iterations out of range: {iterations}")
            return cls(PBKDF2_SHA256, iterations)
        if name == ARGON2ID:
            memory_kib = int(envelope["memory_kib"])
            lanes = int(envelope["lanes"])
            if not 1 <= iterations <= 100:
                raise CorruptedVault(f"Argon2id iterations out of range: {iterations}")
            if not 1 <= lanes <= 64:
                raise CorruptedVault(f"Argon2id lanes out of range: {lanes}")
            # Argon2 needs at least 8 KiB per lane; 4 GiB is our sanity cap.
            if not 8 * lanes <= memory_kib <= 4 * 1024 * 1024:
                raise CorruptedVault(f"Argon2id memory out of range: {memory_kib} KiB")
            return cls(ARGON2ID, iterations, memory_kib, lanes)
        raise CorruptedVault(f"unsupported KDF: {name}")


# RFC 9106's second recommended option: 64 MiB, 3 passes, 4 lanes. The
# same defaults Bitwarden uses. About 70 ms on a modern PC — enough to
# make guessing expensive, short enough that unlocking feels instant.
ARGON2ID_DEFAULTS = KdfParams(ARGON2ID, iterations=3, memory_kib=64 * 1024, lanes=4)

# What vaults created or re-keyed NOW use. A variable (not hard-coded at
# each call site) so tests can swap in cheap settings to run fast.
KDF_FOR_NEW_VAULTS = ARGON2ID_DEFAULTS


# --- master password normalization ---------------------------------------
#
# The same text can be stored as different code points. "ñ" is either
# one character (U+00F1) or "n" plus a combining tilde (U+006E U+0303);
# both look identical, but they encode to different bytes, so they would
# derive different keys. Which one you get depends on the keyboard, the
# operating system, or where the password was pasted from: a vault
# created on one machine could refuse its correct password on another.
#
# NFC ("composed") turns every such sequence into its one standard form.
# It only merges strings that are the same text; it never changes what
# you see. (NFKC, which NIST also allows, goes further: it turns "²" into
# "2" and full-width letters into plain ones. That merges passwords that
# look different, so we don't use it. NFC is also what RFC 8265, the
# standard for passwords in internet protocols, uses.)

def normalize_master_password(password: str) -> str:
    """The NFC form of `password`: what new keys are derived from."""
    return unicodedata.normalize("NFC", password)


def _master_password_forms(password: str) -> list[str]:
    """
    Every form of `password` to try when unlocking, the NFC one first.

    Vaults made before normalization was added derived their key from
    the password exactly as typed, which may have been composed or
    decomposed. So we also try it as typed and fully decomposed (NFD).
    For plain ASCII all three are the same, and we derive only once.
    """
    forms = [normalize_master_password(password), password,
             unicodedata.normalize("NFD", password)]
    return list(dict.fromkeys(forms))       # drop duplicates, keep order


# --- vault ---------------------------------------------------------------

class Vault:
    """
    An in-memory representation of the decrypted vault, backed by a file.

    Lifecycle:
        v = Vault.create(path, master_password)   # new empty vault
        v = Vault.open(path, master_password)     # load existing
        v.add(entry); v.save()                    # mutate + persist
    """

    def __init__(
        self,
        path: Path,
        key: bytes,
        salt: bytes,
        kdf: KdfParams,
        entries: list[Entry],
    ):
        # Don't call this directly. Use `create` or `open`.
        self._path = path
        self._key = key                  # cached so save() doesn't re-derive (slow)
        self._salt = salt
        # The KDF settings the cached key was derived with. save() must
        # write THESE, not KDF_FOR_NEW_VAULTS — otherwise a vault created
        # with other settings would be re-labelled on save and become
        # impossible to open.
        self._kdf = kdf
        self._entries = entries
        # SHA-256 of the file as we last read or wrote it; None = "there
        # should be no file yet" (a vault being created). save() compares
        # it with the file on disk to notice changes made by others.
        self._fingerprint: bytes | None = None
        # True when the key came from a non-NFC form of the master password
        # (a vault made before normalization). It then needs re-keying with
        # the NFC form, like an older KDF does: see needs_kdf_upgrade.
        self._unnormalized_key = False

    # --- factory methods ---

    @classmethod
    def create(cls, path: Path, master_password: str) -> "Vault":
        """Create a new empty vault at `path`. Refuses to overwrite an existing file."""
        if path.exists():
            raise VaultError(f"vault file already exists at {path}")

        salt = secrets.token_bytes(SALT_LENGTH)
        kdf = KDF_FOR_NEW_VAULTS
        key = kdf.derive(normalize_master_password(master_password), salt)
        vault = cls(path=path, key=key, salt=salt, kdf=kdf, entries=[])
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master_password: str) -> "Vault":
        """
        Load and decrypt an existing vault.

        Tries the NFC form of the password first, then the forms an older
        vault may have used (see _master_password_forms). A wrong password
        with accents therefore costs up to three key derivations; one
        with only ASCII still costs one.

        Raises:
            WrongMasterPassword: no form of the password decrypts it.
            CorruptedVault: the file isn't a valid vault.
        """
        raw, kdf, salt, ciphertext = _read_envelope(path)
        forms = _master_password_forms(master_password)
        for tried, form in enumerate(forms, start=1):
            key = kdf.derive(form, salt)
            try:
                entries = _decrypt_entries(key, ciphertext)
            except WrongMasterPassword:
                if tried == len(forms):
                    raise
                continue
            vault = cls(path=path, key=key, salt=salt, kdf=kdf, entries=entries)
            vault._fingerprint = hashlib.sha256(raw).digest()
            vault._unnormalized_key = tried > 1
            return vault
        raise AssertionError("unreachable: forms is never empty")

    def reload(self) -> bool:
        """
        Read the vault file again, e.g. after save() raised VaultChanged.

        Works without the master password as long as the file is still
        encrypted with the key we hold (same salt and KDF settings), which
        is the case when another program only added, edited or removed
        entries. Unsaved changes in memory are dropped.

        Returns:
            True if the entries were reloaded. False if the file now has
            another key (the master password was changed elsewhere): the
            vault must be opened again with the new password.

        Raises:
            CorruptedVault: the file can't be read or isn't a vault.
        """
        raw, kdf, salt, ciphertext = _read_envelope(self._path)
        if kdf != self._kdf or not hmac.compare_digest(salt, self._salt):
            return False
        try:
            entries = _decrypt_entries(self._key, ciphertext)
        except WrongMasterPassword:
            return False
        self._entries = entries
        self._fingerprint = hashlib.sha256(raw).digest()
        return True

    # --- mutation ---

    def has_label(self, label: str) -> bool:
        """True if some entry already uses `label` (case-insensitive)."""
        key = label_key(label)
        return any(label_key(e.label) == key for e in self._entries)

    def add(self, entry: Entry) -> None:
        """
        Append a new entry. Doesn't write to disk until save() is called.

        The label is stripped of surrounding spaces and must be unique.

        Raises:
            ValueError: if the label is empty.
            DuplicateLabel: if another entry already uses the label.
        """
        label = entry.label.strip()
        if not label:
            raise ValueError("label cannot be empty")
        if self.has_label(label):
            raise DuplicateLabel(label)
        self._entries.append(replace(entry, label=label))

    def import_entries(self, entries: list[Entry]) -> None:
        """
        Add several entries and save, all or nothing.

        If any entry is rejected (empty or duplicate label) or saving fails,
        the vault is left exactly as it was, in memory and on disk. A half
        import would be confusing to clean up: which ones made it in?

        Raises:
            ValueError / DuplicateLabel: as add(), for the first bad entry.
            OSError: if the vault can't be written.
        """
        with self.changes():
            for entry in entries:
                self.add(entry)

    @contextmanager
    def changes(self) -> Iterator[None]:
        """
        Make some changes and save them, all or nothing:

            with vault.changes():
                vault.remove_at(3)

        Saves when the block ends. If the block raises, or saving fails
        (disk full, VaultChanged), the entries in memory go back to what
        they were, so memory never disagrees with the file on disk.

        A shallow copy is enough to undo: the methods replace Entry
        objects (update_at uses dataclasses.replace) instead of mutating
        them.
        """
        before = list(self._entries)
        try:
            yield
            self.save()
        except BaseException:
            self._entries = before
            raise

    def indexes_of(self, label: str) -> list[int]:
        """
        Positions of the entries using `label` (case-insensitive, whole label).

        New vaults have at most one match. Vaults created before labels
        were unique may still contain duplicates, so this returns a list.
        """
        key = label_key(label)
        return [i for i, e in enumerate(self._entries) if label_key(e.label) == key]

    def remove(self, label: str) -> int:
        """
        Remove the entries using `label` (case-insensitive, whole label).
        Returns how many were removed: 0 or 1, or more for legacy duplicates.
        """
        key = label_key(label)
        before = len(self._entries)
        self._entries = [e for e in self._entries if label_key(e.label) != key]
        return before - len(self._entries)

    def remove_at(self, index: int) -> Entry:
        """
        Remove exactly one entry by its position in list_all().

        Use this when the user picked a specific row (e.g. in the GUI):
        labels aren't unique, so removing by label could delete more
        entries than the one selected.

        Raises:
            IndexError: if `index` is out of range.
        """
        if not 0 <= index < len(self._entries):
            raise IndexError(f"no entry at index {index}")
        return self._entries.pop(index)

    def update_at(
        self,
        index: int,
        *,
        label: str | None = None,
        username: str | None = None,
        password: str | None = None,
        notes: str | None = None,
    ) -> Entry:
        """
        Change some fields of the entry at `index` (its position in list_all()).

        Only the fields you pass are changed; `None` means "leave as is".
        (We can't use "" for that, because "" is a valid new value — e.g.
        clearing the notes.) `created_at` is kept and `updated_at` is set.

        Like add(), this doesn't write to disk until save() is called.

        Raises:
            IndexError: if `index` is out of range.
            ValueError: if the new label or password is empty.
            NothingToChange: if every given value equals the current one.
            DuplicateLabel: if the new label is used by another entry.
        """
        if not 0 <= index < len(self._entries):
            raise IndexError(f"no entry at index {index}")
        entry = self._entries[index]

        if label is not None:
            label = label.strip()
            if not label:
                raise ValueError("label cannot be empty")
            # Clash only with OTHER entries: renaming "github" to "GitHub"
            # (same entry, different case) must stay allowed.
            key = label_key(label)
            if any(
                label_key(e.label) == key
                for i, e in enumerate(self._entries) if i != index
            ):
                raise DuplicateLabel(label)
        if password is not None and not password:
            raise ValueError("password cannot be empty")

        changes = {
            name: value
            for name, value in (
                ("label", label),
                ("username", username),
                ("password", password),
                ("notes", notes),
            )
            if value is not None and value != getattr(entry, name)
        }
        if not changes:
            raise NothingToChange("nothing to change")

        # dataclasses.replace() builds a NEW Entry instead of mutating the old
        # one. Any caller still holding the old object (e.g. a GUI dialog)
        # sees a consistent before-snapshot rather than a half-updated one.
        updated = replace(entry, **changes, updated_at=_now_iso())
        self._entries[index] = updated
        return updated

    def find(self, label_substring: str) -> list[Entry]:
        """Case-insensitive substring search on label."""
        needle = label_substring.lower()
        return [e for e in self._entries if needle in e.label.lower()]

    def list_all(self) -> list[Entry]:
        # Return a copy so callers can't mutate our internal list.
        return list(self._entries)

    # --- master password ---

    @property
    def kdf(self) -> KdfParams:
        """The KDF settings this vault's key was derived with."""
        return self._kdf

    @property
    def needs_kdf_upgrade(self) -> bool:
        """
        True if the vault should be re-encrypted with upgrade_kdf(): it
        uses older/weaker settings than new vaults do, or its key came
        from a master password that wasn't normalized.
        """
        return self._kdf != KDF_FOR_NEW_VAULTS or self._unnormalized_key

    @property
    def needs_normalization(self) -> bool:
        """True if the key came from a non-NFC form of the master password."""
        return self._unnormalized_key

    def check_master_password(self, candidate: str) -> bool:
        """
        True if `candidate` is the master password this vault is unlocked with.

        Re-derives the key (deliberately slow) and compares. compare_digest()
        takes the same time whether the first or the last byte differs, so
        the comparison itself leaks nothing through timing.
        """
        return any(
            hmac.compare_digest(self._kdf.derive(form, self._salt), self._key)
            for form in _master_password_forms(candidate)
        )

    def upgrade_kdf(self, master_password: str) -> None:
        """
        Re-encrypt with the current KDF settings (e.g. PBKDF2 -> Argon2id),
        and from the NFC form of the master password, keeping the same
        password. Call right after open(), which is
        the only moment we have the password.

        Raises:
            ValueError: if `master_password` isn't this vault's password
                (guards against re-keying under a typo).
            OSError: if saving fails (the old state is kept).
        """
        if not self.check_master_password(master_password):
            raise ValueError("wrong master password")
        self._rekey(master_password)

    def change_master_password(self, new_master_password: str) -> list[Path]:
        """
        Re-encrypt the vault under a new master password, and save it.

        Uses a FRESH salt (never reuse a salt with a new password) and the
        current KDF_FOR_NEW_VAULTS, so changing the password also upgrades
        vaults created with older settings.

        All or nothing: if saving fails, the vault keeps its old key in
        memory and the old file stays on disk, so the old password keeps
        working and nothing is half-changed.

        The automatic backups are deleted afterwards and replaced by one
        copy of the re-encrypted vault: they would still open with the OLD
        password, defeating the point if that password was compromised.
        Backups made by hand elsewhere (`pg backup`) can't be reached, so
        the CLI and GUI remind the user about them.

        Returns:
            The automatic backups that couldn't be deleted (normally none).
            They still open with the old password: tell the user.

        Raises:
            ValueError: if the new password is empty.
            OSError: if the vault can't be written (old state is kept).
        """
        if not new_master_password:
            raise ValueError("master password cannot be empty")
        self._rekey(new_master_password)
        # From here the change is done and saved; what follows is cleanup,
        # and a failure in it must not look like the change failed.
        left = backup.remove_all(self._path)
        try:
            backup.write_backup(self._path, self._path.read_bytes())
        except OSError:
            pass                    # no backup until the next day's first save
        return left

    def _rekey(self, password: str) -> None:
        """
        Derive a new key from `password` (its NFC form) with a fresh salt
        and the current KDF settings, then save. All or nothing: on failure the old key,
        salt and settings are restored in memory (and the old file is
        untouched, see save()).
        """
        old_state = (self._key, self._salt, self._kdf, self._unnormalized_key)

        self._salt = secrets.token_bytes(SALT_LENGTH)
        self._kdf = KDF_FOR_NEW_VAULTS
        self._key = self._kdf.derive(normalize_master_password(password), self._salt)
        self._unnormalized_key = False
        try:
            self.save()
        except BaseException:
            self._key, self._salt, self._kdf, self._unnormalized_key = old_state
            raise

    # --- persistence ---

    def save(self) -> None:
        """
        Encrypt the current entries and write to disk atomically.

        Atomic write: write to a temp file, then rename. If the program
        crashes mid-write, the original vault is still intact. A naive
        `path.write_text(...)` would leave a half-written file on crash.

        Refuses to overwrite the file if another program changed it since
        we read it (e.g. `pg add` in a terminal while the GUI is open).
        Without this check, our save would silently drop their entry, or
        even put back an old master password after `pg change-master`.

        The check and the write happen while holding an OS lock on a
        `<vault>.lock` file next to the vault (see _vault_lock), so no
        other program can write between them: two saves at the same moment
        are taken in turn, and the second one sees the first one's change.

        The first save of each day first copies the file as it was to the
        backups folder (pwgen.backup.daily_backup).

        Raises:
            VaultChanged: the file changed on disk; nothing was written.
            TimeoutError: another program held the lock for too long.
            OSError: the file (or today's backup) couldn't be written.
        """
        # Encrypt first, outside the lock: it doesn't depend on the file,
        # and the lock should be held for as short a time as possible.
        plaintext = json.dumps(
            {"entries": [asdict(e) for e in self._entries]},
            ensure_ascii=False,
        ).encode("utf-8")

        ciphertext = Fernet(self._key).encrypt(plaintext)

        envelope = {
            "version": VAULT_VERSION,
            **self._kdf.to_envelope(),
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "ciphertext": ciphertext.decode("ascii"),
        }

        data = json.dumps(envelope, indent=2).encode("utf-8")

        with _vault_lock(self._path):
            current = _read_if_exists(self._path)
            found = None if current is None else hashlib.sha256(current).digest()
            if found != self._fingerprint:
                raise VaultChanged()
            if current is not None:
                # The first save of the day keeps the file as it was before it.
                backup.daily_backup(self._path, current)
            write_atomically(self._path, data)
        self._fingerprint = hashlib.sha256(data).digest()


# --- reading the file -------------------------------------------------------

def _read_if_exists(path: Path) -> bytes | None:
    """The file's bytes, or None if there's no file."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _read_envelope(path: Path) -> tuple[bytes, KdfParams, bytes, bytes]:
    """
    Read and validate a vault file's envelope (everything but the
    decryption). Returns (raw file bytes, KDF settings, salt, ciphertext).

    Raises:
        CorruptedVault: the file can't be read, or isn't a vault.
    """
    try:
        raw = path.read_bytes()
        envelope = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise CorruptedVault(f"cannot read vault file: {e}") from e

    # Validate envelope structure. If any field is missing, the file
    # was tampered with or written by a different version.
    try:
        if envelope["version"] != VAULT_VERSION:
            raise CorruptedVault(f"unsupported vault version: {envelope['version']}")
        kdf = KdfParams.from_envelope(envelope)
        salt = base64.b64decode(envelope["salt"])
        ciphertext = envelope["ciphertext"].encode("ascii")
    except (KeyError, TypeError, ValueError) as e:
        raise CorruptedVault(f"malformed vault envelope: {e}") from e
    return raw, kdf, salt, ciphertext


def _decrypt_entries(key: bytes, ciphertext: bytes) -> list[Entry]:
    """
    Decrypt the ciphertext and build the entries.

    Raises:
        WrongMasterPassword: the key doesn't decrypt it.
        CorruptedVault: it decrypts, but not to the expected JSON.
    """
    try:
        plaintext = Fernet(key).decrypt(ciphertext)
    except InvalidToken as e:
        # Fernet returns InvalidToken for both wrong-key AND tampered-ciphertext.
        # We can't distinguish the two — that's by design (revealing which one
        # would leak information to an attacker).
        raise WrongMasterPassword("wrong master password or corrupted vault") from e

    try:
        data = json.loads(plaintext)
        return [Entry(**row) for row in data["entries"]]
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise CorruptedVault(f"decrypted blob is malformed: {e}") from e


# --- writing the file -------------------------------------------------------

# How long save() waits for another program's save to finish. A save holds
# the lock for milliseconds, so this is only reached if something is stuck.
LOCK_TIMEOUT_SECONDS = 10.0
_LOCK_RETRY_SECONDS = 0.05


def lock_path(vault_path: Path) -> Path:
    """The file save() locks: vault.json -> vault.json.lock, next to it."""
    return vault_path.with_name(vault_path.name + ".lock")


@contextmanager
def _vault_lock(vault_path: Path) -> Iterator[None]:
    """
    Hold an exclusive OS lock while checking and writing the vault, so two
    programs (the GUI and `pg`) can't both pass the "unchanged?" check
    and then overwrite each other.

    The lock is on a separate, empty `.lock` file, not on the vault: on
    Windows a file that's open can't be replaced by os.replace(), which
    the atomic write needs. The OS releases the lock when the program
    exits, even if it crashes, so a stale lock file is harmless: it's
    left in place and simply locked again next time.

    Raises:
        TimeoutError: another program held the lock for LOCK_TIMEOUT_SECONDS.
    """
    with open(lock_path(vault_path), "a+b") as handle:
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while not _try_lock(handle):
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    "another program is saving the vault and didn't finish; "
                    "nothing was saved, try again"
                )
            time.sleep(_LOCK_RETRY_SECONDS)
        try:
            yield
        finally:
            _unlock(handle)


# Each OS has its own locking call; mypy checks only the branch for the
# platform it's checking, like the real interpreter runs only one.
if sys.platform == "win32":
    import msvcrt

    def _try_lock(handle: IO[bytes]) -> bool:
        handle.seek(0)
        try:
            # Lock the first byte (it needn't exist). Non-blocking: we
            # retry ourselves, so we can give up with a clear message.
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _unlock(handle: IO[bytes]) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(handle: IO[bytes]) -> bool:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(handle: IO[bytes]) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def write_atomically(path: Path, data: bytes) -> None:
    """
    Replace `path` with `data` so that a crash can never leave it half written.

    Write to a temp file in the same directory, force it onto the disk,
    then rename it over the target. If the program crashes or the power
    goes mid-write, the old file is still intact. A naive
    `path.write_bytes(...)` would leave a truncated file instead.

    The temp file gets a unique name (mkstemp), so two programs saving at
    the same moment can't write into the same temp file and mix their data.
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with open(fd, "wb") as f:
            f.write(data)
            f.flush()
            # flush() only hands the data to the OS; fsync() forces it
            # onto the disk. Without it, a power cut right after the
            # rename could leave an empty or partial file.
            os.fsync(f.fileno())
        os.replace(tmp, path)  # atomic on Windows and POSIX
    except BaseException:
        # Don't leave a stray .tmp behind. The original file is
        # untouched because replace() never ran.
        tmp.unlink(missing_ok=True)
        raise

    # On POSIX, the rename itself lives in the directory entry, which
    # needs its own fsync to be durable. Windows has no equivalent
    # (you can't open a directory as a file there), so skip it.
    if os.name == "posix":
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
