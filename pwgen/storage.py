"""
Encrypted vault.

File format on disk (JSON):
    {
      "version": 1,
      "kdf": "pbkdf2-sha256",
      "iterations": 600000,
      "salt": "<base64>",
      "ciphertext": "<base64 Fernet token>"
    }

The `ciphertext` decrypts to a JSON blob:
    {"entries": [{"label": "...", "username": "...", ...}, ...]}

Master password is never stored. If lost, the vault is unrecoverable —
that is the correct behavior, not a bug.
"""

import base64
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --- constants ------------------------------------------------------------

VAULT_VERSION = 1                  # bump if the on-disk format changes
KDF_NAME = "pbkdf2-sha256"
KDF_ITERATIONS = 600_000           # OWASP 2023 recommendation for PBKDF2-SHA256
KDF_KEY_LENGTH = 32                # 256 bits — what Fernet expects (after b64)
SALT_LENGTH = 16                   # 128 bits of salt — collisions are impossible


# --- exceptions -----------------------------------------------------------
# Custom exceptions let callers handle "wrong password" differently from
# "file is corrupted" without parsing strings.

class VaultError(Exception):
    """Base class for all vault problems."""


class WrongMasterPassword(VaultError):
    """The master password didn't decrypt the vault. Could also be a corrupted file."""


class CorruptedVault(VaultError):
    """The vault file isn't structured the way we expect."""


class NothingToChange(ValueError):
    """update_at() was called with values identical to the current ones."""


class DuplicateLabel(VaultError):
    """Another entry already uses this label (compared case-insensitively)."""

    def __init__(self, label: str):
        super().__init__(f"an entry labelled '{label}' already exists")
        self.label = label


def _label_key(label: str) -> str:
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

def _derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    """
    Turn a (low-entropy) password into a (high-entropy) Fernet key.

    Fernet wants a 32-byte key, URL-safe-base64-encoded. PBKDF2 gives
    us 32 raw bytes; we base64-encode them for Fernet's API.

    This function is intentionally slow (~0.5s on modern hardware).
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KDF_KEY_LENGTH,
        salt=salt,
        iterations=iterations,
    )
    raw_key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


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
        iterations: int,
        entries: list[Entry],
    ):
        # Don't call this directly. Use `create` or `open`.
        self._path = path
        self._key = key                  # cached so save() doesn't re-derive (slow)
        self._salt = salt
        # The iteration count the cached key was derived with. save() must
        # write THIS value, not the current KDF_ITERATIONS constant —
        # otherwise a vault created with a different count would be
        # re-labelled on save and become impossible to open.
        self._iterations = iterations
        self._entries = entries

    # --- factory methods ---

    @classmethod
    def create(cls, path: Path, master_password: str) -> "Vault":
        """Create a new empty vault at `path`. Refuses to overwrite an existing file."""
        if path.exists():
            raise VaultError(f"vault file already exists at {path}")

        salt = secrets.token_bytes(SALT_LENGTH)
        key = _derive_key(master_password, salt, KDF_ITERATIONS)
        vault = cls(
            path=path, key=key, salt=salt, iterations=KDF_ITERATIONS, entries=[],
        )
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master_password: str) -> "Vault":
        """Load and decrypt an existing vault."""
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise CorruptedVault(f"cannot read vault file: {e}") from e

        # Validate envelope structure. If any field is missing, the file
        # was tampered with or written by a different version.
        try:
            if envelope["version"] != VAULT_VERSION:
                raise CorruptedVault(f"unsupported vault version: {envelope['version']}")
            if envelope["kdf"] != KDF_NAME:
                raise CorruptedVault(f"unsupported KDF: {envelope['kdf']}")
            salt = base64.b64decode(envelope["salt"])
            iterations = int(envelope["iterations"])
            ciphertext = envelope["ciphertext"].encode("ascii")
        except (KeyError, TypeError, ValueError) as e:
            raise CorruptedVault(f"malformed vault envelope: {e}") from e

        key = _derive_key(master_password, salt, iterations)

        try:
            plaintext = Fernet(key).decrypt(ciphertext)
        except InvalidToken as e:
            # Fernet returns InvalidToken for both wrong-key AND tampered-ciphertext.
            # We can't distinguish the two — that's by design (revealing which one
            # would leak information to an attacker).
            raise WrongMasterPassword("wrong master password or corrupted vault") from e

        try:
            data = json.loads(plaintext)
            entries = [Entry(**row) for row in data["entries"]]
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise CorruptedVault(f"decrypted blob is malformed: {e}") from e

        return cls(
            path=path, key=key, salt=salt, iterations=iterations, entries=entries,
        )

    # --- mutation ---

    def has_label(self, label: str) -> bool:
        """True if some entry already uses `label` (case-insensitive)."""
        key = _label_key(label)
        return any(_label_key(e.label) == key for e in self._entries)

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

    def indexes_of(self, label: str) -> list[int]:
        """
        Positions of the entries using `label` (case-insensitive, whole label).

        New vaults have at most one match. Vaults created before labels
        were unique may still contain duplicates, so this returns a list.
        """
        key = _label_key(label)
        return [i for i, e in enumerate(self._entries) if _label_key(e.label) == key]

    def remove(self, label: str) -> int:
        """
        Remove the entries using `label` (case-insensitive, whole label).
        Returns how many were removed: 0 or 1, or more for legacy duplicates.
        """
        key = _label_key(label)
        before = len(self._entries)
        self._entries = [e for e in self._entries if _label_key(e.label) != key]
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
            key = _label_key(label)
            if any(
                _label_key(e.label) == key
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

    def check_master_password(self, candidate: str) -> bool:
        """
        True if `candidate` is the master password this vault is unlocked with.

        Re-derives the key (slow, ~0.5 s) and compares. compare_digest()
        takes the same time whether the first or the last byte differs, so
        the comparison itself leaks nothing through timing.
        """
        key = _derive_key(candidate, self._salt, self._iterations)
        return hmac.compare_digest(key, self._key)

    def change_master_password(self, new_master_password: str) -> None:
        """
        Re-encrypt the vault under a new master password, and save it.

        Uses a FRESH salt (never reuse a salt with a new password) and the
        current KDF_ITERATIONS, so changing the password also upgrades
        vaults created with a lower iteration count.

        All or nothing: if saving fails, the vault keeps its old key in
        memory and the old file stays on disk, so the old password keeps
        working and nothing is half-changed.

        The previous file is replaced, not backed up: a backup would still
        open with the OLD password, defeating the point if that password
        was compromised.

        Raises:
            ValueError: if the new password is empty.
            OSError: if the vault can't be written (old state is kept).
        """
        if not new_master_password:
            raise ValueError("master password cannot be empty")

        old_state = (self._key, self._salt, self._iterations)

        self._salt = secrets.token_bytes(SALT_LENGTH)
        self._iterations = KDF_ITERATIONS
        self._key = _derive_key(new_master_password, self._salt, self._iterations)
        try:
            self.save()
        except BaseException:
            self._key, self._salt, self._iterations = old_state
            raise

    # --- persistence ---

    def save(self) -> None:
        """
        Encrypt the current entries and write to disk atomically.

        Atomic write: write to a temp file, then rename. If the program
        crashes mid-write, the original vault is still intact. A naive
        `path.write_text(...)` would leave a half-written file on crash.
        """
        plaintext = json.dumps(
            {"entries": [asdict(e) for e in self._entries]},
            ensure_ascii=False,
        ).encode("utf-8")

        ciphertext = Fernet(self._key).encrypt(plaintext)

        envelope = {
            "version": VAULT_VERSION,
            "kdf": KDF_NAME,
            "iterations": self._iterations,
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "ciphertext": ciphertext.decode("ascii"),
        }

        # Atomic write pattern: temp file in same directory, then rename.
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json.dumps(envelope, indent=2))
                f.flush()
                # flush() only hands the data to the OS; fsync() forces it
                # onto the disk. Without it, a power cut right after the
                # rename could leave an empty or partial vault file.
                os.fsync(f.fileno())
            os.replace(tmp, self._path)  # atomic on Windows and POSIX
        except BaseException:
            # Don't leave a stray (encrypted, but useless) .tmp behind.
            # The original vault is untouched because replace() never ran.
            tmp.unlink(missing_ok=True)
            raise

        # On POSIX, the rename itself lives in the directory entry, which
        # needs its own fsync to be durable. Windows has no equivalent
        # (you can't open a directory as a file there), so skip it.
        if os.name == "posix":
            dir_fd = os.open(self._path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
