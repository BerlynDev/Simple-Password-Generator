"""
Export the vault to a KeePass database (.kdbx, format version 4.0).

Why: KeePass files open in KeePassDX (Android), KeePassXC (Windows, macOS,
Linux), Strongbox (iOS) and others. Exporting to .kdbx lets you carry your
passwords to a phone, with autofill, without this app running there.

The file is written with the `cryptography` library we already depend on,
following the KDBX 4 specification (https://keepass.info/help/kb/kdbx_4.html).
The tests read every exported file back with pykeepass, an independent
implementation, to check it really is a valid KeePass database.

Layout of the file:

    signature + version
    outer header (cipher, compression, seed, IV, KDF settings)
    SHA-256 of the header, HMAC of the header
    HMAC-protected blocks of:
        AES-256-CBC( gzip( inner header + XML ) )

Like the vault, the file is protected by a password run through Argon2id,
so it's safe to keep in a synced folder. The password can differ from the
master password.
"""

import base64
import gzip
import hashlib
import hmac
import re
import secrets
import struct
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from pwgen import storage
from pwgen.importers import URL_PREFIX
from pwgen.storage import ARGON2ID, Entry, KdfParams

# --- format constants (from the KDBX 4 specification) ----------------------

SIGNATURE = struct.pack("<II", 0x9AA2D903, 0xB54BFB67)
VERSION_4_0 = struct.pack("<HH", 0, 4)           # minor, major

CIPHER_AES256_CBC = uuid.UUID("31c1f2e6-bf71-4350-be58-05216afc5aff").bytes
KDF_ARGON2ID = uuid.UUID("9e298b19-56db-4773-b23d-fc3ec6f0a1e6").bytes
ARGON2_VERSION = 0x13

# Outer header field IDs.
END_OF_HEADER, CIPHER_ID, COMPRESSION_FLAGS = 0, 2, 3
MASTER_SEED, ENCRYPTION_IV, KDF_PARAMETERS = 4, 7, 11
COMPRESSION_GZIP = 1

# Inner header field IDs, and the stream cipher that hides passwords
# inside the decrypted XML (so they aren't plain text in RAM dumps).
INNER_END, INNER_STREAM_ID, INNER_STREAM_KEY = 0, 1, 2
INNER_STREAM_CHACHA20 = 3

# Variant dictionary value types (used for the KDF settings).
VD_VERSION = 0x0100
VD_UINT32, VD_UINT64, VD_BYTES = 0x04, 0x05, 0x42

BLOCK_SIZE = 1024 * 1024
# Index used to authenticate the header instead of a data block.
HEADER_HMAC_INDEX = 0xFFFF_FFFF_FFFF_FFFF

# KDBX 4 stores times as seconds since 0001-01-01, in UTC.
KEEPASS_EPOCH = datetime(1, 1, 1, tzinfo=UTC)

# Characters XML 1.0 doesn't allow (control characters other than tab,
# newline and carriage return). They'd make the file unreadable.
_XML_INVALID = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")


# --- small binary helpers --------------------------------------------------

def _field(field_id: int, data: bytes) -> bytes:
    """A header field: 1-byte ID, 4-byte little-endian length, data."""
    return struct.pack("<BI", field_id, len(data)) + data


def _variant_dict(items: list[tuple[int, str, bytes]]) -> bytes:
    """KeePass's typed key/value encoding, used for the KDF settings."""
    out = bytearray(struct.pack("<H", VD_VERSION))
    for value_type, key, value in items:
        name = key.encode("utf-8")
        out += struct.pack("<Bi", value_type, len(name)) + name
        out += struct.pack("<i", len(value)) + value
    out += b"\x00"
    return bytes(out)


def _block_hmac_key(index: int, hmac_base_key: bytes) -> bytes:
    return hashlib.sha512(struct.pack("<Q", index) + hmac_base_key).digest()


def _hmac_block(index: int, data: bytes, hmac_base_key: bytes) -> bytes:
    """One block of the payload: HMAC, length, data. The index is in the
    HMAC, so blocks can't be reordered, dropped or repeated unnoticed."""
    size = struct.pack("<i", len(data))
    mac = hmac.new(
        _block_hmac_key(index, hmac_base_key),
        struct.pack("<Q", index) + size + data,
        hashlib.sha256,
    ).digest()
    return mac + size + data


# --- XML -------------------------------------------------------------------

def _text(parent: ET.Element, tag: str, text: str = "") -> ET.Element:
    element = ET.SubElement(parent, tag)
    element.text = _XML_INVALID.sub("", text)
    return element


def _time(when: datetime) -> str:
    seconds = int((when - KEEPASS_EPOCH).total_seconds())
    return base64.b64encode(struct.pack("<q", seconds)).decode("ascii")


def _parse_time(iso: str, fallback: datetime) -> datetime:
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return fallback
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _times(parent: ET.Element, created: datetime, modified: datetime) -> None:
    times = ET.SubElement(parent, "Times")
    _text(times, "CreationTime", _time(created))
    _text(times, "LastModificationTime", _time(modified))
    _text(times, "LastAccessTime", _time(modified))
    _text(times, "ExpiryTime", _time(modified))
    _text(times, "Expires", "False")
    _text(times, "UsageCount", "0")
    _text(times, "LocationChanged", _time(modified))


def _new_uuid() -> str:
    return base64.b64encode(uuid.uuid4().bytes).decode("ascii")


def split_url(notes: str) -> tuple[str, str]:
    """
    Separate the "URL: ..." line the browser importer puts first in the
    notes, so it lands in KeePass's own URL field (which autofill uses).
    """
    first, _, rest = notes.partition("\n")
    if first.startswith(URL_PREFIX):
        return first.removeprefix(URL_PREFIX).strip(), rest
    return "", notes


def _xml(entries: list[Entry], protect: "_Protector", now: datetime) -> bytes:
    root = ET.Element("KeePassFile")
    meta = ET.SubElement(root, "Meta")
    _text(meta, "Generator", "Password Manager (pwgen)")
    _text(meta, "DatabaseName", "Password Manager export")
    protection = ET.SubElement(meta, "MemoryProtection")
    for field_name, protected in (("ProtectTitle", False), ("ProtectUserName", False),
                                  ("ProtectPassword", True), ("ProtectURL", False),
                                  ("ProtectNotes", False)):
        _text(protection, field_name, str(protected))
    _text(meta, "RecycleBinEnabled", "False")

    group = ET.SubElement(ET.SubElement(root, "Root"), "Group")
    _text(group, "UUID", _new_uuid())
    _text(group, "Name", "Password Manager")
    _times(group, now, now)
    _text(group, "IsExpanded", "True")

    for entry in entries:
        element = ET.SubElement(group, "Entry")
        _text(element, "UUID", _new_uuid())
        _text(element, "IconID", "0")
        created = _parse_time(entry.created_at, now)
        _times(element, created, _parse_time(entry.updated_at, created))

        url, notes = split_url(entry.notes)
        for key, value in (("Title", entry.label), ("UserName", entry.username),
                           ("URL", url), ("Notes", notes)):
            string = ET.SubElement(element, "String")
            _text(string, "Key", key)
            _text(string, "Value", value)
        string = ET.SubElement(element, "String")
        _text(string, "Key", "Password")
        _text(string, "Value", protect(entry.password)).set("Protected", "True")

    body = ET.tostring(root, encoding="unicode")
    return ('<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n' + body).encode()


class _Protector:
    """
    Hides protected values (passwords) inside the XML with ChaCha20, as
    KDBX requires. One keystream runs through all protected values in
    document order, so they must be protected in the order they're written.
    """

    def __init__(self, stream_key: bytes):
        digest = hashlib.sha512(stream_key).digest()
        key, nonce = digest[:32], digest[32:44]
        # cryptography's ChaCha20 takes a 4-byte block counter + 12-byte nonce.
        self._cipher = Cipher(
            algorithms.ChaCha20(key, b"\x00" * 4 + nonce), mode=None,
        ).encryptor()

    def __call__(self, value: str) -> str:
        hidden = self._cipher.update(value.encode("utf-8"))
        return base64.b64encode(hidden).decode("ascii")


# --- public API ------------------------------------------------------------

def build_kdbx(entries: list[Entry], password: str, kdf: KdfParams | None = None) -> bytes:
    """
    Encode `entries` as a KDBX 4 database protected by `password`.

    `kdf` defaults to the Argon2id settings new vaults use, so the file is
    as hard to crack as the vault itself.

    Raises:
        ValueError: if the password is empty or the KDF isn't Argon2id.
    """
    if not password:
        raise ValueError("password cannot be empty")
    kdf = kdf or storage.KDF_FOR_NEW_VAULTS
    if kdf.name != ARGON2ID:
        raise ValueError(f"KeePass export needs Argon2id, not {kdf.name}")

    master_seed = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)
    kdf_salt = secrets.token_bytes(32)
    stream_key = secrets.token_bytes(64)

    # --- keys: password -> composite key -> Argon2id -> cipher & HMAC keys
    composite = hashlib.sha256(hashlib.sha256(password.encode("utf-8")).digest()).digest()
    transformed = Argon2id(
        salt=kdf_salt,
        length=32,
        iterations=kdf.iterations,
        lanes=kdf.lanes,
        memory_cost=kdf.memory_kib,
    ).derive(composite)
    cipher_key = hashlib.sha256(master_seed + transformed).digest()
    hmac_base_key = hashlib.sha512(master_seed + transformed + b"\x01").digest()

    # --- outer header
    kdf_parameters = _variant_dict([
        (VD_BYTES, "$UUID", KDF_ARGON2ID),
        (VD_UINT64, "I", struct.pack("<Q", kdf.iterations)),
        (VD_UINT64, "M", struct.pack("<Q", kdf.memory_kib * 1024)),  # in bytes
        (VD_UINT32, "P", struct.pack("<I", kdf.lanes)),
        (VD_BYTES, "S", kdf_salt),
        (VD_UINT32, "V", struct.pack("<I", ARGON2_VERSION)),
    ])
    header = (
        SIGNATURE + VERSION_4_0
        + _field(CIPHER_ID, CIPHER_AES256_CBC)
        + _field(COMPRESSION_FLAGS, struct.pack("<I", COMPRESSION_GZIP))
        + _field(MASTER_SEED, master_seed)
        + _field(ENCRYPTION_IV, iv)
        + _field(KDF_PARAMETERS, kdf_parameters)
        + _field(END_OF_HEADER, b"\r\n\r\n")
    )
    header_hmac = hmac.new(
        _block_hmac_key(HEADER_HMAC_INDEX, hmac_base_key), header, hashlib.sha256,
    ).digest()

    # --- payload: inner header + XML, gzipped, then AES-256-CBC
    inner_header = (
        _field(INNER_STREAM_ID, struct.pack("<I", INNER_STREAM_CHACHA20))
        + _field(INNER_STREAM_KEY, stream_key)
        + _field(INNER_END, b"")
    )
    xml = _xml(entries, _Protector(stream_key), datetime.now(UTC))
    padder = padding.PKCS7(128).padder()
    padded = padder.update(gzip.compress(inner_header + xml)) + padder.finalize()
    encryptor = Cipher(algorithms.AES(cipher_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    # --- assemble: header, its hash and HMAC, then the HMAC'd blocks
    out = bytearray(header + hashlib.sha256(header).digest() + header_hmac)
    chunks = [ciphertext[i:i + BLOCK_SIZE] for i in range(0, len(ciphertext), BLOCK_SIZE)]
    for index, chunk in enumerate(chunks):
        out += _hmac_block(index, chunk, hmac_base_key)
    out += _hmac_block(len(chunks), b"", hmac_base_key)   # empty block = end
    return bytes(out)


def export_kdbx(
    path: Path, entries: list[Entry], password: str, kdf: KdfParams | None = None,
) -> None:
    """Write `entries` to `path` as a KeePass database, atomically."""
    storage.write_atomically(path, build_kdbx(entries, password, kdf))
