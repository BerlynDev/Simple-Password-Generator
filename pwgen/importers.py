"""
Import logins exported by web browsers.

Brave, Chrome and Edge (all Chromium) export a CSV with the columns
`name,url,username,password,note`. Firefox exports `url,username,password,...`
without a name. Both are read by column name, so column order and extra
columns don't matter.

This module only turns a CSV into vault entries; it never touches the disk
or the vault, so the CLI and the GUI share it and it's easy to test.
"""

import csv
import io
from dataclasses import dataclass
from urllib.parse import urlsplit

from pwgen.storage import Entry, label_key

# Columns every supported export has. `name` and `note` are optional.
REQUIRED_COLUMNS = frozenset({"url", "username", "password"})

# How the site's URL is stored in the entry's notes (entries have no URL
# field). Also used to recognise logins imported before.
URL_PREFIX = "URL: "


class BrowserCsvError(ValueError):
    """The file isn't a browser password export we can read."""


@dataclass(frozen=True)
class BrowserLogin:
    """One row of a browser export."""
    name: str
    url: str
    username: str
    password: str
    note: str = ""


@dataclass(frozen=True)
class ImportPlan:
    """What an import would do: the entries to add, and what it skips."""
    entries: list[Entry]
    duplicates: int     # logins already in the vault (or repeated in the file)


def parse_browser_csv(text: str) -> list[BrowserLogin]:
    """
    Read a browser export. Rows without a password are skipped.

    Raises:
        BrowserCsvError: if the columns aren't those of a browser export
            (e.g. the old one-password-per-line SavedPws.csv), or the CSV
            is malformed.
    """
    # Some tools write a UTF-8 "byte order mark" first; it would otherwise
    # end up glued to the first column name ("﻿name").
    text = text.removeprefix("﻿")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    try:
        columns = {c.strip().lower() for c in reader.fieldnames or []}
        if not REQUIRED_COLUMNS <= columns:
            raise BrowserCsvError(
                "not a browser password export "
                "(expected the columns url, username and password)"
            )
        logins = []
        for raw in reader:
            # Normalise column names; rows with extra cells put them under
            # the key None, which we drop.
            row = {k.strip().lower(): v or "" for k, v in raw.items() if k is not None}
            if not row.get("password"):
                continue
            logins.append(BrowserLogin(
                name=row.get("name", "").strip(),
                url=row.get("url", "").strip(),
                username=row.get("username", ""),
                password=row["password"],
                # Chromium calls it "note"; accept "notes" too.
                note=(row.get("note") or row.get("notes") or "").strip(),
            ))
    except csv.Error as e:
        raise BrowserCsvError(f"malformed CSV: {e}") from None
    return logins


def site_label(login: BrowserLogin) -> str:
    """
    The label for a login: the browser's name for the site (e.g.
    "github.com"), else the URL's host without "www.", else the raw URL.
    """
    if login.name:
        return login.name
    host = urlsplit(login.url).hostname
    if host:
        return host.removeprefix("www.")
    return login.url or "imported"


def _notes_for(login: BrowserLogin) -> str:
    lines = [f"{URL_PREFIX}{login.url}"] if login.url else []
    if login.note:
        lines.append(login.note)
    return "\n".join(lines)


def _is_same_login(entry: Entry, login: BrowserLogin, label: str) -> bool:
    """
    True if `entry` already holds `login`: same username and password, and
    the same site (its URL in the notes, or the same label).
    """
    if entry.username != login.username or entry.password != login.password:
        return False
    if login.url and f"{URL_PREFIX}{login.url}" in entry.notes.splitlines():
        return True
    return label_key(entry.label) == label_key(label)


def plan_import(logins: list[BrowserLogin], existing: list[Entry]) -> ImportPlan:
    """
    Turn logins into new entries, skipping those already in the vault.

    Labels must be unique, so a second account on the same site gets
    "gmail.com-2", then "gmail.com-3", and so on. Importing the same file
    twice adds nothing the second time.
    """
    known = list(existing)          # grows as we go: catches repeats in the file
    used = {label_key(e.label) for e in existing}
    entries: list[Entry] = []
    duplicates = 0

    for login in logins:
        base = site_label(login)
        if any(_is_same_login(e, login, base) for e in known):
            duplicates += 1
            continue
        label, n = base, 2
        while label_key(label) in used:
            label, n = f"{base}-{n}", n + 1
        entry = Entry(
            label=label,
            username=login.username,
            password=login.password,
            notes=_notes_for(login),
        )
        entries.append(entry)
        known.append(entry)
        used.add(label_key(label))

    return ImportPlan(entries=entries, duplicates=duplicates)
