"""
Import logins exported by web browsers (and some password managers).

Files are read by column name, so column order and extra columns don't
matter. Each field accepts the names the common exports use:

    Brave, Chrome, Edge, Opera, Vivaldi  name,url,username,password,note
    Firefox                              url,username,password,...
    Safari, Apple Passwords              Title,URL,Username,Password,Notes,...
    KeePassXC                            Group,Title,Username,Password,URL,Notes,...
    LastPass                             url,username,password,totp,extra,name,...
    Bitwarden                            ...,name,notes,...,login_uri,login_username,
                                         login_password,...

It also does the reverse, to_browser_csv(): entries to a CSV in the
Chromium format above, which browsers, password managers and this app's
own import all read.

This module only converts between CSV text and vault entries; it never
touches the disk or the vault, so the CLI and the GUI share it and it's
easy to test.
"""

import csv
import io
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from pwgen.storage import Entry, label_key

# The column names each field may have (lowercase), in order of preference.
COLUMNS = {
    "name":     ("name", "title"),
    "url":      ("url", "login_uri"),
    "username": ("username", "login_username"),
    "password": ("password", "login_password"),
    "note":     ("note", "notes", "extra"),     # "extra": LastPass
}
# Fields a file must have a column for. `name` and `note` are optional.
REQUIRED_FIELDS = ("url", "username", "password")

# Bitwarden puts every URL of a login in one cell, separated by commas.
# We keep the first: split at a comma that starts another "scheme://".
_NEXT_URL = re.compile(r",\s*(?=[a-z][a-z0-9+.-]*://)", re.IGNORECASE)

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
class PasswordConflict:
    """
    A login imported for a site and username that already had an entry,
    but with a different password. Both are kept; the user picks one.
    """
    new_label: str          # the entry being imported, e.g. "netflix.com-2"
    existing_label: str     # the one already there, e.g. "netflix.com"
    username: str


@dataclass(frozen=True)
class ImportPlan:
    """What an import would do: the entries to add, and what it skips."""
    entries: list[Entry]
    duplicates: int     # logins already in the vault (or repeated in the file)
    # Entries in `entries` whose site and username were already saved
    # with another password (usually it was changed between exports).
    conflicts: list[PasswordConflict] = field(default_factory=list)


def parse_browser_csv(text: str) -> list[BrowserLogin]:
    """
    Read a browser (or password manager) export. Rows without a password
    are skipped, e.g. Bitwarden's secure notes and cards.

    Raises:
        BrowserCsvError: if the columns aren't those of a supported export
            (e.g. the old one-password-per-line SavedPws.csv), or the CSV
            is malformed.
    """
    # Some tools write a UTF-8 "byte order mark" first; it would otherwise
    # end up glued to the first column name ("﻿name").
    text = text.removeprefix("﻿")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    try:
        columns = {c.strip().lower() for c in reader.fieldnames or []}
        if not all(columns & set(COLUMNS[f]) for f in REQUIRED_FIELDS):
            raise BrowserCsvError(
                "not a browser password export "
                "(expected the columns url, username and password)"
            )
        logins = []
        for raw in reader:
            # Normalise column names; rows with extra cells put them under
            # the key None, which we drop.
            row = {k.strip().lower(): v or "" for k, v in raw.items() if k is not None}

            def field(name: str, row: dict[str, str] = row) -> str:
                """The first non-empty column for this field."""
                return next((row[c] for c in COLUMNS[name] if row.get(c)), "")

            password = field("password")
            if not password:
                continue
            logins.append(BrowserLogin(
                name=field("name").strip(),
                url=_NEXT_URL.split(field("url").strip(), maxsplit=1)[0],
                username=field("username"),
                password=password,
                note=field("note").strip(),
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


def _is_same_site(entry: Entry, login: BrowserLogin, label: str) -> bool:
    """True if `entry` is for the login's site: its URL in the notes, or the same label."""
    if login.url and f"{URL_PREFIX}{login.url}" in entry.notes.splitlines():
        return True
    return label_key(entry.label) == label_key(label)


def _is_same_login(entry: Entry, login: BrowserLogin, label: str) -> bool:
    """True if `entry` already holds `login`: same site, username and password."""
    return (
        entry.username == login.username
        and entry.password == login.password
        and _is_same_site(entry, login, label)
    )


def _same_account(known: list[Entry], login: BrowserLogin, label: str) -> Entry | None:
    """The first entry for the login's site and username, whatever its password."""
    for entry in known:
        if entry.username == login.username and _is_same_site(entry, login, label):
            return entry
    return None


def plan_import(logins: list[BrowserLogin], existing: list[Entry]) -> ImportPlan:
    """
    Turn logins into new entries, skipping those already in the vault.

    Labels must be unique, so a second account on the same site gets
    "gmail.com-2", then "gmail.com-3", and so on. Importing the same file
    twice adds nothing the second time.

    A login for a site and username already saved with a different
    password is still imported (we can't tell which password is current),
    and listed in `conflicts` so the user can check and remove the old one.
    """
    known = list(existing)          # grows as we go: catches repeats in the file
    used = {label_key(e.label) for e in existing}
    entries: list[Entry] = []
    duplicates = 0
    conflicts: list[PasswordConflict] = []

    for login in logins:
        base = site_label(login)
        if any(_is_same_login(e, login, base) for e in known):
            duplicates += 1
            continue
        same_account = _same_account(known, login, base)
        label, n = base, 2
        while label_key(label) in used:
            label, n = f"{base}-{n}", n + 1
        if same_account is not None:
            conflicts.append(PasswordConflict(label, same_account.label, login.username))
        entry = Entry(
            label=label,
            username=login.username,
            password=login.password,
            notes=_notes_for(login),
        )
        entries.append(entry)
        known.append(entry)
        used.add(label_key(label))

    return ImportPlan(entries=entries, duplicates=duplicates, conflicts=conflicts)


def split_url(notes: str) -> tuple[str, str]:
    """
    Separate the "URL: ..." line the browser importer puts first in the
    notes from the rest. Returns (url, other notes); url is "" if the
    first line isn't a URL line.
    """
    first, _, rest = notes.partition("\n")
    if first.startswith(URL_PREFIX):
        return first.removeprefix(URL_PREFIX).strip(), rest
    return "", notes


# Chromium's export columns (Brave, Chrome, Edge...). Firefox, Bitwarden,
# KeePassXC and this app's own import read them too.
EXPORT_COLUMNS = ("name", "url", "username", "password", "note")


def to_browser_csv(entries: list[Entry]) -> str:
    """
    All entries as CSV text with the columns in EXPORT_COLUMNS, URL in
    its own column (taken from the "URL: ..." notes line).

    The csv module quotes any cell containing a comma, a quote or a line
    break, so multi-line notes stay in one cell. (Writing the cells joined
    by tabs, as the GUI once did, split every imported entry with a note
    across two rows.)

    Importing the result into the same vault adds nothing: every row is
    recognised as already there.
    """
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for e in entries:
        url, note = split_url(e.notes)
        writer.writerow((e.label, url, e.username, e.password, note))
    return out.getvalue()


def describe_conflicts(conflicts: list[PasswordConflict], limit: int = 10) -> list[str]:
    """
    One line per conflict, for the CLI and the GUI, e.g.
    "netflix.com-2 and netflix.com (user: me)". At most `limit` lines,
    then a line saying how many more there are.
    """
    lines = [
        f"{c.new_label} and {c.existing_label} "
        f"({f'user: {c.username}' if c.username else 'no username'})"
        for c in conflicts[:limit]
    ]
    if len(conflicts) > limit:
        lines.append(f"...and {len(conflicts) - limit} more")
    return lines
