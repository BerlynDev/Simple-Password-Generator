"""
Tests for pwgen.importers: reading browser password exports and turning
them into vault entries.
"""

import pytest

from pwgen.importers import (
    BrowserCsvError,
    BrowserLogin,
    parse_browser_csv,
    plan_import,
    site_label,
)
from pwgen.storage import Entry

# What Brave / Chrome / Edge export (Chromium format).
CHROMIUM = (
    "name,url,username,password,note\n"
    "github.com,https://github.com/login,me,gh-secret,work account\n"
    "accounts.google.com,https://accounts.google.com/,me@gmail.com,g-secret,\n"
)

# What Firefox exports: no name column, more columns, different order.
FIREFOX = (
    '"url","username","password","httpRealm","formActionOrigin","guid",'
    '"timeCreated","timeLastUsed","timePasswordChanged"\n'
    '"https://www.example.org","fox","fx-secret",,"https://www.example.org",'
    '"{1}","1","2","3"\n'
)


def _login(name="site.com", url="https://site.com/", username="me",
           password="pw", note="") -> BrowserLogin:
    return BrowserLogin(name=name, url=url, username=username,
                        password=password, note=note)


# --- parsing ---------------------------------------------------------------

def test_parses_chromium_export():
    logins = parse_browser_csv(CHROMIUM)
    assert logins == [
        BrowserLogin("github.com", "https://github.com/login", "me", "gh-secret",
                     "work account"),
        BrowserLogin("accounts.google.com", "https://accounts.google.com/",
                     "me@gmail.com", "g-secret", ""),
    ]


def test_parses_firefox_export():
    [login] = parse_browser_csv(FIREFOX)
    assert (login.name, login.url, login.username, login.password) == (
        "", "https://www.example.org", "fox", "fx-secret",
    )


def test_byte_order_mark_is_ignored():
    assert len(parse_browser_csv("﻿" + CHROMIUM)) == 2


def test_windows_line_endings():
    assert len(parse_browser_csv(CHROMIUM.replace("\n", "\r\n"))) == 2


def test_quoted_fields_keep_commas_quotes_and_newlines():
    text = (
        "name,url,username,password,note\n"
        'site.com,https://site.com,me,"a,b""c","line 1\nline 2"\n'
    )
    [login] = parse_browser_csv(text)
    assert login.password == 'a,b"c'
    assert login.note == "line 1\nline 2"


def test_password_spaces_are_kept():
    # A password is exact data: " pw " and "pw" are different passwords.
    [login] = parse_browser_csv("url,username,password\nhttps://a.com,me, pw \n")
    assert login.password == " pw "


def test_column_names_are_case_insensitive():
    assert len(parse_browser_csv("URL,Username,Password\nhttps://a.com,me,pw\n")) == 1


def test_rows_without_password_are_skipped():
    text = "name,url,username,password\na.com,https://a.com,me,\nb.com,https://b.com,me,pw\n"
    assert [x.name for x in parse_browser_csv(text)] == ["b.com"]


def test_short_rows_dont_crash():
    text = "name,url,username,password\na.com,https://a.com\nb.com,https://b.com,me,pw\n"
    assert [x.name for x in parse_browser_csv(text)] == ["b.com"]


@pytest.mark.parametrize("text", [
    "first-password\nsecond-password\n",     # the old SavedPws.csv
    "label,password\ngithub,pw\n",           # some other CSV
    "",                                      # empty file
])
def test_rejects_files_that_arent_browser_exports(text):
    with pytest.raises(BrowserCsvError, match="not a browser password export"):
        parse_browser_csv(text)


# --- labels ----------------------------------------------------------------

@pytest.mark.parametrize(("name", "url", "expected"), [
    ("github.com", "https://github.com/login", "github.com"),   # browser's name wins
    ("", "https://www.example.org/path", "example.org"),        # host, no www.
    ("", "android://hash@com.example.app/", "com.example.app"),
    ("", "not a url", "not a url"),
    ("", "", "imported"),
])
def test_site_label(name, url, expected):
    assert site_label(_login(name=name, url=url)) == expected


# --- planning the import --------------------------------------------------

def test_plan_builds_entries():
    plan = plan_import(parse_browser_csv(CHROMIUM), [])
    github = plan.entries[0]
    assert (github.label, github.username, github.password) == ("github.com", "me", "gh-secret")
    assert github.notes == "URL: https://github.com/login\nwork account"
    assert plan.entries[1].notes == "URL: https://accounts.google.com/"
    assert plan.duplicates == 0


def test_second_account_on_same_site_gets_numbered_label():
    logins = [_login(username="a"), _login(username="b"), _login(username="c")]
    plan = plan_import(logins, [])
    assert [e.label for e in plan.entries] == ["site.com", "site.com-2", "site.com-3"]


def test_label_taken_by_unrelated_entry_is_not_reused():
    existing = [Entry(label="Site.com", password="other", username="someone")]
    plan = plan_import([_login()], existing)
    assert [e.label for e in plan.entries] == ["site.com-2"]
    assert plan.duplicates == 0


def test_importing_the_same_file_twice_adds_nothing():
    logins = parse_browser_csv(CHROMIUM)
    first = plan_import(logins, [])
    second = plan_import(logins, first.entries)
    assert second.entries == []
    assert second.duplicates == 2


def test_renamed_entry_is_still_recognised_by_its_url():
    first = plan_import([_login()], []).entries
    renamed = [Entry(label="my site", username="me", password="pw", notes=first[0].notes)]
    assert plan_import([_login()], renamed).duplicates == 1


def test_entry_added_by_hand_with_same_label_counts_as_duplicate():
    existing = [Entry(label="site.com", username="me", password="pw")]
    assert plan_import([_login()], existing).duplicates == 1


def test_changed_password_is_imported_not_skipped():
    first = plan_import([_login(password="old")], []).entries
    plan = plan_import([_login(password="new")], first)
    assert [e.label for e in plan.entries] == ["site.com-2"]


def test_repeated_rows_in_one_file_are_imported_once():
    plan = plan_import([_login(), _login()], [])
    assert len(plan.entries) == 1
    assert plan.duplicates == 1


def test_plan_does_not_modify_existing_list():
    existing = [Entry(label="x", password="y")]
    plan_import([_login()], existing)
    assert [e.label for e in existing] == ["x"]
