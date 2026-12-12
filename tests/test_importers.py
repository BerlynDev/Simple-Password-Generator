"""
Tests for pwgen.importers: reading browser password exports and turning
them into vault entries.
"""

import csv
import io

import pytest

from pwgen.importers import (
    BrowserCsvError,
    BrowserLogin,
    PasswordConflict,
    describe_conflicts,
    parse_browser_csv,
    plan_import,
    site_label,
    split_url,
    to_browser_csv,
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


# Header rows as each app writes them, followed by one login.
OTHER_FORMATS = {
    "safari": (
        "Title,URL,Username,Password,Notes,OTPAuth\n"
        "GitHub (work),https://github.com/,me,gh-secret,my note,\n"
    ),
    "keepassxc": (
        '"Group","Title","Username","Password","URL","Notes","TOTP","Icon",'
        '"Last Modified","Created"\n'
        '"Root","GitHub (work)","me","gh-secret","https://github.com/","my note",'
        '"","0","",""\n'
    ),
    "lastpass": (
        "url,username,password,totp,extra,name,grouping,fav\n"
        "https://github.com/,me,gh-secret,,my note,GitHub (work),Work,0\n"
    ),
    "bitwarden": (
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,"
        "login_username,login_password,login_totp\n"
        ",,login,GitHub (work),my note,,0,https://github.com/,me,gh-secret,\n"
    ),
}


@pytest.mark.parametrize("app", OTHER_FORMATS)
def test_parses_other_apps_exports(app: str):
    [login] = parse_browser_csv(OTHER_FORMATS[app])
    assert login == BrowserLogin(
        "GitHub (work)", "https://github.com/", "me", "gh-secret", "my note",
    )


def test_bitwarden_skips_items_that_arent_logins():
    text = OTHER_FORMATS["bitwarden"] + (
        ",,note,Recovery codes,1234 5678,,0,,,,\n"
        ",,card,Visa,,,0,,,,\n"
    )
    assert [x.name for x in parse_browser_csv(text)] == ["GitHub (work)"]


@pytest.mark.parametrize(("cell", "expected"), [
    ("https://a.com/,https://b.com/", "https://a.com/"),
    ("https://a.com/, androidapp://com.a", "https://a.com/"),
    ("https://a.com/x,y", "https://a.com/x,y"),     # a comma inside one URL stays
])
def test_bitwarden_keeps_the_first_of_several_urls(cell: str, expected: str):
    text = f'login_uri,login_username,login_password\n"{cell}",me,pw\n'
    assert parse_browser_csv(text)[0].url == expected


def test_title_is_used_when_name_is_empty():
    text = "name,title,url,username,password\n,From title,https://a.com,me,pw\n"
    assert parse_browser_csv(text)[0].name == "From title"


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


# --- same account, different password ---------------------------------------

def test_changed_password_is_reported_as_conflict():
    first = plan_import([_login(password="old")], []).entries
    plan = plan_import([_login(password="new")], first)
    assert plan.conflicts == [PasswordConflict("site.com-2", "site.com", "me")]


def test_two_files_with_overlap_and_a_changed_password():
    # The case that prompted this: two exports sharing some logins, one of
    # them with a password changed in between.
    def github(**kw):
        return _login(name="github.com", url="https://github.com/", **kw)

    def netflix(**kw):
        return _login(name="netflix.com", url="https://netflix.com/", **kw)

    file1 = [github(password="gh"), netflix(password="n1")]
    file2 = [
        github(password="gh"),                      # same: skipped
        netflix(password="n2"),                     # changed
        netflix(username="mum", password="n3"),     # another account
    ]
    first = plan_import(file1, []).entries
    plan = plan_import(file2, first)
    assert [e.label for e in plan.entries] == ["netflix.com-2", "netflix.com-3"]
    assert plan.duplicates == 1
    assert plan.conflicts == [PasswordConflict("netflix.com-2", "netflix.com", "me")]


def test_conflict_found_by_url_after_rename():
    first = plan_import([_login(password="old")], []).entries
    renamed = [Entry(label="my site", username="me", password="old", notes=first[0].notes)]
    plan = plan_import([_login(password="new")], renamed)
    assert plan.conflicts == [PasswordConflict("site.com", "my site", "me")]


def test_conflict_within_one_file():
    plan = plan_import([_login(password="a"), _login(password="b")], [])
    assert plan.conflicts == [PasswordConflict("site.com-2", "site.com", "me")]


def test_other_accounts_on_the_same_site_are_not_conflicts():
    plan = plan_import([_login(username="a"), _login(username="b")], [])
    existing = [Entry(label="site.com", username="someone", password="x")]
    assert plan.conflicts == []
    assert plan_import([_login()], existing).conflicts == []


def test_other_sites_are_not_conflicts():
    first = plan_import([_login(password="pw")], []).entries
    other = _login(name="other.com", url="https://other.com/", password="different")
    assert plan_import([other], first).conflicts == []


def test_describe_conflicts():
    conflicts = [
        PasswordConflict("netflix.com-2", "netflix.com", "me"),
        PasswordConflict("wifi-2", "wifi", ""),
    ]
    assert describe_conflicts(conflicts) == [
        "netflix.com-2 and netflix.com (user: me)",
        "wifi-2 and wifi (no username)",
    ]


def test_describe_conflicts_is_capped():
    conflicts = [PasswordConflict(f"s{i}-2", f"s{i}", "me") for i in range(13)]
    lines = describe_conflicts(conflicts, limit=10)
    assert len(lines) == 11
    assert lines[-1] == "...and 3 more"


def test_repeated_rows_in_one_file_are_imported_once():
    plan = plan_import([_login(), _login()], [])
    assert len(plan.entries) == 1
    assert plan.duplicates == 1


def test_plan_does_not_modify_existing_list():
    existing = [Entry(label="x", password="y")]
    plan_import([_login()], existing)
    assert [e.label for e in existing] == ["x"]


# --- export: to_browser_csv ---------------------------------------------------

EXPORTED = [
    # Imported from a browser: URL line plus a note on the next line.
    Entry(label="github.com", username="me", password="gh,pw\"1",
          notes="URL: https://github.com/login\nwork account"),
    # Typed by hand: no URL, a two-line note, a tab in the password.
    Entry(label="wifi", username="", password="a\tb", notes="line 1\nline 2"),
]


def test_export_keeps_each_entry_in_one_row():
    rows = list(csv.reader(io.StringIO(to_browser_csv(EXPORTED))))
    assert rows == [
        ["name", "url", "username", "password", "note"],
        ["github.com", "https://github.com/login", "me", 'gh,pw"1', "work account"],
        ["wifi", "", "", "a\tb", "line 1\nline 2"],
    ]


def test_export_reads_back_with_our_import():
    logins = parse_browser_csv(to_browser_csv(EXPORTED))
    assert [(x.name, x.url, x.username, x.password, x.note) for x in logins] == [
        ("github.com", "https://github.com/login", "me", 'gh,pw"1', "work account"),
        ("wifi", "", "", "a\tb", "line 1\nline 2"),
    ]


def test_importing_an_export_into_the_same_vault_adds_nothing():
    plan = plan_import(parse_browser_csv(to_browser_csv(EXPORTED)), EXPORTED)
    assert plan.entries == []
    assert plan.duplicates == 2


def test_export_of_an_empty_vault_is_just_the_header():
    assert to_browser_csv([]) == "name,url,username,password,note\n"


@pytest.mark.parametrize(("notes", "expected"), [
    ("URL: https://a.com\nnote", ("https://a.com", "note")),
    ("URL: https://a.com", ("https://a.com", "")),
    ("just a note", ("", "just a note")),
    ("note\nURL: https://a.com", ("", "note\nURL: https://a.com")),  # only the first line
])
def test_split_url(notes: str, expected: tuple[str, str]):
    assert split_url(notes) == expected
