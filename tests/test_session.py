"""
Tests for pwgen.session: the GUI's search filter and idle timer.

No Tkinter here — that's why this logic lives outside gui.py.
"""

import pytest

from pwgen.session import (
    AUTO_LOCK_MINUTES,
    DEFAULT_SORT,
    SORT_KEYS,
    IdleTimer,
    filter_entries,
    matches,
    sort_entries,
)
from pwgen.storage import Entry

ENTRIES = [
    Entry(label="GitHub", username="me", password="pw-github", notes="work"),
    Entry(label="gmail", username="me@gmail.com", password="pw-gmail"),
    Entry(label="bank", username="12345", password="secret-gmail-ish"),
]


# --- search ----------------------------------------------------------------

@pytest.mark.parametrize("query, expected_labels", [
    ("", ["GitHub", "gmail", "bank"]),          # empty box shows everything
    ("   ", ["GitHub", "gmail", "bank"]),
    ("git", ["GitHub"]),                         # substring of the label
    ("GITHUB", ["GitHub"]),                      # case-insensitive
    ("gmail", ["gmail"]),                        # label + username of the same entry
    ("@gmail.com", ["gmail"]),                   # username only
    ("123", ["bank"]),
    ("zzz", []),
])
def test_filter_entries(query: str, expected_labels: list[str]):
    assert [e.label for _, e in filter_entries(ENTRIES, query)] == expected_labels


def test_filter_keeps_positions_in_the_full_list():
    # The GUI edits/removes by index: filtering must not renumber.
    assert [i for i, _ in filter_entries(ENTRIES, "bank")] == [2]


def test_passwords_and_notes_are_not_searched():
    # Typing a guess in the search box must not reveal whether it's a
    # stored password ("secret-gmail-ish" contains "secret").
    assert not matches(ENTRIES[2], "secret")
    assert not matches(ENTRIES[0], "work")


# --- idle timer ------------------------------------------------------------

class FakeClock:
    """A clock we move by hand, so tests don't sleep for minutes."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_idle_timer_expires_after_timeout():
    clock = FakeClock()
    timer = IdleTimer(300, clock)
    clock.now += 299
    assert not timer.expired()
    clock.now += 1
    assert timer.expired()


def test_activity_resets_the_timer():
    clock = FakeClock()
    timer = IdleTimer(300, clock)
    clock.now += 250
    timer.touch()
    clock.now += 250                      # 500 s total, but only 250 idle
    assert not timer.expired()
    assert timer.idle_seconds() == 250


@pytest.mark.parametrize("timeout", [0, -5])
def test_idle_timer_rejects_non_positive_timeout(timeout: float):
    with pytest.raises(ValueError):
        IdleTimer(timeout)


def test_default_auto_lock_is_five_minutes():
    assert AUTO_LOCK_MINUTES == 5


# --- sorting -----------------------------------------------------------------

SORTABLE = [
    Entry(label="netflix", username="me", password="12345678",
          created_at="2025-03-01T10:00:00+00:00"),
    Entry(label="Amazon", username="zoe", password="123456",
          created_at="2024-01-01T10:00:00+00:00"),
    Entry(label="banco", username="Me", password="1234567890",
          created_at="2026-07-01T10:00:00.5+00:00"),
]


def _labels(rows: list[tuple[int, Entry]]) -> list[str]:
    return [e.label for _, e in rows]


@pytest.mark.parametrize(("key", "expected"), [
    ("label", ["Amazon", "banco", "netflix"]),          # ignoring case
    ("username", ["banco", "netflix", "Amazon"]),       # "Me" = "me": label breaks the tie
    ("length", ["Amazon", "netflix", "banco"]),         # 6, 8, 10
    ("created", ["Amazon", "netflix", "banco"]),        # oldest first
])
def test_sort_entries(key: str, expected: list[str]):
    assert _labels(sort_entries(enumerate(SORTABLE), key)) == expected


def test_sort_descending_reverses_main_key_only():
    assert _labels(sort_entries(enumerate(SORTABLE), "label", descending=True)) == [
        "netflix", "banco", "Amazon",
    ]
    # Same username: still A to Z by label between them.
    assert _labels(sort_entries(enumerate(SORTABLE), "username", descending=True)) == [
        "Amazon", "banco", "netflix",
    ]


def test_sort_keeps_positions_in_the_full_list():
    # The GUI edits and removes by position, so sorting must not change it.
    rows = sort_entries(enumerate(SORTABLE), "label")
    assert [i for i, _ in rows] == [1, 2, 0]


def test_sort_works_on_a_filtered_list():
    rows = sort_entries(filter_entries(SORTABLE, "me"), "label")
    assert rows == [(2, SORTABLE[2]), (0, SORTABLE[0])]


def test_identical_labels_keep_their_order():
    # Old vaults can hold repeated labels; their order must stay stable.
    twins = [Entry(label="x", password="a"), Entry(label="X", password="b")]
    assert [i for i, _ in sort_entries(enumerate(twins), "label")] == [0, 1]


def test_dates_compare_as_moments_not_text():
    entries = [
        Entry(label="later", password="p", created_at="2026-01-01T10:00:00.5+00:00"),
        Entry(label="earlier", password="p", created_at="2026-01-01T10:00:00+00:00"),
        Entry(label="no zone", password="p", created_at="2025-12-31T23:00:00"),
        Entry(label="broken", password="p", created_at="yesterday"),
    ]
    assert _labels(sort_entries(enumerate(entries), "created")) == [
        "broken", "no zone", "earlier", "later",
    ]


def test_unknown_sort_key_is_refused():
    with pytest.raises(ValueError, match="can't sort by 'password'"):
        sort_entries(enumerate(SORTABLE), "password")


def test_default_sort_is_by_label():
    assert DEFAULT_SORT == "label"
    assert set(SORT_KEYS) == {"label", "username", "length", "created"}
