"""
Tests for pwgen.session: the GUI's search filter and idle timer.

No Tkinter here — that's why this logic lives outside gui.py.
"""

import pytest

from pwgen.session import AUTO_LOCK_MINUTES, IdleTimer, filter_entries, matches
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
