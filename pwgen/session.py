"""
GUI session logic that doesn't need Tkinter: search filtering, sorting
and the idle timer behind auto-lock.

Kept separate from gui.py so it can be unit-tested without opening
windows — the same layering idea as generator/storage vs. cli/gui.
"""

import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime

from pwgen.storage import Entry

# Lock the GUI after this long without keyboard or mouse activity.
AUTO_LOCK_MINUTES = 5


def matches(entry: Entry, query: str) -> bool:
    """
    True if `entry` should be shown for the search box text `query`.

    Case-insensitive substring match on label OR username, so "gmail"
    finds both the entry labelled "gmail" and any account whose username
    is an @gmail.com address. Passwords and notes are deliberately NOT
    searched: typing in a search box shouldn't confirm a guessed password.
    """
    q = query.strip().casefold()
    if not q:
        return True
    return q in entry.label.casefold() or q in entry.username.casefold()


def filter_entries(entries: Iterable[Entry], query: str) -> list[tuple[int, Entry]]:
    """
    The entries matching `query`, each with its position in the full list.

    Positions are kept because the GUI edits/removes entries by index
    (labels in old vaults may repeat), and filtering must not shift them.
    """
    return [(i, e) for i, e in enumerate(entries) if matches(e, query)]


def _timestamp(iso: str) -> float:
    """Seconds since the epoch for an ISO 8601 date; unreadable dates sort first."""
    try:
        moment = datetime.fromisoformat(iso)
    except ValueError:
        return float("-inf")
    if moment.tzinfo is None:          # no zone written: the app always uses UTC
        moment = moment.replace(tzinfo=UTC)
    return moment.timestamp()


# What the list can be sorted by: the GUI's columns, and `pg list --sort`.
SORT_KEYS = ("label", "username", "length", "created")
DEFAULT_SORT = "label"


def sort_entries(
    rows: Iterable[tuple[int, Entry]], key: str = DEFAULT_SORT, descending: bool = False,
) -> list[tuple[int, Entry]]:
    """
    Sort (position, entry) pairs, as filter_entries returns them, by `key`.

    Text is compared ignoring case, so "apple" comes before "Banana".
    Ties (e.g. two accounts with the same username) are broken by label,
    then by position, so the order never changes between refreshes.
    `descending` reverses the main key only; ties stay A to Z.

    Raises:
        ValueError: if `key` isn't one of SORT_KEYS.
    """
    if key not in SORT_KEYS:
        raise ValueError(f"can't sort by {key!r}; choose from {', '.join(SORT_KEYS)}")

    def tie_break(row: tuple[int, Entry]) -> tuple[str, int]:
        index, entry = row
        return entry.label.casefold(), index

    def main_key(row: tuple[int, Entry]) -> str | float:
        entry = row[1]
        if key == "length":
            return entry.length
        if key == "created":
            return _timestamp(entry.created_at)
        return str(getattr(entry, key)).casefold()

    # Python's sort is stable: sort by the tie-breaker first, then by the
    # main key, and rows with equal main keys keep the tie-breaker order.
    ordered = sorted(rows, key=tie_break)
    return sorted(ordered, key=main_key, reverse=descending)


class IdleTimer:
    """
    Tracks time since the last user activity.

    The GUI calls touch() on every key press / click / mouse move and
    asks expired() every few seconds. The clock is injectable so tests
    can fake the passage of time instead of sleeping for minutes.

    Uses time.monotonic(), not time.time(): monotonic never jumps when
    the system clock is changed (e.g. a daylight-saving switch), so the
    app can't be tricked into locking early or never locking.
    """

    def __init__(
        self,
        timeout_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ):
        if timeout_seconds <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = timeout_seconds
        self._clock = clock
        self._last = clock()

    def touch(self) -> None:
        """Record activity now."""
        self._last = self._clock()

    def idle_seconds(self) -> float:
        return self._clock() - self._last

    def expired(self) -> bool:
        return self.idle_seconds() >= self.timeout
