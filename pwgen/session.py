"""
GUI session logic that doesn't need Tkinter: search filtering and the
idle timer behind auto-lock.

Kept separate from gui.py so it can be unit-tested without opening
windows — the same layering idea as generator/storage vs. cli/gui.
"""

import time
from collections.abc import Callable, Iterable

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
