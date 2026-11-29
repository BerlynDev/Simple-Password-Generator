"""
Password generation — pure logic only.

This module knows nothing about files, user input, encryption, or GUIs.
It takes parameters in, returns a string out. That isolation is what
makes it easy to test and easy to reuse from both the CLI and the GUI.
"""

import secrets  # CSPRNG: cryptographically secure. NEVER use `random` for passwords.
import string
from enum import Enum


class Charset(Enum):
    """
    The set of characters a password is allowed to draw from.

    Using an Enum (instead of accepting raw strings like "full" or "alpha")
    means the type system catches typos at the call site. If someone writes
    `Charset.FUL` instead of `Charset.FULL`, Python raises AttributeError
    immediately — not silently generating a wrong password.
    """
    LETTERS_DIGITS = "letters_digits"   # a-z, A-Z, 0-9
    FULL = "full"                       # adds punctuation
    ALPHA_ONLY = "alpha_only"           # a-z, A-Z (rare but useful for some legacy systems)


# Build the actual character pools once, at import time.
# Doing this at module load (rather than rebuilding on every call) is a
# tiny perf win, but mostly it makes the intent clearer.
_POOLS: dict[Charset, str] = {
    Charset.ALPHA_ONLY: string.ascii_letters,
    Charset.LETTERS_DIGITS: string.ascii_letters + string.digits,
    Charset.FULL: string.ascii_letters + string.digits + string.punctuation,
}


# Shortest password we're willing to generate. Short passwords are guessable
# regardless of charset. Exposed so the CLI/GUI can validate input up front.
MIN_LENGTH = 8


def generate(length: int, charset: Charset = Charset.FULL) -> str:
    """
    Generate ONE password of the given length using the given charset.

    Why this signature:
    - Returns a single password (not a list). If you want N passwords,
      call this N times. One function, one job.
    - `charset` defaults to FULL because that's the safest default —
      callers who want weaker passwords have to ask for them explicitly.
    - Type hints (`int`, `Charset`, `-> str`) document the contract and
      let tools like mypy catch bugs before runtime.

    Raises:
        ValueError: if length is too short to be a real password.
    """
    # Validate at the boundary. If someone passes length=0 or length=-5,
    # we want to fail loudly here, not silently return "".
    if length < MIN_LENGTH:
        raise ValueError(f"length must be at least {MIN_LENGTH}, got {length}")

    pool = _POOLS[charset]

    # The actual generation: pick `length` characters from the pool,
    # each chosen independently and uniformly using the OS-level CSPRNG.
    #
    # Compare to your original code:
    #     iSPG = iSPG + str(random.choice(AllCharacters))
    # The bug-free, secure equivalent is one line:
    return "".join(secrets.choice(pool) for _ in range(length))


# --- passphrases ------------------------------------------------------------
# A passphrase is N words picked at random from a fixed list, e.g.
# "cradle-unwound-geology-stoic-reptile-clammy". Each word from the
# 7776-word EFF list adds log2(7776) ≈ 12.9 bits, so 6 words ≈ 77.5 bits:
# as strong as a 12-character random password, but far easier to remember
# and to type — which is exactly what a MASTER password needs.
#
# The security comes only from the random choice of words. An attacker is
# assumed to know the list, the separator and the capitalization rule.

MIN_WORDS = 4         # 4 words ≈ 51.7 bits: the floor for anything useful
MAX_WORDS = 20        # sanity cap for user input
DEFAULT_WORDS = 6     # ≈ 77.5 bits — the EFF's recommendation


def generate_passphrase(
    words: int = DEFAULT_WORDS,
    separator: str = "-",
    capitalize: bool = False,
) -> str:
    """
    Generate a passphrase of `words` random words from the EFF wordlist.

    `capitalize=True` uppercases each word's first letter, for sites that
    demand an uppercase letter. It adds no real strength (the attacker
    knows the rule) — it's only there to satisfy password policies.

    Raises:
        ValueError: if `words` is out of range, or the separator contains
            letters (it would blur the word boundaries, e.g. "s" between
            "cat" and "tack" reads as "catstack").
    """
    # Imported here, not at the top: the list is ~60 KB of text, and plain
    # character passwords (the common case) never need it.
    from pwgen.wordlist import WORDS

    if not MIN_WORDS <= words <= MAX_WORDS:
        raise ValueError(f"words must be between {MIN_WORDS} and {MAX_WORDS}, got {words}")
    if any(c.isalpha() for c in separator):
        raise ValueError(f"separator can't contain letters, got {separator!r}")

    chosen = [secrets.choice(WORDS) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    return separator.join(chosen)
