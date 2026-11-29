"""
Password generation — pure logic only.

This module knows nothing about files, user input, encryption, or GUIs.
It takes parameters in, returns a string out. That isolation is what
makes it easy to test and easy to reuse from both the CLI and the GUI.
"""

import secrets   # CSPRNG: cryptographically secure. NEVER use `random` for passwords.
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
