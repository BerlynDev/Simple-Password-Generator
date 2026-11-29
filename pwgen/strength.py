"""
Password strength estimation, in bits of entropy.

Two entry points:
- `entropy_for_generated(length, charset)` — EXACT, when we know how the
  password was made.
- `estimate_entropy(password)` — APPROXIMATE, when we only see the final
  string and have to guess what pool it came from.

Why bits? Because every additional bit doubles the attacker's work. A
60-bit password is ~1,000,000x harder to crack than a 40-bit one.
"""

import math
import string
from enum import Enum

from pwgen.generator import _POOLS, Charset


class Strength(Enum):
    """Coarse buckets, useful for showing a colored bar in the UI."""
    WEAK = "weak"             # < 40 bits — minutes to crack
    FAIR = "fair"             # 40–59   — hours to days
    STRONG = "strong"         # 60–79   — years
    VERY_STRONG = "very_strong"  # 80+   — practically infeasible


# Thresholds in bits. Tuple is (lower_bound_inclusive, label).
# Iterating in order means the first match wins.
_THRESHOLDS = [
    (80, Strength.VERY_STRONG),
    (60, Strength.STRONG),
    (40, Strength.FAIR),
    (0,  Strength.WEAK),
]


def entropy_for_generated(length: int, charset: Charset) -> float:
    """
    Exact entropy of a password we generated ourselves.

    This is the ONLY honest answer when we control the generation:
    we know the pool size, we know the length, the math is deterministic.
    """
    pool_size = len(_POOLS[charset])
    # log2(pool_size ** length) == length * log2(pool_size).
    # The second form avoids overflow for large lengths.
    return length * math.log2(pool_size)


def estimate_entropy(password: str) -> float:
    """
    Best-guess entropy for a password whose origin we don't know.

    We *infer* the pool size by checking which character classes the
    password contains. This OVERESTIMATES strength for predictable
    passwords like "Password1!" — the math says 65 bits, but a
    dictionary attack cracks it in under a second. That's the
    fundamental limit of looking at characters in isolation.

    For a more realistic estimate against dictionary attacks, you'd
    use something like `zxcvbn` (a much larger library). We're keeping
    it dependency-free here.
    """
    if not password:
        return 0.0

    pool_size = 0
    if any(c in string.ascii_lowercase for c in password):
        pool_size += 26
    if any(c in string.ascii_uppercase for c in password):
        pool_size += 26
    if any(c in string.digits for c in password):
        pool_size += 10
    if any(c in string.punctuation for c in password):
        pool_size += len(string.punctuation)  # 32 on standard ASCII

    # Everything else: spaces, accented letters (ñ, é), emoji, ...
    # There's no well-defined "class" to size, so we count only the
    # distinct characters actually seen. That's conservative: it never
    # inflates the estimate, and it guarantees pool_size > 0 for any
    # non-empty password (log2(0) would raise ValueError).
    known = string.ascii_letters + string.digits + string.punctuation
    pool_size += len({c for c in password if c not in known})

    # pool_size == 1 (e.g. "ññññ") gives log2(1) == 0 bits, which is honest.
    return len(password) * math.log2(pool_size)


def classify(bits: float) -> Strength:
    """Map an entropy value to a coarse Strength bucket."""
    for lower_bound, label in _THRESHOLDS:
        if bits >= lower_bound:
            return label
    # Unreachable because the table ends at 0, but mypy/linters like the explicit return.
    return Strength.WEAK


def looks_weak(password: str) -> bool:
    """
    Rough check for passwords a human chose (e.g. the master password).

    True when the estimated entropy is below the STRONG bucket. It's a
    heuristic: it can't spot dictionary words, so callers should WARN on
    True rather than refuse.
    """
    return classify(estimate_entropy(password)) in (Strength.WEAK, Strength.FAIR)


def entropy_for_passphrase(words: int) -> float:
    """
    Exact entropy of a passphrase we generated: words * log2(wordlist size).

    Separator and capitalization add nothing: they're fixed rules the
    attacker is assumed to know. Only the random word choices count.
    """
    from pwgen.wordlist import WORDS

    return words * math.log2(len(WORDS))
