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
import re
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

    weakness() below adds the dictionary and pattern checks this can't
    do; use it (or looks_weak) to judge a password a human chose.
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


# --- passwords a human chose ------------------------------------------------
#
# estimate_entropy() alone rates "Password1!" at 65 bits ("strong"):
# it sees four kinds of characters and can't know that cracking tools
# try "password" plus a digit and a symbol among their first guesses.
# weakness() adds the checks that matter most for a human-chosen master
# password: common passwords and their usual variants, single dictionary
# words, keyboard sequences and repeats. Ideas from zxcvbn (Dropbox's
# password strength estimator), in a much smaller form.

# Characters people swap in for look-alike letters ("p@ssw0rd"). "1"
# stands for "i" or "l", so there are two tables.
_LOOKALIKES_I = str.maketrans("013457@$!+", "oieastasit")
_LOOKALIKES_L = str.maketrans("013457@$!+", "oleastasit")

# Runs people type by sliding along the keyboard or the alphabet. A
# password that's a piece of one of these (or of it reversed) is guessed
# almost at once, however long.
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "qwertyuiopasdfghjklzxcvbnm",       # keyboard rows, left to right
    "qazwsxedcrfvtgbyhnujmikolp",       # keyboard columns, top to bottom
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
)
_MIN_SEQUENCE = 4                       # "abc" or "123" alone aren't worth flagging

# A passphrase of 4 random words from the EFF list has ~51.7 bits: fine for
# a website, but a stolen vault file can be attacked offline for as long as
# it takes. 6 words (~77.5 bits) is what the EFF and DEFAULT_WORDS suggest.
MAX_SHORT_PASSPHRASE_WORDS = 4
MIN_GOOD_PASSPHRASE_WORDS = 6


def _dictionary_words(password: str, words: set[str]) -> list[str] | None:
    """
    The words of `password` if it's made only of wordlist words joined by
    non-letters ("Cradle-unwound-Geology", "cradle unwound"), else None.
    Needs at least two: one word is the single-word check's job.
    """
    parts = re.split(r"[^a-z]+", password.casefold())
    found = [p for p in parts if p]
    if len(found) < 2 or not all(w in words for w in found):
        return None
    return found


def _strip_ends(text: str) -> str:
    """`text` without digits, symbols and spaces at either end: "Dragon2024!" -> "Dragon"."""
    start, end = 0, len(text)
    while start < end and not text[start].isalpha():
        start += 1
    while end > start and not text[end - 1].isalpha():
        end -= 1
    return text[start:end]


def _variants(password: str) -> set[str]:
    """
    The forms a cracking tool would reduce `password` to: lowercase,
    look-alike characters turned back into letters, and digits/symbols
    at the ends removed, in every combination.
    """
    lower = password.casefold()
    forms = {lower, lower.translate(_LOOKALIKES_I), lower.translate(_LOOKALIKES_L)}
    return forms | {_strip_ends(f) for f in forms} - {""}


def _is_sequence(text: str) -> bool:
    if len(text) < _MIN_SEQUENCE:
        return False
    return any(text in run or text in run[::-1] for run in _SEQUENCES)


def _repeated_unit(text: str) -> str | None:
    """The chunk `text` repeats, e.g. "abc" for "abcabcabc"; None if it isn't a repeat."""
    for size in range(1, len(text) // 2 + 1):
        if len(text) % size == 0 and text[:size] * (len(text) // size) == text:
            return text[:size]
    return None


def weakness(password: str) -> str | None:
    """
    Why a password a human chose (e.g. the master password) looks weak,
    or None if no check found a problem.

    The reason completes the sentence "This password looks weak: ...".
    Checks, in order:

    1. One of the ~10,000 most common passwords (pwgen.common_passwords).
    2. One of those, or a single dictionary word (the EFF wordlist), with
       capitals, digits or symbols at the ends, or look-alike characters:
       "P@ssw0rd", "Dragon2024!", "Barcelona1".
    3. A keyboard or alphabet run: "qwertyuiop", "Abcdefgh1".
    3b. Only 2 to 4 wordlist words: "cradle-unwound-geology-stoic".
    4. The same chunk repeated: "aaaaaaaaaaaa", "abc123abc123".
    5. Too little estimated entropy (short, few kinds of characters).

    Still a heuristic: it can't recognise names, dates or two words
    joined together. Callers should WARN on a reason, not refuse.

    A common word wrapped in many random digits is also flagged, though
    it may be strong. That's on purpose: warning about a strong password
    costs a click; missing a weak one can cost everything.
    """
    # Imported here: the lists are ~130 KB of text, and generating a
    # password (the common case) never needs them.
    from pwgen.common_passwords import COMMON_PASSWORDS
    from pwgen.wordlist import WORDS

    if password.casefold() in COMMON_PASSWORDS:
        return "it's one of the 10,000 most common passwords"
    variants = _variants(password)
    if variants & COMMON_PASSWORDS:
        return (
            "it's a common password with small changes "
            "(capitals, digits, symbols or look-alike characters)"
        )
    word_set = set(WORDS)
    if variants & word_set:
        return "it's a single dictionary word with small changes"
    if any(_is_sequence(v) for v in variants):
        return "it's a keyboard or alphabet sequence"
    words = _dictionary_words(password, word_set)
    if words is not None and len(words) <= MAX_SHORT_PASSPHRASE_WORDS:
        return (
            f"it's only {len(words)} dictionary words "
            f"({MIN_GOOD_PASSPHRASE_WORDS} or more random words are recommended)"
        )
    unit = _repeated_unit(password.casefold())
    # Repeating a chunk adds almost nothing: judge the chunk alone.
    if unit is not None and _too_little_entropy(unit):
        return "it repeats the same few characters"
    if _too_little_entropy(password):
        return "it's short, or uses few kinds of characters"
    return None


def _too_little_entropy(text: str) -> bool:
    """Below the STRONG bucket (60 bits) by estimate_entropy()."""
    return classify(estimate_entropy(text)) in (Strength.WEAK, Strength.FAIR)


def looks_weak(password: str) -> bool:
    """True if weakness() finds a problem. Callers should warn, not refuse."""
    return weakness(password) is not None


def entropy_for_passphrase(words: int) -> float:
    """
    Exact entropy of a passphrase we generated: words * log2(wordlist size).

    Separator and capitalization add nothing: they're fixed rules the
    attacker is assumed to know. Only the random word choices count.
    """
    from pwgen.wordlist import WORDS

    return words * math.log2(len(WORDS))
