"""
Tests for pwgen.strength.

These tests pin down the math (so a regression in formulas is caught
immediately) and the bucket boundaries (so a UI change of "strong" to
"weak" never goes unnoticed).
"""

import math

import pytest

from pwgen.common_passwords import COMMON_PASSWORDS
from pwgen.generator import Charset, generate, generate_passphrase
from pwgen.strength import (
    Strength,
    classify,
    entropy_for_generated,
    entropy_for_passphrase,
    estimate_entropy,
    looks_weak,
    weakness,
)


@pytest.mark.parametrize("words, bits, label", [
    (4, 51.7, Strength.FAIR),
    (5, 64.6, Strength.STRONG),
    (6, 77.5, Strength.STRONG),
    (7, 90.5, Strength.VERY_STRONG),
])
def test_entropy_for_passphrase(words: int, bits: float, label: Strength):
    # Each EFF word is log2(7776) ≈ 12.925 bits.
    assert math.isclose(entropy_for_passphrase(words), words * math.log2(7776))
    assert round(entropy_for_passphrase(words), 1) == bits
    assert classify(entropy_for_passphrase(words)) is label


@pytest.mark.parametrize("password, weak", [
    ("m", True),
    ("hunter2", True),
    ("correct horse battery staple", False),
    ("Tr0ub4dor&3xQ9!zL", False),
    # Used to be a pinned limitation: it estimates at 10 * log2(94) ≈ 65.5
    # bits, "strong", by character classes alone. weakness() now sees
    # "password" under the capital and the "1!".
    ("Password1!", True),
])
def test_looks_weak(password: str, weak: bool):
    assert looks_weak(password) is weak


# --- weakness(): why a human-chosen password is weak ---

COMMON = "it's one of the 10,000 most common passwords"
VARIANT = (
    "it's a common password with small changes "
    "(capitals, digits, symbols or look-alike characters)"
)
WORD = "it's a single dictionary word with small changes"
SEQUENCE = "it's a keyboard or alphabet sequence"
REPEAT = "it repeats the same few characters"
LOW_ENTROPY = "it's short, or uses few kinds of characters"


@pytest.mark.parametrize("password, reason", [
    ("password", COMMON),
    ("QWERTY", COMMON),                     # case doesn't matter
    ("Password1!", VARIANT),                # capital + digit + symbol
    ("P@ssw0rd", VARIANT),                  # look-alike characters
    ("Barcelona2024!", VARIANT),            # a common password with a year
    ("!!Dragon??", VARIANT),                # symbols at both ends
    ("He11o", VARIANT),                     # "1" read as "l": "hello"
    ("Glider2024!", WORD),                  # an EFF word, not in the common list
    ("Qwertyuiopasdf", SEQUENCE),
    ("zyxwvutsrqponm", SEQUENCE),           # reversed alphabet
    ("abc123abc123abc123", REPEAT),
    ("aaaaaaaaaaaaaaaaaaaa", REPEAT),
    ("m", LOW_ENTROPY),
    ("hell0world", LOW_ENTROPY),
])
def test_weakness_explains_why(password: str, reason: str):
    assert weakness(password) == reason


@pytest.mark.parametrize("password", [
    "correct horse battery staple",         # 4 words, but not all from the EFF list
    "cradle-unwound-geology-stoic-reptile-clammy",
    "Tr0ub4dor&3xQ9!zL",
    "contraseña segura larga 77",
    # Repeating a strong chunk is still strong.
    "Tr0ub4dor&3xQ9!zLTr0ub4dor&3xQ9!zL",
])
def test_weakness_accepts_strong_passwords(password: str):
    assert weakness(password) is None


def test_weakness_never_flags_what_we_generate():
    # A warning on a password the app itself suggested would teach users
    # to ignore warnings.
    for _ in range(500):
        assert weakness(generate(20)) is None
        assert weakness(generate_passphrase(6)) is None


@pytest.mark.parametrize("password, count", [
    ("cradle-unwound-geology-stoic", 4),            # what `pg gen --passphrase --words 4` makes
    ("Cradle Unwound Geology Stoic", 4),            # capitalized, spaces
    ("cradle.unwound.geology", 3),
    ("unwound7stoic", 2),                           # any non-letters join them
])
def test_weakness_flags_short_passphrases(password: str, count: int):
    reason = weakness(password)
    assert reason is not None
    assert reason.startswith(f"it's only {count} dictionary words")
    assert "6 or more" in reason


def test_five_or_more_passphrase_words_are_fine():
    for words in (5, 6, 8):
        for _ in range(100):
            assert weakness(generate_passphrase(words)) is None


def test_common_password_list_is_clean():
    assert len(COMMON_PASSWORDS) > 9_900
    assert all(p.isascii() and p.isalnum() and p == p.lower() for p in COMMON_PASSWORDS)
    assert {"password", "123456", "qwerty", "iloveyou"} <= COMMON_PASSWORDS

# --- exact math ---

def test_entropy_zero_when_length_is_zero():
    assert entropy_for_generated(0, Charset.FULL) == 0


def test_entropy_for_known_lengths():
    # Pool sizes: ALPHA_ONLY=52, LETTERS_DIGITS=62, FULL=94
    # Known math: 16 * log2(94) ≈ 104.87
    assert math.isclose(entropy_for_generated(16, Charset.FULL), 16 * math.log2(94))
    assert math.isclose(entropy_for_generated(8, Charset.LETTERS_DIGITS), 8 * math.log2(62))


# --- estimation from characters ---

def test_estimate_empty_is_zero():
    # Empty string has zero entropy. No exception, just 0.
    assert estimate_entropy("") == 0.0


def test_estimate_lowercase_only():
    # 8 chars, pool=26 (lowercase only)
    assert math.isclose(estimate_entropy("abcdefgh"), 8 * math.log2(26))


def test_estimate_grows_with_charclass_diversity():
    # Same length, more classes → higher estimated entropy.
    only_lower = estimate_entropy("abcdefgh")
    with_digits = estimate_entropy("abcdef12")
    with_upper_and_punct = estimate_entropy("Abc!ef12")
    assert only_lower < with_digits < with_upper_and_punct


@pytest.mark.parametrize("password", ["ñññññ", "        ", "🔑🔑🔑"])
def test_estimate_does_not_crash_on_non_ascii_only(password):
    # Regression: these used to hit log2(0) and raise ValueError.
    # One distinct "other" character -> pool of 1 -> 0 bits.
    assert estimate_entropy(password) == 0.0


def test_estimate_counts_non_ascii_characters():
    # "contraseña" = 9 distinct lowercase-ASCII class + 1 distinct "other" (ñ).
    assert math.isclose(
        estimate_entropy("contraseña"),
        10 * math.log2(26 + 1),
    )
    # Adding non-ASCII never LOWERS the estimate vs. the ASCII-only version.
    assert estimate_entropy("contraseña") > estimate_entropy("contrasena")


# --- classification ---

@pytest.mark.parametrize("bits, expected", [
    (10, Strength.WEAK),
    (39.9, Strength.WEAK),
    (40, Strength.FAIR),
    (59.9, Strength.FAIR),
    (60, Strength.STRONG),
    (79.9, Strength.STRONG),
    (80, Strength.VERY_STRONG),
    (300, Strength.VERY_STRONG),
])
def test_classify_thresholds(bits, expected):
    # `parametrize` runs this test once per row above. One assertion,
    # eight scenarios — much cleaner than eight separate functions.
    assert classify(bits) == expected
