"""
Tests for pwgen.generator.

Run with:    python -m pytest tests/ -v

Each test checks ONE property. If a test fails, the test name should
tell you exactly what broke. That's why they're named like sentences.
"""

import string

import pytest

from pwgen.generator import (
    DEFAULT_WORDS,
    MAX_WORDS,
    MIN_WORDS,
    Charset,
    generate,
    generate_passphrase,
)
from pwgen.wordlist import WORDS


def test_password_has_requested_length():
    # Property: the output length matches the input length, exactly.
    assert len(generate(16)) == 16
    assert len(generate(32)) == 32


def test_password_uses_only_allowed_characters():
    # Property: with ALPHA_ONLY, no digits or punctuation should appear.
    pw = generate(100, Charset.ALPHA_ONLY)  # length=100 to make it statistically certain
    assert all(c in string.ascii_letters for c in pw)


def test_full_charset_includes_punctuation():
    # Generate a long one; with length=500 and ~94 chars in the pool,
    # the chance of seeing zero punctuation is astronomically small.
    pw = generate(500, Charset.FULL)
    assert any(c in string.punctuation for c in pw)


def test_two_passwords_are_different():
    # Property: a CSPRNG should not produce the same password twice in a row.
    # If this ever fails, something is catastrophically wrong with the RNG.
    assert generate(20) != generate(20)


def test_rejects_too_short_length():
    # Property: input validation works. Short passwords are refused.
    with pytest.raises(ValueError):
        generate(4)


def test_rejects_negative_length():
    with pytest.raises(ValueError):
        generate(-1)


# --- passphrases -------------------------------------------------------------

def test_wordlist_is_the_full_eff_large_list():
    # 7776 = 6^5 unique words: the whole security estimate depends on this.
    assert len(WORDS) == 7776
    assert len(set(WORDS)) == 7776
    assert WORDS[0] == "abacus"
    assert WORDS[-1] == "zoom"
    assert all(w.isascii() and w.replace("-", "").isalpha() for w in WORDS)


def test_passphrase_has_requested_number_of_listed_words():
    parts = generate_passphrase(7).split("-")
    assert len(parts) == 7
    assert all(p in WORDS for p in parts)


def test_passphrase_defaults_to_six_dash_separated_words():
    assert DEFAULT_WORDS == 6
    assert len(generate_passphrase().split("-")) == 6


def test_passphrase_custom_separator_and_capitalize():
    pw = generate_passphrase(5, separator=" ", capitalize=True)
    parts = pw.split(" ")
    assert len(parts) == 5
    assert all(p[0].isupper() and p.lower() in WORDS for p in parts)


def test_passphrase_empty_separator_joins_words(monkeypatch: pytest.MonkeyPatch):
    # Allowed: EFF words are chosen so none is a prefix of another, so the
    # joined string still splits back into the original words.
    picks = iter(["abacus", "zoom", "dolphin", "eel"])
    monkeypatch.setattr("pwgen.generator.secrets.choice", lambda _seq: next(picks))
    assert generate_passphrase(4, separator="") == "abacuszoomdolphineel"


def test_two_passphrases_are_different():
    # 7776^6 ≈ 2^77 possibilities: a repeat means the RNG is broken.
    assert generate_passphrase() != generate_passphrase()


@pytest.mark.parametrize("words", [MIN_WORDS - 1, 0, -1, MAX_WORDS + 1])
def test_passphrase_rejects_out_of_range_word_count(words: int):
    with pytest.raises(ValueError):
        generate_passphrase(words)


@pytest.mark.parametrize("separator", ["a", "x-", "Z"])
def test_passphrase_rejects_separator_with_letters(separator: str):
    with pytest.raises(ValueError):
        generate_passphrase(separator=separator)
