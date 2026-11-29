"""
Tests for pwgen.generator.

Run with:    python -m pytest tests/ -v

Each test checks ONE property. If a test fails, the test name should
tell you exactly what broke. That's why they're named like sentences.
"""

import string

import pytest

from pwgen.generator import Charset, generate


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
