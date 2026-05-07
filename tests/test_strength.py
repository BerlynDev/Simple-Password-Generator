"""
Tests for pwgen.strength.

These tests pin down the math (so a regression in formulas is caught
immediately) and the bucket boundaries (so a UI change of "strong" to
"weak" never goes unnoticed).
"""

import math
import pytest

from pwgen.generator import Charset
from pwgen.strength import (
    Strength,
    entropy_for_generated,
    estimate_entropy,
    classify,
)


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
