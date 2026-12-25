# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact Q48 endpoint words for the existing finite-F64 parameter owner.

This module converts representations, not model values or predicted scores.
Native arithmetic must decode the same words without floating operations.
"""
from fractions import Fraction
import hashlib
import struct

Q = 1 << 48
LOWER, UPPER = -24 * Q, Q
MIN_EXPONENT, MAX_EXPONENT = 975, 1027
FRACTION_MASK = (1 << 52) - 1


def encode(scaled):
    if type(scaled) is not int or not LOWER <= scaled <= UPPER:
        raise ValueError("Q48 coefficient endpoint outside declared domain")
    if scaled == 0:
        return 0
    magnitude = abs(scaled)
    leading = magnitude.bit_length() - 1
    if leading > 52:
        raise ValueError("endpoint does not satisfy the exact-integer bound")
    significand = magnitude << (52 - leading)
    exponent = leading + MIN_EXPONENT
    return ((int(scaled < 0) << 63) | (exponent << 52)
            | (significand - (1 << 52)))


def decode(word):
    if type(word) is not int or not 0 <= word < (1 << 64):
        raise ValueError("unsigned binary64 word required")
    if word == 0:
        return 0
    sign, exponent = word >> 63, (word >> 52) & 2047
    if not MIN_EXPONENT <= exponent <= MAX_EXPONENT:
        raise ValueError("endpoint is noncanonical, nonfinite or outside Q48 grid")
    significand = (1 << 52) | (word & FRACTION_MASK)
    shift = MAX_EXPONENT - exponent
    if significand & ((1 << shift) - 1):
        raise ValueError("endpoint has nonzero bits below the Q48 grid")
    magnitude = significand >> shift
    value = -magnitude if sign else magnitude
    if not LOWER <= value <= UPPER:
        raise ValueError("decoded endpoint outside coefficient domain")
    return value


def checked_pair(lower, upper, *, belief=False):
    low, high = decode(lower), decode(upper)
    if not low <= high <= low + 1:
        raise ValueError("ordered, at-most-one-unit endpoints required")
    if belief and not 0 <= low <= high <= Q:
        raise ValueError("belief endpoint outside [0,1]")
    return low, high


def convert(raw):
    """Convert a bounded coefficient chunk, validating every endpoint twice.

    The independent Fraction check decodes the actual binary64 value. The
    integer check mirrors the required native bit interpretation. No arithmetic
    conversion from a large integer to a rounded float is used by encode().
    """
    if type(raw) is not bytes or not raw or len(raw) % 528 or len(raw) > 64*528:
        raise ValueError("one to 64 complete 33-component interval vectors required")
    integers = struct.unpack("<%dq" % (len(raw)//8), raw)
    words, maximum_bits = [], 0
    for value in integers:
        word = encode(value)
        assert decode(word) == value
        actual_float = struct.unpack("<d", struct.pack("<Q", word))[0]
        assert Fraction(actual_float) == Fraction(value, Q)
        maximum_bits = max(maximum_bits, abs(value).bit_length())
        words.append(word)
    for index in range(0, len(words), 2):
        checked_pair(words[index], words[index+1])
    result = struct.pack("<%dQ" % len(words), *words)
    receipt = dict(vectors=len(raw)//528, endpoint_words=len(words),
        maximum_scaled_endpoint_magnitude_bits=maximum_bits,
        input_q48_sha256=hashlib.sha256(raw).hexdigest(),
        output_f64_sha256=hashlib.sha256(result).hexdigest(),
        integer_roundtrip_equalities=len(words),
        independent_exact_binary64_value_equalities=len(words))
    return result, receipt
