# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Independent exact-real/order oracle, not the HIA integer-rank algorithm."""
from fractions import Fraction
import contract as c

def exact(word):
    if not c.finite(word):
        raise ValueError("finite binary64 word required")
    sign = -1 if word >> 63 else 1
    exponent = (word >> 52) & 2047
    mantissa = word & ((1 << 52) - 1)
    if exponent:
        mantissa += 1 << 52
        power = exponent - 1023 - 52
    else:
        power = -1074
    return sign * Fraction(mantissa) * (Fraction(2) ** power)

def total_key(word):
    # Unlike the implementation this never uses the rank transform.
    # Both zeros denote rational0; the second component keeps -0 immediately first.
    return exact(word), (0 if word == c.SIGN else 1)

def chosen_word(previous, lower, upper):
    if total_key(lower) > total_key(upper):
        raise ValueError("reversed finite bounds")
    if total_key(previous) < total_key(lower):
        return lower
    if total_key(previous) > total_key(upper):
        return upper
    return previous

def evaluate(base, request, output_length):
    if len(base) != c.HEAD_BYTES or len(request) != c.REQUEST_BYTES or output_length != c.RESULT_BYTES:
        return c.INVALID_EXTENT, None
    q = c.words(request)
    expected = (c.MAGIC, 1, 48, 4, 6, 3, 4, 7, *c.LAYOUT_WORDS)
    if q[:12] != expected:
        return c.INVALID_LAYOUT, None
    head = c.words(base)
    if not all(c.finite(x) for x in head):
        return c.NONFINITE_WORD, None
    checked = []
    for j, (action, index) in enumerate(zip(c.ACTION_IDS, c.BIAS_INDICES, strict=True)):
        row = q[12+5*j:17+5*j]
        if row[:2] != (action, index):
            return c.INVALID_LAYOUT, None
        _, _, old, lo, hi = row
        if old != head[index]:
            return c.STALE_WORD, None
        if not all(c.finite(x) for x in (old, lo, hi)):
            return c.NONFINITE_WORD, None
        if total_key(lo) > total_key(hi):
            return c.REVERSED_BOUNDS, None
        checked.append((index, old, chosen_word(old, lo, hi)))
    forward = c.pack([x for row in checked for x in row])
    inverse = c.pack([x for i, old, new in checked for x in (i, new, old)])
    return c.RESULT_BYTES, forward + inverse

def apply_word_patch(base, packet):
    """Independent byte copy used only in synthetic host checks; no native call."""
    values = list(c.words(base))
    rows = c.words(packet)
    if len(rows) % 3:
        raise ValueError("three-word records")
    previous_index = -1
    for i in range(0, len(rows), 3):
        index, old, new = rows[i:i+3]
        if index <= previous_index or index >= len(values) or values[index] != old:
            raise ValueError("ordered exact preimage required")
        if not c.finite(old) or not c.finite(new):
            raise ValueError("finite changed words")
        previous_index = index
    result = bytearray(base)
    for i in range(0, len(rows), 3):
        index, _, new = rows[i:i+3]
        result[index*8:index*8+8] = new.to_bytes(8, "little")
    return bytes(result)
