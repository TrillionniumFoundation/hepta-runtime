"""Predetermined arithmetic boundaries and rejection cases, without a model."""
from fractions import Fraction as F
import hashlib
import struct

from box_layout import *
from box_reference import exact64_word, dyadic128, pack_wire
from f32_box_projection import exact_value


def make_row(parent, eta, query):
    return [exact64_word(parent), *dyadic128(eta), exact64_word(query)]


def positive_rows():
    result = []
    def add(name, p, eta, query):
        result.append({'name': name, 'row': make_row(p, eta, query)})
    for word in [0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x00800000,
                 0x3f800000, 0xbf800000, 0x7f7fffff, 0xff7fffff]:
        value = exact_value(word)
        add('point-' + hex(word), value, 0, value)
    for parent_word in [0, 1 << 63]:
        for query_word in [0, 1 << 63]:
            result.append({'name': 'zero-words-' + str(parent_word) + '-' + str(query_word),
                           'row': [parent_word, 0, 0, 0, query_word]})
    tiny = F(1, 1 << 1074)
    for sign in [-1, 1]:
        add('minimum-dyadic-zero-box-' + str(sign), sign * tiny, tiny, sign)
        add('minimum-dyadic-centered-' + str(sign), 0, tiny, sign * tiny)
    center = 1 + F(1, 1 << 25)
    for sign in [-1, 1]:
        for surplus in [F(0), F(1, 1 << 128)]:
            add('sharp-radius-' + str(sign) + '-' + str(surplus),
                sign * center, F(1, 1 << 25) + surplus, sign * center)
    for a, b in [(0, 1), (1, 2), (0x007fffff, 0x00800000),
                 (0x3f7fffff, 0x3f800000), (0x3f800000, 0x3f800001),
                 (0x3f800001, 0x3f800002), (0x7f7ffffe, 0x7f7fffff)]:
        lower, upper = exact_value(a), exact_value(b)
        for sign in [-1, 1]:
            midpoint = sign * (lower + upper) / 2
            add('midpoint-' + hex(a) + '-' + hex(b) + '-' + str(sign),
                midpoint, (upper - lower) / 2, midpoint)
    maximum = exact_value(0x7f7fffff)
    for sign in [-1, 1]:
        add('outside-f32-center-touching-' + str(sign),
            sign * (maximum + (1 << 75)), 1 << 75, sign * maximum)
        add('maximum-uint128-radius-' + str(sign), 0, (1 << 128) - 1, sign * maximum)
        add('large-query-clipped-' + str(sign), 0, F(1, 2), sign * maximum)
    return result


def fixed_cases(method_sha):
    bindings = [bytes.fromhex(method_sha)] + [hashlib.sha256(('dyadic-v2-' + x).encode()).digest()
        for x in ['synthetic-parent', 'query-radius', 'storage-box-only', 'no-model-owner']]
    rows = positive_rows()
    cases = []
    def add(name, values, code=0, mutation=None, output_bytes=OUTPUT_BYTES):
        wire, binding = pack_wire(values, bindings)
        if mutation is not None:
            wire, binding = mutation(wire, binding)
        cases.append({'name': name, 'rows': values, 'wire': wire, 'binding': binding,
                      'expected_return': code, 'output_bytes': output_bytes})
    add('synthetic-exact-boundaries', [x['row'] for x in rows])
    capacity = [rows[i % len(rows)]['row'] for i in range(MAX_COORDINATES)]
    add('capacity-1024', capacity)
    center = 1 + F(1, 1 << 25)
    empty = [
        ('non-grid-point-box', make_row(center, 0, center)),
        ('exact-radius-below-grid-boundary', make_row(center, F(1, 1 << 25) - F(1, 1 << 128), center)),
        ('negative-exact-radius-below-grid-boundary', make_row(-center, F(1, 1 << 25) - F(1, 1 << 128), -center)),
        ('minimum-f64-point-box', make_row(F(1, 1 << 1074), 0, 0)),
        ('far-positive-center', [0x7fefffffffffffff, (1 << 64) - 1, (1 << 64) - 1, 0, 0]),
        ('far-negative-center', [0xffefffffffffffff, (1 << 64) - 1, (1 << 64) - 1, 0, 0]),
    ]
    for name, row in empty:
        add('empty-' + name, [row], 8)
    add('empty-after-one-completed-coordinate', [rows[0]['row'], empty[0][1]], 8)
    base = make_row(0, 0, 0)
    for field, values in {
        0: [0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0x7ff0000000000001],
        3: [1075, (1 << 64) - 1],
        4: [0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000,
            0x7ff0000000000001, F32_MAX_AS_F64 + 1, (F32_MAX_AS_F64 + 1) | (1 << 63)],
    }.items():
        for value in values:
            row = base.copy(); row[field] = value
            add('reject-numeric-' + str(field) + '-' + hex(value), [row], 4)
    add('reject-noncanonical-even-radius', [[0, 2, 0, 1, 0]], 4)
    add('reject-noncanonical-zero-radius', [[0, 0, 0, 1, 0]], 4)
    def word_change(index, value, bind=False):
        def mutate(wire, binding):
            raw = bytearray(wire); struct.pack_into('<Q', raw, index * 8, value)
            return bytes(raw), bytes(raw[:HEADER_BYTES]) if bind else binding
        return mutate
    for word, value in [(0, 0), (1, 1), (3, 32), (4, OUTPUT_BYTES + 8), (5, 0), (6, 0), (7, 1)]:
        add('reject-header-' + str(word), [base], 1, word_change(word, value, True))
    for count in [0, MAX_COORDINATES + 1, (1 << 64) - 1]:
        add('reject-count-' + str(count), [base], 2, word_change(2, count, True))
    add('reject-binding', [base], 3, word_change(8, 0))
    add('reject-first-ordinal', [base], 2, word_change(HEADER_BYTES // 8, 1))
    add('reject-last-ordinal-at-capacity', capacity, 2,
        word_change((HEADER_BYTES + (MAX_COORDINATES - 1) * ROW_BYTES) // 8, 0))
    for field in [6, 7]:
        add('reject-row-reserved-' + str(field), [base], 1,
            word_change(HEADER_BYTES // 8 + field, 1))
    add('reject-short-input', [base], 2, lambda w, e: (w[:255], e))
    add('reject-length-mismatch', [base], 2, lambda w, e: (w[:-1], e))
    add('reject-short-binding', [base], 2, lambda w, e: (w, e[:-1]))
    add('reject-short-output', [base], 2, output_bytes=OUTPUT_BYTES - 1)
    return cases, rows
