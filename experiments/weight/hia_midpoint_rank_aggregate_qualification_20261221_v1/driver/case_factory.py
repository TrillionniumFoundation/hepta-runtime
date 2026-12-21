"""Fixed 24+16 normal functional fixtures. No fixture is built at import.

The literal expectations are declared independently of both target generators
and the reference. This module imports only struct; make_cases is called once
by the admitted worker, never by preparation/AST inspection.
"""
import struct

SIGN = 1 << 63
ONE = 0x3FF0000000000000
LIMIT = (1023 + 508) << 52
MAXR = 0xFEFFFFFE
K32 = 0x7F7FFFFF
NONE = (1 << 64) - 1
EMPTY = 1
CUT_IN = 0x3156363254554348
CUT_OUT = 0x3152363254554348
AG_IN = 0x3137343152474148
AG_OUT = 0x3152343152474148

NAMES = (
    "n00_positive_zero", "n01_negative_zero_negative_hidden",
    "n02_positive_minsub_open", "n03_negative_minsub_open",
    "n04_min_normal_closed", "n05_power_of_two_closed",
    "n06_negative_hidden_reflection", "n07_minsub_denominator",
    "n08_bias_midpoint_below_one", "n09_bias_odd_next_one",
    "n10_bias_high_limb_addition", "n11_bias_constant_larger",
    "n12_negative_zero_hidden_full", "n13_positive_zero_hidden_empty",
    "n14_input_length", "n15_output_length", "n16_work_length",
    "n17_wrong_magic", "n18_mode", "n19_nonfinite_threshold",
    "n20_threshold_exact_limit", "n21_hidden_above_one",
    "n22_prefix_exact_limit", "n23_reversed_domain",
    "a00_single_rank_sole_legal", "a01_both_allowed",
    "a02_lower_first_strict_witness", "a03_upper_first_strict_witness",
    "a04_crossing_no_empty_local", "a05_empty_then_tightening",
    "a06_target_illegal_constant", "a07_complement_both_orientations",
    "a08_all_319_states_zero_rank", "a09_entry_length",
    "a10_zero_states", "a11_dependent_length", "a12_last_ordinal",
    "a13_allowed_inclusion", "a14_competitor", "a15_middle_interval",
)


def _pack(lo, hi):
    return (hi << 32) | lo


def _change(raw, offset, word):
    out = bytearray(raw)
    struct.pack_into("<Q", out, offset, word)
    return bytes(out)


def _cut(mode, threshold, auxiliary, *, lo=0, hi=MAXR):
    return struct.pack("<8Q", CUT_IN, 1, 64, mode, threshold, auxiliary, lo, hi)


def _record(state, legal, inner, outer, competitor, winning):
    return (state, legal | (inner << 8) | (outer << 16), competitor, winning)


def _aggregate(coordinate, lo, hi, rows, *, declared_n=None):
    n = len(rows) if declared_n is None else declared_n
    raw = struct.pack("<8Q", AG_IN, 1, 64 + 32 * len(rows),
                      n, coordinate, lo, hi, 0)
    return raw + b"".join(struct.pack("<4Q", *row) for row in rows)


def _cut_literals(previous, control, numerator, denominator):
    return [(0, CUT_OUT), (8, 1), (16, 1), (24, 0),
            (32, previous), (40, control),
            (48, numerator.bit_length()), (56, denominator.bit_length())], \
           [(128, numerator), (336, denominator)]


def _aggregate_literals(n, coordinate, domain, inner, outer):
    header = [AG_OUT, 1, 1, n, coordinate, domain, *inner, *outer, n, 0, 0, 0]
    if len(header) != 24:
        raise ValueError("fixed twenty-four-word literal")
    return [(8 * i, word) for i, word in enumerate(header)]


def make_cases():
    cases = []

    def add(name, entry, raw, output_bytes, work_bytes, status,
            words=(), slots=()):
        cases.append({"name": name, "entry": entry, "wire": raw,
                      "output_bytes": output_bytes, "work_bytes": work_bytes,
                      "status": status, "literal_output_words": list(words),
                      "literal_output_slots208": list(slots)})

    # Fourteen semantic cut cases; exact magnitudes are literal dyadic expressions.
    cuts = (
        (0, 0, ONE, SIGN | 1, 3, 1, 1 << 1075),
        (0, SIGN, SIGN | ONE, SIGN | 1, 6, 1, 1 << 1075),
        (0, 1, ONE, 0, 0, 1, 1 << 1075),
        (0, SIGN | 1, ONE, SIGN | 2, 1, 3, 1 << 1075),
        (0, 1 << 52, ONE, (1 << 52) - 1, 2, (1 << 53) - 1, 1 << 1075),
        (0, ONE, ONE, ONE - 1, 2, (1 << 1075) - (1 << 1021), 1 << 1075),
        (0, ONE, SIGN | ONE, ONE - 1, 7,
         (1 << 1075) - (1 << 1021), 1 << 1075),
        (0, 1, 1, 0, 0, 1, 2),
        (1, ONE, ONE, ONE - 1, 3, 1 << 1021, 1 << 1075),
        (1, ONE + 1, ONE, ONE, 0, 1 << 1022, 1 << 1075),
        (1, LIMIT - 1, SIGN | (LIMIT - 1), LIMIT - 2, 0,
         ((1 << 55) - 5) << 1529, 1 << 1075),
        (1, ONE, ONE + (1 << 52), ONE - 1, 3,
         (1 << 1075) + (1 << 1021), 1 << 1075),
    )
    for ordinal, (mode, threshold, auxiliary, previous, control, numerator,
                  denominator) in enumerate(cuts):
        words, slots = _cut_literals(previous, control, numerator, denominator)
        add(NAMES[ordinal], "cut", _cut(mode, threshold, auxiliary), 544, 1040,
            0, words, slots)
    for ordinal, threshold, auxiliary, winning in (
            (12, SIGN | 1, SIGN, _pack(10, 90)), (13, 1, 0, EMPTY)):
        words = [(0, CUT_OUT), (8, 1), (16, 1), (24, 1), (32, 0),
                 (40, winning), (48, 0), (56, 0)]
        add(NAMES[ordinal], "cut", _cut(0, threshold, auxiliary, lo=10, hi=90),
            544, 1040, 0, words)

    seed = _cut(0, ONE, ONE)
    cut_refusals = (
        (seed[:-1], 544, 1040, 1),
        (seed, 543, 1040, 1),
        (seed, 544, 1039, 1),
        (_change(seed, 0, CUT_IN ^ 1), 544, 1040, 2),
        (_change(seed, 24, 2), 544, 1040, 2),
        (_change(seed, 32, 0x7FF0000000000000), 544, 1040, 3),
        (_change(seed, 32, LIMIT), 544, 1040, 3),
        (_change(seed, 40, ONE + 1), 544, 1040, 4),
        (_cut(1, ONE, LIMIT), 544, 1040, 4),
        (_cut(0, ONE, ONE, lo=2, hi=1), 544, 1040, 5),
    )
    for ordinal, (raw, out, work, status) in enumerate(cut_refusals, 14):
        add(NAMES[ordinal], "cut", raw, out, work, status)

    def agg(ordinal, coordinate, lo, hi, rows, inner, outer):
        add(NAMES[24 + ordinal], "aggregate",
            _aggregate(coordinate, lo, hi, rows), 192 + 32 * len(rows), 128, 0,
            _aggregate_literals(len(rows), coordinate, _pack(lo, hi), inner, outer))

    full = (10, 90, NONE, NONE, 0, NONE, _pack(10, 90))
    singleton = (11, 11, NONE, NONE, 0, NONE, _pack(11, 11))
    agg(0, 146, 11, 11, [_record(0, 8, 8, 8, 255, _pack(11, 11))],
        singleton, singleton)
    agg(1, 0, 10, 90, [
        _record(0, 3, 3, 3, 0, EMPTY),
        _record(1, 3, 3, 3, 0, _pack(10, 90)),
        _record(2, 3, 3, 3, 0, _pack(40, 90))], full, full)
    agg(2, 56, 10, 90, [
        _record(0, 5, 4, 5, 0, _pack(13, 90)),
        _record(1, 5, 4, 5, 0, _pack(13, 90)),
        _record(2, 5, 4, 5, 0, _pack(17, 90))],
        (17, 90, 2, NONE, 0, NONE, _pack(17, 90)), full)
    agg(3, 98, 10, 90, [
        _record(0, 9, 8, 9, 0, _pack(10, 85)),
        _record(1, 9, 8, 9, 0, _pack(10, 85)),
        _record(2, 9, 8, 9, 0, _pack(10, 70))],
        (10, 70, NONE, 2, 0, NONE, _pack(10, 70)), full)
    agg(4, 0, 10, 90, [
        _record(0, 3, 2, 3, 0, _pack(60, 90)),
        _record(1, 3, 2, 3, 0, _pack(10, 40))],
        (60, 40, 0, 1, 0, NONE, EMPTY), full)
    agg(5, 0, 10, 90, [
        _record(0, 7, 4, 7, 0, _pack(10, 90)),
        _record(1, 7, 2, 7, 0, _pack(30, 90)),
        _record(2, 7, 2, 7, 0, _pack(10, 75))],
        (30, 75, 1, 2, 1, 0, EMPTY), full)
    agg(6, 0, 10, 90, [
        _record(0, 5, 1, 5, 0, EMPTY),
        _record(1, 5, 4, 5, 0, EMPTY)],
        (10, 90, NONE, NONE, 1, 1, EMPTY), full)
    agg(7, 0, 10, 90, [
        _record(0, 3, 1, 3, 0, _pack(10, 30)),
        _record(1, 3, 1, 3, 0, _pack(70, 90))],
        (31, 69, 0, 1, 0, NONE, _pack(31, 69)), full)
    zero_domain = _pack(K32 - 1, K32 + 1)
    zero_summary = (K32 - 1, K32 + 1, NONE, NONE, 0, NONE, zero_domain)
    agg(8, 97, K32 - 1, K32 + 1,
        [_record(i, 5, 4, 5, 0, zero_domain) for i in range(319)],
        zero_summary, zero_summary)

    seed = _aggregate(0, 10, 90, [_record(0, 3, 2, 3, 0, _pack(10, 90))])
    duplicate_last = _aggregate(0, 10, 90, [
        _record(0, 3, 2, 3, 0, _pack(10, 90)),
        _record(0, 3, 2, 3, 0, _pack(10, 90))])
    aggregate_refusals = (
        (seed[:63], 192, 1),
        (_aggregate(0, 10, 90, []), 192, 2),
        (_change(seed, 24, 2), 256, 3),
        (duplicate_last, 256, 4),
        (_aggregate(0, 10, 90, [_record(0, 7, 4, 2, 0, _pack(10, 90))]), 224, 4),
        (_aggregate(0, 10, 90, [_record(0, 3, 2, 3, 2, _pack(10, 90))]), 224, 4),
        (_aggregate(0, 10, 90, [_record(0, 3, 2, 3, 0, _pack(20, 80))]), 224, 4),
    )
    for ordinal, (raw, out, status) in enumerate(aggregate_refusals, 9):
        add(NAMES[24 + ordinal], "aggregate", raw, out, 128, status)
    if (tuple(c["name"] for c in cases) != NAMES or len(cases) != 40 or
            sum(c["status"] == 0 for c in cases[:24]) != 14 or
            sum(c["status"] == 0 for c in cases[24:]) != 9):
        raise ValueError("fixed 24+16 case axis")
    return cases
