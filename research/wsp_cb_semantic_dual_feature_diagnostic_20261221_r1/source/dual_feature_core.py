"""Prepared fixed semantic columns; no I/O or scientific operation at import.

The returned columns are exact rational interpretations of the recorded
binary64 results of the stated Python operation order. This is not a claim
about an unqualified HIA/BLAS implementation of those operations.
"""
from fractions import Fraction
import math
import struct

FEATURES = ("duplicate_bias_control", "belief_margin", "remaining_eighths",
            "forecast_change", "belief_x_remaining", "forecast_change_x_remaining")
SETS = (
    ("duplicate_bias_control", (0,)),
    ("first_order", (1, 2, 3)),
    ("belief_interaction_only", (4,)),
    ("forecast_interaction_only", (5,)),
    ("all_five_new_features", (1, 2, 3, 4, 5)),
)
CONTINUATIONS = (1, 2, 3)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def parse_fraction(pair, maximum_bits):
    need(type(pair) is list and len(pair) == 2 and all(type(x) is str for x in pair),
         "canonical original rational pair")
    n, d = int(pair[0], 16), int(pair[1], 16)
    need(hex(n) == pair[0] and hex(d) == pair[1] and d > 0, "signed hex rational")
    value = Fraction(n, d)
    need(value.numerator == n and value.denominator == d, "reduced rational")
    check_bits(value, maximum_bits)
    return value


def check_bits(value, maximum_bits):
    need(type(value) is Fraction, "exact Fraction")
    need(max(abs(value.numerator).bit_length(), value.denominator.bit_length())
         <= maximum_bits, "predeclared exact-arithmetic growth bound")


def encode(value):
    need(type(value) is Fraction, "exact output")
    return [hex(value.numerator), hex(value.denominator)]


def saved_word(raw):
    need(type(raw) is bytes and len(raw) == 8, "one original F64 word")
    value = struct.unpack("<d", raw)[0]
    need(math.isfinite(value), "finite saved F64 input")
    return value


def observable_features(tick, q5_word, bank1_word, bank7_word):
    """No world ID, baseline label, action label or advantage enters features.

    Horizon is exactly six decision ticks, not six physical-time units.
    q5 is the original stored score RN64(2*belief-1); it is not recomputed
    from an ideal posterior. bank1/7 are original threshold-zero forecasts
    at min(tick+1,6) and6. Division by8 is an exact binary scaling.
    """
    need(type(tick) is int and 0 <= tick <= 6, "original six-tick state")
    b = saved_word(q5_word)
    near = saved_word(bank1_word)
    terminal = saved_word(bank7_word)
    remaining = (6 - tick) * 0.125
    change = terminal - near
    bxr = b * remaining
    dxr = change * remaining
    values = (1.0, b, remaining, change, bxr, dxr)
    need(all(math.isfinite(x) for x in values), "finite proposed columns")
    words = tuple(struct.pack("<d", x) for x in values)
    exact = tuple(Fraction.from_float(x) for x in values)
    return {
        "exact": exact, "word_hex": [x.hex() for x in words],
        "tick": tick,
        "input_word_hex": {"q5": q5_word.hex(), "bank1": bank1_word.hex(),
                           "bank7": bank7_word.hex()},
        "semantic_probability_ranges_observed":
            -1 <= b <= 1 and 0 <= near <= 1 and 0 <= terminal <= 1,
        "range_is_not_used_as_a_feasibility_gate": True,
    }


def add_fixed_row(columns, desired, other, weight, feature_values, counts, maximum_bits):
    """Original unscaled D*x + E*v <=0; E is score_other-score_desired."""
    need(desired != other and desired in range(6) and other in range(6), "original distinct actions")
    need(type(weight) is Fraction and weight >= 0, "same nonnegative saved multiplier")
    need(len(feature_values) == 6, "complete fixed feature catalog")
    for channel, action in enumerate(CONTINUATIONS):
        sign = int(other == action) - int(desired == action)
        for feature in range(6):
            contribution = sign * weight * feature_values[feature]
            check_bits(contribution, maximum_bits)
            columns[channel][feature] += contribution
            check_bits(columns[channel][feature], maximum_bits)
            counts["fixed_channel_feature_products"] += 1


def upward_sqrt(value, precision_bits=128):
    need(type(value) is Fraction and value >= 0, "nonnegative exact squared norm")
    need(type(precision_bits) is int and precision_bits == 128, "fixed dyadic precision")
    scaled = value.numerator << (2 * precision_bits)
    floor = math.isqrt(scaled // value.denominator)
    if floor * floor * value.denominator < scaled:
        floor += 1
    result = Fraction(floor, 1 << precision_bits)
    need(result * result >= value, "upward square-root identity")
    if floor:
        need(Fraction(floor - 1, 1 << precision_bits) ** 2 < value,
             "smallest dyadic upper square root")
    return result


def summarize_columns(columns, target_actual_margin, maximum_bits):
    need(len(columns) == 3 and all(len(row) == 6 for row in columns), "three by six columns")
    need(all(columns[channel][0] == 0 for channel in range(3)),
         "duplicate existing H49 bias must leave inherited dual zero")
    out = []
    for name, positions in SETS:
        values = [columns[channel][feature] for channel in range(3) for feature in positions]
        l1 = sum((abs(x) for x in values), Fraction(0))
        square = sum((x*x for x in values), Fraction(0))
        check_bits(l1, maximum_bits)
        check_bits(square, maximum_bits)
        upper = upward_sqrt(square)
        lower_linf = None if not l1 else target_actual_margin / l1
        lower_l2 = None if not upper else target_actual_margin / upper
        out.append({
            "feature_set": name, "new_parameter_columns": len(values),
            "dual_column_is_exactly_zero": all(x == 0 for x in values),
            "dual_L1_exact": encode(l1), "dual_L2_squared_exact": encode(square),
            "dual_L2_up128": encode(upper),
            "actual_theta_Linf_necessary_lower_bound_at_reference_margin":
                None if lower_linf is None else encode(lower_linf),
            "actual_theta_L2_necessary_lower_bound_at_reference_margin":
                None if lower_l2 is None else encode(lower_l2),
            "positive_margin_excluded_by_this_inherited_witness":
                all(x == 0 for x in values),
            "feasibility_or_quality_established": False,
        })
    return out

