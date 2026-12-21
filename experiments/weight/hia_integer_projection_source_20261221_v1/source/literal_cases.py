"""Fixed proposed52-case matrix. No source/reference/native call on import.

Expected integers below are predeclared mathematical boundary values; these
cases are not an actual qualification result and have not been instantiated.
"""
K = 0x7f7fffff
M = 0xfefffffe
U = 0xffffffffffffffff
STICKY = 1 << 24

DIVISION_CASES = (
    ("zero_denominator", (0, 0, 0, 0), 0x8100000000000000),
    ("zero_denominator_nonzero_n", (1, 1, 0, 0), 0x8100000000000000),
    ("zero_numerator", (0, 0, 0, 1), 0),
    ("one_exact", (0, 1, 0, 1), 1),
    ("nine_halves", (0, 9, 0, 2), STICKY | 4),
    ("maximum24_quotient", (0, 0xffffff, 0, 1), 0xffffff),
    ("quotient_bit24_refused", (0, 0x1000000, 0, 1), 0x8200000000000000),
    ("two_limb_exact", (1, 0, 0, 0x8000000000000000), 2),
    ("subtraction_low_borrow", (1, 0, 0, 0x8000000000000001), STICKY | 1),
    ("maximum128_equal", (U, U, U, U), 1),
    ("high_shift_discard", (U, U, 0x8000000000000000, 0), STICKY | 1),
    ("maximum24_with104bit_remainder", (U, U, 0x10000000000, 0), STICKY | 0xffffff),
    ("large_denominator_small_n", (0, 1, 0x8000000000000000, 0), STICKY),
    ("power104_equal", (0x10000000000, 0, 0x10000000000, 0), 1),
    ("maximum64_equal", (0, U, 0, U), 1),
    ("large_quotient_refused", (1, 0, 0, 3), 0x8200000000000000),
)

# name, magnitude, denominator, exponent, negative, closed, direction,
# input lower/upper, expected lower/upper. None is the canonical empty set.
# Directions0/1 mean GE/LE. Numerical zero has a single rank.
PROJECTION_CASES = (
    ("zero_closed_ge", 0, 1, 0, 0, 1, 0, 0, M, (K, M)),
    ("zero_open_ge", 0, 1, 0, 0, 0, 0, 0, M, (K + 1, M)),
    ("negative_zero_closed_le", 0, 1, 0, 1, 1, 1, 0, M, (0, K)),
    ("negative_zero_open_le", 0, 1, 0, 1, 0, 1, 0, M, (0, K - 1)),
    ("minsub_positive_closed_ge", 1, 1, -149, 0, 1, 0, 0, M, (K + 1, M)),
    ("minsub_positive_open_ge", 1, 1, -149, 0, 0, 0, 0, M, (K + 2, M)),
    ("minsub_negative_closed_ge", 1, 1, -149, 1, 1, 0, 0, M, (K - 1, M)),
    ("minsub_negative_open_ge", 1, 1, -149, 1, 0, 0, 0, M, (K, M)),
    ("halfsub_positive_closed_ge", 1, 1, -150, 0, 1, 0, 0, M, (K + 1, M)),
    ("halfsub_negative_closed_ge", 1, 1, -150, 1, 1, 0, 0, M, (K, M)),
    ("halfsub_positive_closed_le", 1, 1, -150, 0, 1, 1, 0, M, (0, K)),
    ("halfsub_negative_open_le", 1, 1, -150, 1, 0, 1, 0, M, (0, K - 1)),
    ("minnormal_positive_closed_ge", 1, 1, -126, 0, 1, 0, 0, M, (K + 0x800000, M)),
    ("minnormal_positive_open_le", 1, 1, -126, 0, 0, 1, 0, M, (0, K + 0x800000 - 1)),
    ("one_closed_ge", 1, 1, 0, 0, 1, 0, 0, M, (K + 0x3f800000, M)),
    ("one_open_ge", 1, 1, 0, 0, 0, 0, 0, M, (K + 0x3f800001, M)),
    ("negative_one_closed_le", 1, 1, 0, 1, 1, 1, 0, M, (0, K - 0x3f800000)),
    ("negative_one_open_le", 1, 1, 0, 1, 0, 1, 0, M, (0, K - 0x3f800000 - 1)),
    ("one_third_ge", 1, 3, 0, 0, 1, 0, 0, M, (K + 0x3eaaaaab, M)),
    ("negative_one_third_ge", 1, 3, 0, 1, 1, 0, 0, M, (K - 0x3eaaaaaa, M)),
    ("binade_upward_carry", 0x1ffffff, 0x2000000, 0, 0, 1, 0, 0, M, (K + 0x3f800000, M)),
    ("exact_predecessor_one_le", 0xffffff, 0x1000000, 0, 0, 1, 1, 0, M, (0, K + 0x3f7fffff)),
    ("maxfinite_closed_ge", 0xffffff, 1, 104, 0, 1, 0, 0, M, (M, M)),
    ("maxfinite_open_ge", 0xffffff, 1, 104, 0, 0, 0, 0, M, None),
    ("above_max_le", 0xffffff, 1, 105, 0, 1, 1, 0, M, (0, M)),
    ("below_negative_max_ge", 0xffffff, 1, 105, 1, 1, 0, 0, M, (0, M)),
    ("maximum_positive_scale_ge", U, 1, 512, 0, 1, 0, 0, M, None),
    ("minimum_negative_scale_ge", 1, U, -512, 1, 1, 0, 0, M, (K, M)),
    ("singleton_domain_closed", 1, 1, 0, 0, 1, 0, K, K + 0x3f800000, (K + 0x3f800000, K + 0x3f800000)),
    ("singleton_domain_open", 1, 1, 0, 0, 0, 0, K, K + 0x3f800000, None),
    ("below_negative_max_le", 0xffffff, 1, 105, 1, 1, 1, 0, M, None),
)

RAW_PROJECTION_REFUSALS = (
    ("zero_denominator", (1, 0, 512, 0, M), 0xffffffff00000001),
    ("reserved_control_bit", (1, 1, 16384, 0, M), 0xffffffff00000002),
    ("scale_code_outside1024", (1, 1, 1025, 0, M), 0xffffffff00000002),
    ("inverted_domain", (1, 1, 512, 1, 0), 0xffffffff00000003),
    ("nonfinite_numeric_rank", (1, 1, 512, 0, M + 1), 0xffffffff00000003),
)
