"""A new exact F64 step budget; never calls the F32 nine-limb budget."""
from f64_layout import *
from f64_codec import need, u64

def grid_integer(word):
    word = u64(word)
    exponent = (word >> 52) & 2047
    fraction = word & ((1 << 52) - 1)
    need(exponent != 2047, "finite F64 word for exact norm")
    magnitude = fraction if exponent == 0 else ((1 << 52) | fraction) << (exponent - 1)
    return -magnitude if word & SIGN else magnitude

def check_Q_step(before, after, numerator, denominator):
    need(len(before) == len(after) == Q_WORDS, "exact Q147 budget extent")
    need(type(numerator) is int and 0 <= numerator and numerator.bit_length() <= 8192,
         "bounded nonnegative exact squared step numerator")
    need(type(denominator) is int and denominator > 0 and denominator.bit_length() <= 8192,
         "bounded positive exact squared step denominator")
    total = 0
    for a, b in zip(before, after):
        need((u64(a) & MAG) <= WEIGHT_CAP and (u64(b) & MAG) <= WEIGHT_CAP,
             "same 2**500 weight bound as native head/patch")
        delta = grid_integer(b) - grid_integer(a)
        total += delta * delta
    # For even unrestricted finite F64, 147 squared differences need <4206 bits.
    # 66 u64 limbs (4224 bits) are a conservative explicit arithmetic envelope.
    need(total.bit_length() <= 4224, "exact F64 accumulator capacity")
    within = total * denominator <= numerator << 2148
    return {"schema": "hepta.weight.exact-f64-Q147-step-squared.v1",
            "within_budget": within, "sum_grid_squared": str(total),
            "grid_squared_denominator_power_of_two": 2148,
            "budget_numerator": str(numerator), "budget_denominator": str(denominator),
            "checked_parameters": Q_WORDS, "arithmetic": "bounded exact integers",
            "old_F32_budget_reused": False, "new_parent_radius4_claim": False}
