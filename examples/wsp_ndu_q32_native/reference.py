"""Independent Fraction oracle: no limb arithmetic, unsigned wrap or native code."""
from fractions import Fraction as F
import contract as c


def nearest_even(value):
    """Floor-based rule also covers negative ties independently of sign-magnitude."""
    if not isinstance(value, F):
        raise TypeError("explicit Fraction required")
    q = value.numerator // value.denominator
    r = value.numerator - q * value.denominator
    if 2*r > value.denominator or (2*r == value.denominator and q % 2):
        q += 1
    return q


def evaluate(path):
    values = [0] * (len(path.events) + 1)
    values[-1] = path.terminal
    projections = 0
    for index in reversed(range(len(path.events))):
        instant, discount = path.events[index]
        continuation = nearest_even(F(discount * values[index + 1], c.SCALE))
        mathematical_sum = instant + continuation
        projected = min(path.upper, max(path.lower, mathematical_sum))
        projections += int(projected != mathematical_sum)
        values[index] = projected
    return {"events": len(path.events), "projection_count": projections,
            "values_raw": values}


def unrounded_clipped_values(path):
    """Same stored inputs and clipping, but no per-product Q32 quantization."""
    values = [F(0)] * (len(path.events) + 1)
    values[-1] = F(path.terminal)
    for index in reversed(range(len(path.events))):
        instant, discount = path.events[index]
        raw = F(instant) + F(discount, c.SCALE) * values[index + 1]
        values[index] = min(F(path.upper), max(F(path.lower), raw))
    return values


def check_accumulated_error(path, observed_raw):
    exact = unrounded_clipped_values(path)
    n = len(path.events)
    errors = [abs(F(x) - y) / c.SCALE for x, y in zip(observed_raw, exact, strict=True)]
    for index, error in enumerate(errors):
        if error > F(n - index, 2 * c.SCALE):
            raise AssertionError("registered clipped-recursion rounding bound violated")
    return {"relative_to_same_real_clipped_recursion": True,
            "all_event_error_bounds_passed": True,
            "initial_error_bound": str(F(n, 2 * c.SCALE)),
            "largest_observed_error_as_float_diagnostic": float(max(errors))}
