"""Fixed artificial roster; independent wide-integer point and breakpoint oracle."""
from itertools import product
S, B, MASK = 1 << 32, 1 << 60, (1 << 64) - 1

def encode(value):
    return value & MASK

def rounded_product(discount, future):
    numerator = discount * future
    quotient, remainder = divmod(abs(numerator), S)
    if 2 * remainder > S or (2 * remainder == S and quotient % 2):
        quotient += 1
    return -quotient if numerator < 0 else quotient

def valid_domain(x):
    il, ih, d, u, up, eta, lo, hi = x
    return (all(type(v) is int for v in x) and -B <= lo <= hi <= B and -B <= eta <= B
        and 0 <= d <= S and lo <= u <= hi and lo <= up <= hi
        and lo <= il <= ih <= hi and lo <= il + eta <= ih + eta <= hi)

def point_difference(i, d, u, up, eta, lo, hi):
    old = min(hi, max(lo, i + rounded_product(d, u)))
    new = min(hi, max(lo, i + eta + rounded_product(d, up)))
    return new - old

def independent_extrema(x):
    if not valid_domain(x):
        return None
    il, ih, d, u, up, eta, lo, hi = x
    old_shift, new_shift = rounded_product(d, u), eta + rounded_product(d, up)
    points = {il, ih}
    # Check every breakpoint of the two clipped affine functions and adjacent
    # integer points, not the native overlap/peak formula.
    for point in (lo - old_shift, hi - old_shift, lo - new_shift, hi - new_shift):
        for adjacent in (point - 1, point, point + 1):
            points.add(max(il, min(ih, adjacent)))
    ordered = sorted(points)
    values = [point_difference(i, d, u, up, eta, lo, hi) for i in ordered]
    return {'lower': min(values), 'upper': max(values), 'checked_points': ordered,
            'point_oracle_calls': len(ordered)}

def roster():
    rows = []
    intervals = ((-2, -2), (-2, 2), (0, 0), (2, 2))
    pairs = ((0, 0, 0), (-3, 3, 0), (3, -3, 1), (-3, 3, -1))
    discounts = (0, 1, S // 2 - 1, S // 2, S // 2 + 1, S)
    for (il, ih), (u, up, eta), d in product(intervals, pairs, discounts):
        rows.append(('small_full_integer_interval', (il, ih, d, u, up, eta, -8, 8)))
    edges = (
        (-B, B, 0, -B, B, 0, -B, B), (-B, B, S, -B, B, 0, -B, B),
        (-B, B, S // 2, -B, B, 0, -B, B), (-B, 0, S, -B, B, B, -B, B),
        (0, B, S, B, -B, -B, -B, B), (-B, 0, S // 2, B, -B, B, -B, B),
        (0, B, S // 2, -B, B, -B, -B, B),
        (-B, -B + 4, S, -B, -B + 4, 0, -B, -B + 4),
        (B - 4, B, S, B - 4, B, 0, B - 4, B),
        (-B, -B, S, -B, -B, 0, -B, -B), (B, B, 0, B, B, 0, B, B),
        (0, 0, S // 2, 0, 0, 0, 0, 0),
        (-B, -B, S, B, -B, B, -B, B), (B, B, S, -B, B, -B, -B, B),
        (-7, -3, S // 2, -7, -1, 2, -7, -1), (1, 5, S // 2, 1, 7, 2, 1, 7),
        (-1, 0, S // 2, -1, 1, 1, -1, 1), (0, 1, S // 2, 1, -1, -1, -1, 1),
        (-2, 2, S - 1, -B, B, 0, -B, B), (-2, 2, 1, -B, B, 0, -B, B),
    )
    rows.extend(('finite_domain_edge', x) for x in edges)
    invalid = (
        (0, 0, S + 1, 0, 0, 0, -1, 1), (0, 0, 0, 0, 0, 0, 1, -1),
        (0, 0, 0, 0, 0, 0, -B - 1, B), (0, 0, 0, 0, 0, 0, -B, B + 1),
        (0, 0, 0, 0, 0, B + 1, -B, B), (0, 0, 0, -2, 0, 0, -1, 1),
        (0, 0, 0, 0, 2, 0, -1, 1), (1, 0, 0, 0, 0, 0, -1, 1),
        (-2, 0, 0, 0, 0, 0, -1, 1), (0, 2, 0, 0, 0, 0, -1, 1),
        (-1, 0, 0, 0, 0, -1, -1, 1), (0, 1, 0, 0, 0, 1, -1, 1),
    )
    rows.extend(('invalid_guard_domain', x) for x in invalid)
    assert len(rows) == 128
    return rows
