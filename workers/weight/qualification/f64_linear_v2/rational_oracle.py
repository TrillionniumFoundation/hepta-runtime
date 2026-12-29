"""Independent exact-rational binary64 oracle; no integer-model imports."""
from fractions import Fraction

def decode(word):
    assert type(word) is int and 0 <= word < 1 << 64
    exp, frac = (word >> 52) & 2047, word & ((1 << 52) - 1)
    if exp == 2047:
        return None
    if exp:
        mantissa, shift = (1 << 52) + frac, exp - 1075
    else:
        mantissa, shift = frac, -1074
    value = Fraction(mantissa << shift) if shift >= 0 else Fraction(mantissa, 1 << -shift)
    return -value if word >> 63 else value

def nearest_even(numerator, denominator):
    q, r = divmod(numerator, denominator)
    return q + int(2*r > denominator or (2*r == denominator and q % 2 == 1))

def scaled_round(value, shift):
    n, d = value.numerator, value.denominator
    return nearest_even(n << shift, d) if shift >= 0 else nearest_even(n, d << -shift)

def encode(value, zero_sign):
    if value == 0:
        return {'status':0, 'word':zero_sign << 63}
    sign = int(value < 0)
    value = abs(value)
    e = value.numerator.bit_length() - value.denominator.bit_length()
    below = value.numerator < (value.denominator << e) if e >= 0 else (value.numerator << -e) < value.denominator
    if below:
        e -= 1
    if e < -1022:
        m = scaled_round(value, 1074)
        assert 0 <= m <= 1 << 52
        return {'status':0, 'word':(sign << 63) | m}
    m = scaled_round(value, 52 - e)
    assert 1 << 52 <= m <= 1 << 53
    if m == 1 << 53:
        m >>= 1
        e += 1
    if e > 1023:
        return {'status':2, 'word':None}
    return {'status':0, 'word':(sign << 63) | ((e + 1023) << 52) | (m - (1 << 52))}

def result(op, a, b):
    x, y = decode(a), decode(b)
    if x is None or y is None:
        return {'status':1, 'word':None}
    if op == 'compare':
        return {'status':0, 'word':0 if x < y else 2 if x > y else 1}
    if op == 'add':
        return encode(x + y, int(a == b == (1 << 63)))
    if op == 'mul':
        return encode(x * y, (a ^ b) >> 63)
    raise ValueError('unknown operation')
