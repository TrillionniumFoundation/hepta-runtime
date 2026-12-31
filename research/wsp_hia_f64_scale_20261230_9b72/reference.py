"""Independent integer oracle using full integers, not candidate limb logic."""
SIGN = 1 << 63
FRAC = (1 << 52) - 1
ABS = SIGN - 1
ONE = 0x3FF0000000000000
QNAN = 0x7FF8000000000000

def checked_words(args):
    if len(args) != 2 or any(type(x) is not int or not 0 <= x < (1 << 64) for x in args):
        raise ValueError("exactly two unsigned 64-bit integer words required")
    return args

def admitted(w, k):
    checked_words((w, k))
    return ((w >> 52) & 2047) != 2047 and ((k >> 52) & 2047) != 2047 and \
        (not (k & SIGN) or (k & ABS) == 0) and (k & ABS) <= ONE

def decode(word):
    exponent = (word >> 52) & 2047
    significand = (word & FRAC) + ((1 << 52) if exponent else 0)
    return significand, max(exponent, 1) - 1075

def round_power(integer, shift):
    if shift <= 0:
        return integer << (-shift)
    quotient, remainder = divmod(integer, 1 << shift)
    twice = remainder * 2
    divisor = 1 << shift
    return quotient + int(twice > divisor or (twice == divisor and quotient % 2 == 1))

def exact_product(w, k):
    if not admitted(w, k):
        return QNAN
    sign = (w ^ k) & SIGN
    a, ae = decode(w)
    b, be = decode(k)
    product = a * b
    if product == 0:
        return sign
    exponent = ae + be
    highest = product.bit_length() - 1 + exponent
    if highest < -1022:
        magnitude = round_power(product, -1074 - exponent)
    else:
        rounded = round_power(product, product.bit_length() - 53)
        if rounded == 1 << 53:
            rounded >>= 1
            highest += 1
        assert -1022 <= highest <= 1023
        magnitude = ((highest + 1023) << 52) | (rounded - (1 << 52))
    assert magnitude < 0x7FF0000000000000
    return magnitude | sign
