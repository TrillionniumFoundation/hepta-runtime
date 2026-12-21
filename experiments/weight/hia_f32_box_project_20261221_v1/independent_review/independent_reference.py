"""Exact independent box oracle: exponent arithmetic, no rank search or models."""
from fractions import Fraction as Q


MAX32 = 0x7F7FFFFF


def decode(word, width):
    if type(word) is not int or not 0 <= word < (1 << width):
        raise ValueError("storage word")
    if width not in (32, 64):
        raise ValueError("width")
    mb, eb, bias = (23, 8, 127) if width == 32 else (52, 11, 1023)
    exponent = (word >> mb) & ((1 << eb) - 1)
    fraction = word & ((1 << mb) - 1)
    if exponent == (1 << eb) - 1:
        raise ValueError("nonfinite")
    significand = fraction + ((1 << mb) if exponent else 0)
    power = exponent - bias - mb if exponent else 1 - bias - mb
    result = Q(significand << power) if power >= 0 else Q(significand, 1 << (-power))
    return -result if word >> (width - 1) else result


MAX_VALUE = decode(MAX32, 32)


def floor_log2(value):
    assert value > 0
    exponent = value.numerator.bit_length() - value.denominator.bit_length()
    power = Q(1 << exponent) if exponent >= 0 else Q(1, 1 << (-exponent))
    return exponent - int(value < power)


def positive_floor_word(value):
    assert value >= 0
    if value >= MAX_VALUE:
        return MAX32
    if value < Q(1, 1 << 126):
        scaled = value * (1 << 149)
        return scaled.numerator // scaled.denominator
    exponent = floor_log2(value)
    power = exponent - 23
    scaled = value / (1 << power) if power >= 0 else value * (1 << (-power))
    significand = scaled.numerator // scaled.denominator
    assert 1 << 23 <= significand < 1 << 24
    return ((exponent + 127) << 23) + significand - (1 << 23)


def positive_ceil_word(value):
    assert value >= 0
    if value > MAX_VALUE:
        raise ValueError("empty finite upper tail")
    lower = positive_floor_word(value)
    return lower if decode(lower, 32) == value else lower + 1


def ceil_word(value):
    value = Q(value)
    if value < -MAX_VALUE:
        return MAX32 | 0x80000000
    if value == 0:
        return 0x80000000
    return positive_ceil_word(value) if value > 0 else positive_floor_word(-value) | 0x80000000


def floor_word(value):
    value = Q(value)
    if value > MAX_VALUE:
        return MAX32
    if value == 0:
        return 0
    return positive_floor_word(value) if value > 0 else positive_ceil_word(-value) | 0x80000000


def round_word(value):
    value = Q(value)
    if not -MAX_VALUE <= value <= MAX_VALUE:
        raise ValueError("query outside finite F32 numeric range")
    if value == 0:
        return 0
    lo, hi = floor_word(value), ceil_word(value)
    dl, dh = value - decode(lo, 32), decode(hi, 32) - value
    if dl < dh:
        return lo
    if dh < dl:
        return hi
    assert decode(lo, 32) == decode(hi, 32) or (lo ^ hi) & 1
    return lo if (lo & 1) == 0 else hi


def project(parent_word, eta_word, query_word):
    parent = decode(parent_word, 32)
    eta, query = decode(eta_word, 64), decode(query_word, 64)
    if eta < 0:
        raise ValueError("negative eta")
    ordinary = round_word(query)
    lower, upper = ceil_word(parent - eta), floor_word(parent + eta)
    lv, uv = decode(lower, 32), decode(upper, 32)
    assert parent - eta <= lv <= parent <= uv <= parent + eta
    rv = decode(ordinary, 32)
    stored = lower if rv < lv else upper if rv > uv else ordinary
    assert abs(decode(stored, 32) - parent) <= eta
    return {"lower_word": lower, "upper_word": upper, "rn32_word": ordinary,
            "stored_word": stored, "clipped": stored != ordinary}


def encode_exact64(value):
    """Encode exactly representable fixture dyadics without host float casts."""
    value = Q(value)
    sign = int(value < 0)
    value = abs(value)
    if value == 0:
        return 0
    if value < Q(1, 1 << 1022):
        scaled = value * (1 << 1074)
        assert scaled.denominator == 1 and scaled.numerator < 1 << 52
        word = scaled.numerator
    else:
        exponent = floor_log2(value)
        assert -1022 <= exponent <= 1023
        power = exponent - 52
        scaled = value / (1 << power) if power >= 0 else value * (1 << (-power))
        assert scaled.denominator == 1 and 1 << 52 <= scaled.numerator < 1 << 53
        word = ((exponent + 1023) << 52) + scaled.numerator - (1 << 52)
    result = word | sign << 63
    assert decode(result, 64) == (-value if sign else value)
    return result
