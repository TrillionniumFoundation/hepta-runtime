"""Unexecuted independent integer reference for the proposed HIA gate.

Projection uses binary search of numeric F32 ranks and exact integer cross
products. It does not reuse native binade selection, grid packing or division.
"""
K32 = 0x7f7fffff
MAX_RANK = 2 * K32
U64 = (1 << 64) - 1


def div24_u128(nh, nl, dh, dl):
    if any(type(x) is not int or not 0 <= x <= U64 for x in (nh, nl, dh, dl)):
        raise ValueError("host ABI argument outside u64")
    numerator, denominator = (nh << 64) | nl, (dh << 64) | dl
    if denominator == 0:
        return 0x8100000000000000
    quotient, remainder = divmod(numerator, denominator)
    if quotient >= 1 << 24:
        return 0x8200000000000000
    return quotient | (int(remainder != 0) << 24)


def units149(rank):
    magnitude = K32 - rank if rank < K32 else rank - K32
    exponent, fraction = magnitude >> 23, magnitude & 0x7fffff
    value = fraction if exponent == 0 else ((1 << 23) | fraction) << (exponent - 1)
    return -value if rank < K32 else value


def project64(magnitude, denominator, control, lower, upper):
    args = (magnitude, denominator, control, lower, upper)
    if any(type(x) is not int or not 0 <= x <= U64 for x in args):
        raise ValueError("host ABI argument outside u64")
    if denominator == 0:
        return 0xffffffff00000001
    scale_code = control & 2047
    if control > 16383 or scale_code > 1024:
        return 0xffffffff00000002
    if lower > upper or upper > MAX_RANK:
        return 0xffffffff00000003
    negative, closed, direction = (control >> 11) & 1, (control >> 12) & 1, (control >> 13) & 1
    numerator = -magnitude if negative else magnitude
    exponent = scale_code - 512
    if exponent >= 0:
        numerator <<= exponent
    else:
        denominator <<= -exponent
    target = numerator << 149

    def accepted(rank):
        exact = units149(rank) * denominator
        if direction == 0:
            return exact >= target if closed else exact > target
        return exact <= target if closed else exact < target

    # At most32 monotone rank comparisons; the native implementation has no
    # rank bisection and instead computes the exact grid quotient/remainder.
    left, right = lower, upper
    if direction == 0:
        boundary = upper + 1
        while left <= right:
            midpoint = (left + right) // 2
            if accepted(midpoint):
                boundary, right = midpoint, midpoint - 1
            else:
                left = midpoint + 1
        return 1 if boundary > upper else (upper << 32) | boundary
    boundary = lower - 1
    while left <= right:
        midpoint = (left + right) // 2
        if accepted(midpoint):
            boundary, left = midpoint, midpoint + 1
        else:
            right = midpoint - 1
    return 1 if boundary < lower else (boundary << 32) | lower
