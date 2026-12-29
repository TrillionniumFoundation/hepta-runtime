"""Bounded integer model of proposed HIA finite binary64 linear arithmetic.
No host floating-point arithmetic is used. This model is not native execution.
"""
MASK = (1 << 52) - 1
SIGN = 1 << 63
MAG = SIGN - 1
EXP = 2047
INVALID = 0x7ff8000000000001
OVERFLOW = 0x7ff8000000000002
INTERNAL = 0x7ff8000000000003

def finite(x):
    return ((x >> 52) & EXP) != EXP

def shr_jam(x, n):
    assert 0 <= x < 1 << 64 and n >= 0
    if n == 0:
        return x
    if n >= 64:
        return int(x != 0)
    return (x >> n) | int((x & ((1 << n) - 1)) != 0)

def round_pack(sign, exp, sig):
    if not (sign in (0, 1) and -1125 <= exp <= 3070 and 0 <= sig < 1 << 57):
        return INTERNAL
    if sig == 0:
        return sign << 63
    if sig >= 1 << 56:
        sig = shr_jam(sig, 1)
        exp += 1
    else:
        while sig < 1 << 55 and exp > 1:
            sig <<= 1
            exp -= 1
    if exp < 1:
        sig = shr_jam(sig, 1 - exp)
        exp = 1
    m, rem = sig >> 3, sig & 7
    m += int(rem > 4 or (rem == 4 and (m & 1) != 0))
    if m >= 1 << 53:
        m >>= 1
        exp += 1
    if exp >= 2047:
        return OVERFLOW
    encoded_exp = 0 if exp == 1 and m < 1 << 52 else exp
    return (sign << 63) | (encoded_exp << 52) | (m & MASK)

def decode(x):
    e = (x >> 52) & EXP
    m = (x & MASK) | ((1 << 52) if e else 0)
    return max(e, 1), m

def add(a, b):
    if not (finite(a) and finite(b)):
        return INVALID
    if (a & MAG) < (b & MAG):
        a, b = b, a
    ea, ma = decode(a)
    eb, mb = decode(b)
    aa = ma << 3
    bb = shr_jam(mb << 3, ea - eb)
    same = ((a ^ b) & SIGN) == 0
    sig = aa + bb if same else aa - bb
    sign = 0 if sig == 0 and not same else a >> 63
    return round_pack(sign, ea, sig)

def product53(a, b):
    assert 1 << 52 <= a < 1 << 53 and 1 << 52 <= b < 1 << 53
    lowmask = (1 << 32) - 1
    a0, a1 = a & lowmask, a >> 32
    b0, b1 = b & lowmask, b >> 32
    p0, p1, p2, p3 = a0*b0, a0*b1, a1*b0, a1*b1
    assert all(0 <= p < 1 << 64 for p in (p0,p1,p2,p3))
    mid = (p0 >> 32) + (p1 & lowmask) + (p2 & lowmask)
    low = (p0 & lowmask) | ((mid & lowmask) << 32)
    high = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32)
    assert 0 <= mid < 3 << 32 and 1 << 40 <= high < 1 << 42
    assert 0 <= low < 1 << 64
    return high, low

def mul(a, b):
    if not (finite(a) and finite(b)):
        return INVALID
    sign = (a ^ b) >> 63
    ea, ma = decode(a)
    eb, mb = decode(b)
    if ma == 0 or mb == 0:
        return sign << 63
    while ma < 1 << 52:
        ma <<= 1
        ea -= 1
    while mb < 1 << 52:
        mb <<= 1
        eb -= 1
    high, low = product53(ma, mb)
    top = int(high >= 1 << 41)
    shift = 49 + top
    sig = (high << (64 - shift)) | (low >> shift)
    sig |= int((low & ((1 << shift) - 1)) != 0)
    exp = ea + eb - 1023 + top
    return round_pack(sign, exp, sig)

def compare(a, b):
    if not (finite(a) and finite(b)):
        return INVALID
    if (a & MAG) == (b & MAG) == 0 or a == b:
        return 1
    sa, sb = a >> 63, b >> 63
    if sa != sb:
        return 0 if sa else 2
    if sa:
        return 0 if (a & MAG) > (b & MAG) else 2
    return 0 if (a & MAG) < (b & MAG) else 2

def result(op, a, b):
    assert op in ('add', 'mul', 'compare')
    assert type(a) is type(b) is int and 0 <= a < 1 << 64 and 0 <= b < 1 << 64
    value = globals()[op](a, b)
    status = {INVALID:1, OVERFLOW:2, INTERNAL:4}.get(value, 0)
    return {'status':status, 'word':value if status == 0 else None}
