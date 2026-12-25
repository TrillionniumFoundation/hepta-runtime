"""Independent general-box integer predicate and exact hinge extrema."""
from fractions import Fraction as F

WORD_MAX = (1 << 64) - 1


def valid(p, fee, eta, scale):
    if any(type(x) is not int or not 0 <= x <= WORD_MAX for x in (p, fee, eta)):
        raise ValueError('arguments must be exact u64 words')
    return 0 <= p <= scale and fee <= 2 * scale and eta <= 2 * scale


def general_integer(p, fee, eta, scale):
    if not valid(p, fee, eta, scale):
        return 7
    ph, fh, eh = min(p + 1, scale), min(fee + 1, 2 * scale), min(eta + 1, 2 * scale)
    endpoints = [abs(2 * p - scale), abs(2 * ph - scale)]
    amin = 0 if 2 * p <= scale <= 2 * ph else min(endpoints)
    amax = max(endpoints)
    zlo, zhi = fee - eh, fh - eta
    def left(a, z): return (7 * a - 5 * scale) * scale + 5 * (a - scale) * z
    def right(a, z): return (7 * a - 5 * scale) * scale + 5 * (a + scale) * z
    stop = left(amax, zlo) < 0 and right(amax, zhi) < 0
    trade = amin > 0 and (7 * amin > 5 * scale or left(amin, zhi) > 0 or right(amin, zlo) > 0)
    if stop and trade: raise AssertionError('strict classifications overlap')
    if trade: return 5 if 2 * p > scale else 4
    return 0 if stop else 6


def hinge_value(a, z):
    um, u0, up = max(F(0), z - 1), max(F(0), z), max(F(0), z + 1)
    return a * (2 + 5 * (up - um)) - 5 * (um + up - 2 * u0)


def fraction_extrema(p, fee, eta, scale):
    if not valid(p, fee, eta, scale):
        return {'action': 7, 'minimum': None, 'maximum': None, 'vertices': 0}
    plo, phi = F(p, scale), min(F(p + 1, scale), F(1))
    flo, fhi = F(fee, scale), min(F(fee + 1, scale), F(2))
    elo, ehi = F(eta, scale), min(F(eta + 1, scale), F(2))
    av = [abs(2 * plo - 1), abs(2 * phi - 1)]
    if plo <= F(1, 2) <= phi: av.append(F(0))
    av = sorted(set([min(av), max(av)]))
    zlo, zhi = flo - ehi, fhi - elo
    zv = sorted(set([zlo, zhi] + [F(x) for x in [-1, 0, 1] if zlo <= x <= zhi]))
    values = [hinge_value(a, z) for a in av for z in zv]
    low, high = min(values), max(values)
    if high < 0: action = 0
    elif low > 0:
        if not (phi < F(1, 2) or plo > F(1, 2)): raise AssertionError('positive trade has no fixed direction')
        action = 4 if phi < F(1, 2) else 5
    else: action = 6
    return {'action': action, 'minimum': low, 'maximum': high, 'vertices': len(values)}


def old_error_gate(p, fee, eta, scale):
    if not valid(p, fee, eta, scale): return 7
    value = hinge_value(abs(F(2 * p, scale) - 1), F(fee - eta, scale))
    if value > F(44, scale): return 5 if 2 * p > scale else 4
    if value < -F(44, scale): return 0
    return 6
