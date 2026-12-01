#!/usr/bin/env python3
"""Exact independent certificate for the native fixed-profile X83 error bound.

No checkpoint, task label, observed error or fitted tolerance is an input.
Fractions implement the positive-operator envelope in B49_GUARD.md. Outward
256-bit dyadic projection bounds integer growth and preserves all underflow.
"""
from fractions import Fraction as F
from itertools import combinations
import json

N = 33
U = F(1, 2**53)
ETA = F(1, 2**1074)
SCALE = 2**256


def gamma(k):
    return k * U / (1 - k * U)


def down(x):
    return F((x.numerator * SCALE) // x.denominator, SCALE)


def up(x):
    q, r = divmod(x.numerator * SCALE, x.denominator)
    return F(q + bool(r), SCALE)


def bound(observed):
    a, b, e = F(1), F(1), F(0)
    mlo = mhi = F(1)
    rho_lo, rho_hi = 1 - F(1, 2**30), 1 + F(1, 2**30)
    cmin, cmax = F(1, 128), F(1)
    gm, gl, gs, ge = gamma(66), gamma(3), gamma(33), gamma(16)
    dm, dl = 2 * N * N * (1 + gm) * ETA, 3 * (1 + gl) * ETA
    ds, de = N * (1 + gs) * ETA, 16 * (1 + ge) * ETA
    for tick in range(1, 7):
        a, b = down((1 - gm) * a), up((1 + gm) * b)
        e = up((1 + gm) * rho_hi * e + dm)
        mlo, mhi = down(mlo * rho_lo), up(mhi * rho_hi)
        assert F(1, 2) < a <= b < 2 and F(1, 2) < mlo <= mhi < 2
        assert e < F(1, 2**200)
        if tick not in observed:
            continue
        e = up((1 + U) * (b * mhi * dl + ((1 + gl) * cmax + dl) * e) + N * ETA)
        a, b = down((1 - U) * (1 - gl) * a), up((1 + U) * (1 + gl) * b)
        zmin = down(mlo * cmin)
        dlo = (1 - gs) * a - ((1 - gs) * e + ds) / zmin
        dhi = (1 + gs) * b + ((1 + gs) * e + ds) / zmin
        assert zmin > F(1, 256) and dlo > F(1, 2)
        a, b, e = down((1 - U) * a / dhi), up((1 + U) * b / dlo), up((1 + U) * e / (dlo * zmin) + N * ETA)
        mlo = mhi = F(1)
        # These enclosures prove a generous 2^16 intermediate magnitude limit:
        # positive products/sums < 16 and each normalization divisor > 1/512.
        # Thus applying the normal-operation roundoff formula is not circular.
        assert F(1, 2) < a <= b < 2 and e < F(1, 2**200)
    return up(max(1 - a * (1 - ge), b * (1 + ge) - 1, F(0)) * mhi + (1 + ge) * e + de)


def main():
    results = [(bound(observed), observed) for n in range(4) for observed in combinations(range(1, 7), n)]
    worst, at = max(results)
    assert len(results) == 42 and worst < F(1, 2**41)
    print(json.dumps({'status': 'PASS', 'observation_patterns': len(results),
        'worst_observation_ticks': at, 'error_upper_fraction': [str(worst.numerator), str(worst.denominator)],
        'native_error_bound_exact': '1/2199023255552',
        'raw_table_numerical_error_only': True, 'normalized_markov_or_market_error': False}))


if __name__ == '__main__':
    main()
