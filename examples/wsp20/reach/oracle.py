"""Exact rational oracle, used for tests and archival comparisons only."""
from fractions import Fraction as F
from itertools import product

import numpy as np

from gate import Q

G = F(15, 16)


def exact(x):
    return F(x) if isinstance(x, (F, int)) else F(float(x))


def clip(x):
    return min(F(4), max(F(-4), x))


def peak(values, odds, brute):
    if not odds:
        return max(values)
    if brute:
        return max(sum(w * v for w, v in zip(weights, values)) / sum(weights)
                   for weights in product((1, odds), repeat=len(values)))
    # Sort both directions explicitly. The native code uses the symmetry of the levels.
    ordered = sorted(values, reverse=True)
    return max((odds * sum(ordered[:i]) + sum(ordered[i:])) /
               (len(ordered) + i * (odds - 1)) for i in range(len(ordered) + 1))


def rational(policy, fee, observations, odds=0, *, brute=False):
    beta = [exact(v) for v in policy["beta"]]
    levels = [exact(v) for v in policy["M"]]
    alpha = exact(np.asarray(policy["alpha"]).item())
    central = sum(beta[2:5])
    mag = abs(sum(clip(m) * b for m, b in zip(levels, beta)))
    total = alpha + sum(beta)
    raw = [(exact(fee), F(0))]
    for j, spread in observations:
        row = policy["V"][j]
        for b in (1, 2):
            raw.append((exact(spread) + exact(fee) - G * exact(row[b-1]), G * exact(row[b])))
    for x, wait in raw:
        scores = []
        for sign in (1, -1):
            u = [clip(sign * m - x) for m in levels]
            h = peak(u, odds, brute)
            scores.append(sum(b * v for b, v in zip(beta, u)) + alpha * h - wait)
        credit = alpha * h - wait
        tv = max(F(0), -min(scores) / 8)
        level = None
        if 0 < x < 2 and sum(beta):
            if credit >= 0:
                required = central - credit / x
                if required > 0:
                    tv = max(tv, required, (mag + 2 * required) / 8)
            if h > 0 and h * total >= wait:
                bias = (mag + central * x) / sum(beta)
                level = (total * bias + wait) / (h + bias)
        yield (*scores, tv, level, credit, x, wait)


def verify(policy, fee, rows, report, odds=0, *, brute=False):
    checks = list(rational(policy, fee, rows, odds, brute=brute))
    measured = [report.zero_spread, *report.bounds.reshape(-1, 7)]
    margin_gap = tv_gap = alpha_gap = F(0)
    for row, sample in zip(measured, checks, strict=True):
        lower, upper, plower, pupper, tv, alpha, credit = [F(int(v), Q) for v in row]
        call, put, tv_exact, alpha_exact, available, x, _ = sample
        assert lower <= call <= upper and plower <= put <= pupper
        assert upper - call <= F(41, Q) and pupper - put <= F(41, Q)
        assert credit >= available
        margin_gap = max(margin_gap, upper - call, pupper - put, call - lower, put - plower)
        # Near a geometry boundary the generic bound alone is guaranteed.
        if 0 < x < 2 and available >= 0:
            assert tv <= tv_exact
            tv_gap = max(tv_gap, tv_exact - tv)
        if alpha_exact is not None and alpha >= 0:
            assert alpha <= alpha_exact
            alpha_gap = max(alpha_gap, alpha_exact - alpha)
    assert margin_gap <= F(41, Q)
    return checks, dict(margin=float(margin_gap), tv=float(tv_gap), alpha=float(alpha_gap))
