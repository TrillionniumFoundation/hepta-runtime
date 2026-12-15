"""Offline PRICE-only proposal screen for a specified set of v8 states."""
import ctypes as ct
from dataclasses import dataclass
from fractions import Fraction
import math
import operator
from pathlib import Path

import numpy as np

Q = 1 << 29
LEVELS = (-13, -6, -2, 0, 2, 6, 13)
FEE = Fraction(1, 10)
SCOPE = {"other": 0, "price_logits_only": 1}
GOAL = {"other": 0, "call": 1, "put": 2, "both": 3, "either": 4}
DECISIONS = ("review", "prune", "out_of_scope")
ROOT = Path(__file__).resolve().parent
native = ct.CDLL(str(ROOT / "target/reach.so")).w20_reach
native.argtypes = [ct.c_void_p, ct.c_uint64] * 3 + [ct.c_int64] * 3
native.restype = ct.c_uint64


@dataclass(frozen=True)
class Report:
    decision: str
    impossible_mask: int
    monotone_upper: np.ndarray
    zero_spread: np.ndarray
    bounds: np.ndarray


def interval(value):
    # This interface accepts the exact rational or the exact bits of a finite binary float.
    if isinstance(value, (float, np.float32, np.float64)):
        if not math.isfinite(value):
            raise ValueError("nonfinite input")
        v = Fraction.from_float(float(value))
    elif isinstance(value, Fraction):
        v = value
    elif isinstance(value, (int, np.integer)):
        v = Fraction(int(value))
    else:
        raise ValueError("unsupported scalar")
    return math.floor(v * Q), math.ceil(v * Q)


def calibration(d, fee=FEE):
    v = np.asarray(d["V"])
    levels = np.asarray(d["M"])
    beta = np.asarray(d["beta"])
    a = np.asarray(d["alpha"])
    if (v.shape != (4, 3) or beta.shape != (7,) or a.ndim or levels.shape != (7,)
            or not np.array_equal(levels, LEVELS)):
        raise ValueError("expected v8 calibration")
    scalars = (*beta, a.item(), fee, *v.ravel())
    pairs = np.asarray([interval(value) for value in scalars], dtype="<i8")
    return np.concatenate([pairs.ravel(), np.asarray(LEVELS, "<i8")])


def observations(rows):
    data = [(operator.index(slot), *interval(spread)) for slot, spread in rows]
    if not 1 <= len(data) <= 8192:
        raise ValueError("expected one to 8192 states")
    return np.asarray(data, dtype="<i8")


def invoke(policy, rows, result, scope, goal, odds):
    args = []
    for a in (policy, rows, result):
        if not a.flags.c_contiguous or a.dtype != np.dtype("<i8") or a.nbytes > 1 << 20:
            raise ValueError("invalid buffer")
        args.extend((a.ctypes.data, a.nbytes))
    scalars = tuple(map(operator.index, (scope, goal, odds)))
    if not result.flags.writeable or any(v < -(1 << 63) or v >= 1 << 63 for v in scalars):
        raise ValueError("invalid output or scalar")
    return native(*args, *scalars)


def screen(d, rows, *, fee=FEE, scope="other", goal="other", odds=0):
    """Rows contain within-hour slot and spread before fees, with no future payments.

    The caller owns the scope declaration. A review result supplies no approval.
    The finite-odds analysis is diagnostic only.
    """
    policy = calibration(d, fee)
    states = observations(rows)
    result = np.empty(11 + 14 * len(states), dtype="<i8")
    rc = invoke(policy, states, result, SCOPE[scope], GOAL[goal], odds)
    if rc:
        raise ValueError(f"HIA rejected the input ({rc})")
    result.flags.writeable = False
    return Report(DECISIONS[result[3]], int(result[2]), result[:2], result[4:11],
                  result[11:].reshape(-1, 2, 7))


def dispatch(proposal, d=None, rows=None, *, fee=FEE, scope="other", goal="other"):
    """Optionally skip constructing one offline proposal. No trainer or service is attached."""
    if scope != "price_logits_only" or goal not in ("call", "put", "both", "either"):
        return "out_of_scope", proposal()
    try:
        report = screen(d, rows, fee=fee, scope=scope, goal=goal)
    except (KeyError, ValueError, TypeError, OverflowError):
        # A bad input cannot support an impossibility claim.
        return "unverified", proposal()
    if report.decision == "prune":
        return "prune", None
    return report.decision, proposal()
