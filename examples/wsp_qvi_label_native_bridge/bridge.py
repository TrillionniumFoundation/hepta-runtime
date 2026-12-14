"""Normalize supplied exact head margins for the frozen WSP28 HIA kernel.

No model loading, edit search, artifact promotion, or full-forward claim.
"""
from __future__ import annotations
from dataclasses import dataclass
from fractions import Fraction as F
import hashlib

MAX_COORDINATES = 90
MAX_INPUT_BITS = 4096


def _fraction(value):
    if not isinstance(value, F):
        raise TypeError("explicit Fraction required")
    if max(abs(value.numerator).bit_length(), value.denominator.bit_length()) > MAX_INPUT_BITS:
        raise ValueError("fraction exceeds resource bound")
    return value


def _power_two_cover(value):
    if value < 1:
        raise ValueError("normalization cover must be at least one")
    k = max(0, value.numerator.bit_length() - value.denominator.bit_length())
    s = F(1 << k)
    if s < value:
        s *= 2
    assert s >= value and (s == 1 or s / 2 < value)
    return s


@dataclass(frozen=True)
class AffineMargin:
    parent_margin: F
    coefficients: tuple[F, ...]
    serialized_delta: tuple[F, ...]
    required_margin: F = F(0)
    strict: bool = False


def normalize(row, api):
    """The kernel evaluates rhs-a*d = (m+c*delta-tau)/(16*s)."""
    if not isinstance(row, AffineMargin):
        raise TypeError("AffineMargin required")
    if not isinstance(row.coefficients, tuple) or not isinstance(row.serialized_delta, tuple):
        raise TypeError("immutable tuples required")
    n = len(row.coefficients)
    if not 1 <= n <= MAX_COORDINATES or n != len(row.serialized_delta):
        raise ValueError("coordinate count/shape outside declared domain")
    if type(row.strict) is not bool:
        raise TypeError("strict flag must be a bool")
    m, tau = _fraction(row.parent_margin), _fraction(row.required_margin)
    c = tuple(_fraction(x) for x in row.coefficients)
    delta = tuple(_fraction(x) for x in row.serialized_delta)
    if any(abs(x) > 1 for x in delta):
        raise ValueError("serialized coordinate delta exceeds radius one")
    scale = _power_two_cover(max((F(1), abs(m-tau)/256, *(abs(x) for x in c))))
    # A strict pass requires the smallest positive kernel-grid slack.
    # A refusal remains inconclusive, including rounding loss at tiny margins.
    margin = F(1, 1 << 58) if row.strict else F(0)
    normalized = api.point_row(tuple(-x/scale for x in c),
        tuple(x/16 for x in delta), (m-tau)/(16*scale), margin)
    api.validate_source(normalized)
    slack = m + sum((x*d for x,d in zip(c,delta,strict=True)), F(0)) - tau
    return normalized, scale, slack


def verify(row, api, native):
    normalized, scale, exact_slack = normalize(row, api)
    packet = api.encode_row(normalized)
    output = native.apply(packet)
    lower, upper = output["lower"]*(16*scale), output["upper"]*(16*scale)
    if not lower <= exact_slack <= upper:
        raise AssertionError("native enclosure excludes supplied exact affine slack")
    passed = output["accepted"]
    if passed and (lower <= 0 if row.strict else lower < 0):
        raise AssertionError("acceptance contradicts requested strictness")
    return {"certificate":"CERTIFIED" if passed else "NOT_CERTIFIED",
        "strict":row.strict, "coordinates":len(row.coefficients),
        "normalization_scale":scale, "original_slack_lower":lower,
        "original_slack_upper":upper, "exact_supplied_affine_slack":exact_slack,
        "packet_sha256":hashlib.sha256(packet).hexdigest(),
        "packet_bytes":len(packet),
        "scope":"supplied exact affine row; no full forward, CE, Brier, provenance, or rollout proof"}
