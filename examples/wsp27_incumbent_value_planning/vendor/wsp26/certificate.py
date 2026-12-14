"""Exact fixed-policy affine-margin certificates; no LP or model execution."""
from fractions import Fraction as F
import hashlib
import json
import math


def finite_fraction(value):
    if isinstance(value, F):
        return value
    if isinstance(value, int):
        return F(value)
    value = float(value)
    if not math.isfinite(value):
        raise ValueError("nonfinite coefficient or witness")
    return F(value)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def exact_rows(matrix, width=None):
    rows = []
    for row in matrix:
        values = [finite_fraction(x) for x in row]
        if width is None:
            width = len(values)
        if not width or len(values) != width:
            raise ValueError("nonrectangular or empty affine width")
        rows.append(tuple((j, x) for j, x in enumerate(values) if x))
    if width is None or width <= 0:
        raise ValueError("an explicit positive width is required for no rows")
    return rows, width


def actual_delta(before, after):
    before, after = list(before), list(after)
    if len(before) != len(after):
        raise ValueError("different serialized head extents")
    return [finite_fraction(y) - finite_fraction(x) for x, y in zip(before, after)]


def tie_rule_pass(target, competitor, target_score, competitor_score):
    gap = finite_fraction(target_score) - finite_fraction(competitor_score)
    return gap > 0 if target > competitor else gap >= 0


def normalized_marginals(marginals, count):
    """Any clipped, exactly normalized <=-row marginal is a valid box witness."""
    if count == 0:
        return None, dict(status="no_editable_rows", normalized=False, support=0)
    if marginals is None:
        return None, dict(status="unavailable", normalized=False, support=0)
    try:
        values = list(marginals)
        if len(values) != count:
            raise ValueError("wrong marginal extent")
        clipped = [max(F(0), -finite_fraction(x)) for x in values]
    except (ValueError, TypeError, OverflowError):
        return None, dict(status="invalid_marginals", normalized=False, support=0)
    total = sum(clipped, F(0))
    if total == 0:
        return None, dict(status="zero_clipped_mass", normalized=False, support=0)
    y = [x / total for x in clipped]
    if sum(y, F(0)) != 1 or any(x < 0 for x in y):
        raise AssertionError("normalization failed")
    return y, dict(status="exact_normalized_clipped_marginals", normalized=True,
        clipped_mass_exact=str(total), sum_exact="1", support=sum(bool(x) for x in y),
        witness_sha256=digest([str(x) for x in y]))


def certify(rows, width, rhs, delta, radius, required_margin, y=None):
    """Bound F*=max_{||d||inf<=R} min(1,min_i(b_i-A_i d)) exactly.

    F* may be negative; the numerical t>=0 LP is feasible iff F*>=0.
    A signed lower margin below zero is not a feasible primal certificate.
    """
    rhs = [finite_fraction(x) for x in rhs]
    radius, required_margin = finite_fraction(radius), finite_fraction(required_margin)
    if len(rows) != len(rhs) or width <= 0 or radius < 0:
        raise ValueError("invalid problem extent or radius")
    if not F(0) < required_margin <= 1:
        raise ValueError("required margin must lie in (0,1]")
    for row in rows:
        indices = [j for j, _ in row]
        if indices != sorted(set(indices)) or any(j < 0 or j >= width for j in indices):
            raise ValueError("invalid sparse exact row")
        for _, value in row:
            if not isinstance(value, F):
                raise ValueError("sparse rows must contain exact Fraction coefficients")
    if not rows and delta is None:
        delta = [F(0)] * width
    lower = None
    lower_record = dict(available=False, delta_box_pass=None, primal_valid=False)
    if delta is not None:
        delta = [finite_fraction(x) for x in delta]
        if len(delta) != width:
            raise ValueError("wrong candidate extent")
        linf = max(abs(x) for x in delta)
        box_pass = linf <= radius
        lower_record = dict(available=False, delta_box_pass=box_pass, primal_valid=False,
            actual_delta_linf_exact=str(linf),
            actual_delta_sha256=digest([str(x) for x in delta]))
        if box_pass:
            slacks = [b - sum((a*delta[j] for j, a in row), F(0))
                      for row, b in zip(rows, rhs)]
            least = min(slacks) if slacks else None
            lower = min(F(1), least) if least is not None else F(1)
            valid = lower >= 0
            lower_record.update(available=True, signed_margin_exact=str(lower),
                minimum_affine_slack_exact=None if least is None else str(least),
                minimum_row=None if least is None else slacks.index(least),
                primal_valid=valid, primal_lower_exact=str(lower) if valid else None,
                certifies_required_margin=lower >= required_margin,
                vacuous_comparisons=not rows)
    if y is None:
        upper = F(1)
        upper_record = dict(upper_exact="1", witness="trivial_t_cap",
            certifies_required_margin_impossible=False,
            certifies_nonnegative_t_infeasible=False)
    else:
        y = [finite_fraction(x) for x in y]
        if len(y) != len(rows) or any(x < 0 for x in y) or sum(y, F(0)) != 1:
            raise ValueError("dual witness must be an exact probability simplex point")
        residual, yb = [F(0)] * width, F(0)
        for weight, row, b in zip(y, rows, rhs):
            if weight:
                yb += weight*b
                for j, a in row:
                    residual[j] += weight*a
        residual_l1 = sum(map(abs, residual), F(0))
        upper = min(F(1), yb + radius*residual_l1)
        upper_record = dict(upper_exact=str(upper), witness="exact_simplex_weighted_box_bound",
            y_dot_b_exact=str(yb), residual_l1_exact=str(residual_l1),
            residual_correction_exact=str(radius*residual_l1),
            simplex_sum_exact="1", nonnegative_exact=True, support=sum(bool(x) for x in y),
            witness_sha256=digest([str(x) for x in y]),
            certifies_required_margin_impossible=upper < required_margin,
            certifies_nonnegative_t_infeasible=upper < 0)
    if lower is not None and lower > upper:
        raise AssertionError("exact lower bound exceeds exact upper bound")
    primal_valid = lower is not None and lower >= 0
    return dict(schema="wsp26-fixed-policy-exact-margin-certificate-v1",
        radius_exact=str(radius), required_margin_exact=str(required_margin),
        lower=lower_record, upper=upper_record,
        signed_margin_exact=None if lower is None else str(lower), upper_exact=str(upper),
        primal_valid=primal_valid, primal_lower_exact=str(lower) if primal_valid else None,
        exact_maxmin_gap=None if lower is None else str(upper-lower),
        exact_primal_dual_gap=str(upper-lower) if primal_valid else None,
        certified_interval_for="box capped max-min margin; may be negative",
        required_margin_proved=primal_valid and lower >= required_margin,
        required_margin_impossible_proved=upper < required_margin,
        unresolved=not ((primal_valid and lower >= required_margin) or upper < required_margin),
        affine_model_only=True, original_float_forward_separate=True)

