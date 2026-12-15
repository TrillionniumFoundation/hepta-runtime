"""Exact finite-tail math and conditional Q32 interval conversion.

This module does not call HIA, load models, authenticate input evidence, or
approve candidate adoption. Its interval conversion is conditional on an
independently established, scaled negative-shortfall value/error contract.
"""

from fractions import Fraction as F

S = 1 << 32


def require(ok, text):
    if not ok:
        raise ValueError(text)


def atoms(pairs):
    combined = {}
    for value, mass in pairs:
        value, mass = F(value), F(mass)
        require(mass >= 0, "negative probability")
        if mass:
            combined[value] = combined.get(value, F(0)) + mass
    require(combined and sum(combined.values(), F(0)) == 1, "exact probability mass one required")
    return tuple(sorted(combined.items()))


def alpha_value(alpha):
    alpha = F(alpha)
    require(0 < alpha <= 1, "alpha in (0,1]")
    return alpha


def lower_tail(pairs, alpha=F(1, 20)):
    rows, alpha = atoms(pairs), alpha_value(alpha)
    remaining, total = alpha, F(0)
    for value, mass in rows:
        take = min(remaining, mass)
        total += take * value
        remaining -= take
        if remaining == 0:
            break
    require(remaining == 0, "complete lower tail")
    return total / alpha


def hinge_objective(pairs, eta, alpha=F(1, 20)):
    rows, eta, alpha = atoms(pairs), F(eta), alpha_value(alpha)
    shortfall = sum((mass * max(eta - value, F(0)) for value, mass in rows), F(0))
    return eta - shortfall / alpha


def finite_threshold_optimum(pairs, alpha=F(1, 20)):
    rows, alpha = atoms(pairs), alpha_value(alpha)
    return max((hinge_objective(rows, value, alpha), value) for value, _ in rows)


def terminal_negative_shortfall(action, posterior, charge, eta):
    posterior, charge, eta = F(posterior), F(charge), F(eta)
    require(action in (0, 4, 5), "terminal STOP/SUBMIT0/SUBMIT1 only")
    require(0 <= posterior <= 1, "stored law posterior in [0,1]")
    if action == 0:
        return -max(eta + charge, F(0))
    p_win = posterior if action == 5 else 1 - posterior
    return -(p_win * max(eta - (1 - charge), F(0))
             + (1 - p_win) * max(eta - (-1 - charge), F(0)))


def conditional_q32_threshold_bounds(raw, scaled_error, positive_scale, eta, alpha=F(1, 20)):
    require(type(raw) is int, "native raw signed integer required")
    require(-(1 << 63) <= raw < (1 << 63), "signed int64 raw range")
    error, scale, eta, alpha = F(scaled_error), F(positive_scale), F(eta), alpha_value(alpha)
    require(error >= 0 and scale > 0, "nonnegative error and positive scale")
    center = F(raw, S)
    lo = eta + (center - error) / (alpha * scale)
    hi = eta + (center + error) / (alpha * scale)
    return {
        "status": "CONDITIONAL_ARITHMETIC_ONLY_NOT_NATIVE_QUALIFICATION",
        "fixed_threshold_objective_lower": str(lo),
        "fixed_threshold_objective_upper": str(hi),
        "global_CVaR_lower": str(lo),
        "global_CVaR_upper": None,
        "upper_requires_all_support_thresholds_or_independent_optimality_proof": True,
        "source_image_graph_policy_law_goal_evidence_authenticated": False,
        "adoption_eligible": False,
    }
