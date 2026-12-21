"""Prepared exact arithmetic for the fixed-action B concatenation question.

No data loading, solver, forward, argmax or policy-value evaluation occurs on
import. The homogeneous LP is an ideal saved-H feasibility diagnostic. It is
not a stored-F32/original-BLAS policy qualification or a quality evaluator.
"""
from dataclasses import dataclass
from fractions import Fraction
import math
import struct

Q = 147
T = 147
ETA = 148
DIMENSION = 149


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def binary64(raw):
    require(type(raw) is bytes and len(raw) == 8, 'one original binary64 word')
    value = struct.unpack('<d', raw)[0]
    require(math.isfinite(value), 'finite original binary64 word')
    return Fraction.from_float(value)


@dataclass(frozen=True)
class Halfspace:
    """Exact D*x <= rhs; row identity remains an external provenance key."""
    row_id: str
    terms: tuple
    rhs: Fraction


def action_score(action, hidden49, saved_q6):
    require(type(action) is int and 0 <= action < 6, 'action in the original six')
    require(len(hidden49) == 49 and all(type(x) is Fraction for x in hidden49), 'exact H49')
    require(hidden49[48] == 1, 'exact appended unit bias')
    require(len(saved_q6) == 6 and all(type(x) is Fraction for x in saved_q6), 'exact saved scores')
    if action in (1, 2, 3):
        return {49 * (action - 1) + j: h for j, h in enumerate(hidden49) if h}, Fraction(0)
    return {}, saved_q6[action]


def comparison(row_id, desired_action, other_action, legal_mask, hidden49, saved_q6):
    """Compile first-index argmax exactly, with no artificial epsilon.

    The affine inequality is A*q >= b, strict exactly when the competitor
    has a smaller index than the desired action. Its homogeneous form is
    -A*z + b*t + strict*eta <= 0.
    """
    require(len(legal_mask) == 6 and all(type(v) is bool for v in legal_mask), 'literal legal mask')
    require(desired_action != other_action and 0 <= desired_action < 6
            and 0 <= other_action < 6 and legal_mask[desired_action]
            and legal_mask[other_action], 'distinct legal comparison')
    a, ca = action_score(desired_action, hidden49, saved_q6)
    b, cb = action_score(other_action, hidden49, saved_q6)
    terms = {}
    for j in sorted(set(a) | set(b)):
        value = b.get(j, Fraction(0)) - a.get(j, Fraction(0))
        if value:
            terms[j] = value
    constant = cb - ca
    if constant:
        terms[T] = constant
    strict = other_action < desired_action
    if strict:
        terms[ETA] = Fraction(1)
    return Halfspace(row_id, tuple(sorted(terms.items())), Fraction(0)), strict


def normalization_rows():
    """A normalization for the homogeneous feasibility system, not a Q trust box."""
    result = []
    for j in range(Q):
        result.append(Halfspace(f'normalization.z.{j}.upper', ((j, Fraction(1)),), Fraction(1)))
        result.append(Halfspace(f'normalization.z.{j}.lower', ((j, Fraction(-1)),), Fraction(1)))
    for j, name in ((T, 't'), (ETA, 'eta')):
        result.append(Halfspace(f'normalization.{name}.upper', ((j, Fraction(1)),), Fraction(1)))
        result.append(Halfspace(f'normalization.{name}.lower', ((j, Fraction(-1)),), Fraction(0)))
    result.append(Halfspace('normalization.eta_le_t', ((T, Fraction(-1)), (ETA, Fraction(1))), Fraction(0)))
    return result


def valid_row(row):
    require(isinstance(row, Halfspace) and type(row.rhs) is Fraction, 'exact registered halfspace')
    seen = set()
    for j, a in row.terms:
        require(type(j) is int and 0 <= j < DIMENSION and j not in seen
                and type(a) is Fraction and a != 0, 'canonical sparse coefficient')
        seen.add(j)


def check_homogeneous_point(point, rows):
    """No tolerated violations; returns the first exact failure if any.

    A positive checked eta only constructs a rational ideal Q=z/t. It does
    not round that Q, save a model, certify a norm radius, or evaluate a policy.
    """
    require(len(point) == DIMENSION and all(type(x) is Fraction for x in point), 'complete rational homogeneous point')
    if not (all(-1 <= z <= 1 for z in point[:Q])
            and 0 <= point[ETA] <= point[T] <= 1):
        return {'passed': False, 'first_failure': 'homogeneous_normalization'}
    for row in rows:
        valid_row(row)
        slack = row.rhs - sum((a * point[j] for j, a in row.terms), Fraction(0))
        if slack < 0:
            return {'passed': False, 'first_failure': row.row_id, 'slack': slack}
    if not (point[T] > 0 and point[ETA] > 0):
        return {'passed': False, 'first_failure': 'strict_positive_t_and_eta', 't': point[T], 'eta': point[ETA]}
    return {'passed': True, 'eta': point[ETA], 't': point[T],
            'ideal_rational_q': tuple(z / point[T] for z in point[:Q]),
            'stored_parameter_qualification': False, 'quality_admission': False}


def verify_exact_dual(rows_by_id, weighted_rows):
    """Check an exact nonnegative dual upper bound on max eta.

    No numerical solver status or approximate residual is accepted as a proof.
    Every selected constraint must belong to the full pinned original system.
    A verified objective upper bound <=0 excludes this fixed ideal action
    concatenation only. It says nothing about the safe-action union or roots.
    """
    require(type(weighted_rows) is tuple and len(weighted_rows) <= DIMENSION,
            'one bounded saved dual-support reconstruction')
    combined = [Fraction(0) for _ in range(DIMENSION)]
    upper = Fraction(0)
    seen = set()
    for row_id, multiplier in weighted_rows:
        require(row_id not in seen and row_id in rows_by_id, 'unique original constraint identity')
        require(type(multiplier) is Fraction and multiplier >= 0, 'exact nonnegative multiplier')
        seen.add(row_id)
        row = rows_by_id[row_id]
        valid_row(row)
        for j, a in row.terms:
            combined[j] += multiplier * a
        upper += multiplier * row.rhs
    expected = [Fraction(0) for _ in range(DIMENSION)]
    expected[ETA] = Fraction(1)
    return {'passed': combined == expected and upper <= 0,
            'objective_upper_bound': upper,
            'exact_coefficient_identity': combined == expected,
            'fixed_ideal_action_concatenation_only': True,
            'safe_action_union_infeasible_claimed': False,
            'root_value_impossibility_claimed': False,
            'original_floating_policy_impossibility_claimed': False}
