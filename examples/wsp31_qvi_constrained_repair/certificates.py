"""Exact rational checks on source binary64 words, separate from optimization."""
from fractions import Fraction as F
import math
import numpy as np
from scipy.sparse import csr_matrix


def rational(x):
    return x if isinstance(x, F) else F(float(x))


def record(x):
    x = rational(x)
    return dict(numerator=str(x.numerator), denominator=str(x.denominator), approximate=float(x))


def exact_rows(matrix):
    a = csr_matrix(matrix)
    a.sum_duplicates(); a.eliminate_zeros(); a.sort_indices()
    return [[(int(j), rational(v)) for j, v in zip(a.indices[a.indptr[i]:a.indptr[i+1]],
                                                 a.data[a.indptr[i]:a.indptr[i+1]])]
            for i in range(a.shape[0])]


def dot(row, x):
    return sum((v*x[j] for j, v in row), F(0))


def serialized_delta(parent, new):
    """Subtract exact old/new words, never rationalize a rounded subtraction."""
    a, b = np.asarray(parent, dtype=np.float64).ravel(), np.asarray(new, dtype=np.float64).ravel()
    if a.shape != b.shape or not (np.isfinite(a).all() and np.isfinite(b).all()):
        raise ValueError('Invalid serialized head')
    return [rational(y)-rational(x) for x, y in zip(a, b)]


def primal(matrix, lower, x, col_lower, col_upper):
    x = list(map(rational, x))
    rows = exact_rows(matrix)
    lower = list(map(rational, lower))
    if len(rows) != len(lower) or len(x) != matrix.shape[1]:
        raise ValueError('Dimension mismatch')
    row_slacks = [dot(row, x)-q for row, q in zip(rows, lower)]
    bound_slacks = []
    for v, lo, hi in zip(x, col_lower, col_upper):
        if math.isfinite(lo): bound_slacks.append(v-rational(lo))
        if math.isfinite(hi): bound_slacks.append(rational(hi)-v)
    minimum = min(row_slacks+bound_slacks, default=F(0))
    return dict(exact_feasible=minimum >= 0, minimum_slack=record(minimum),
                failed_rows=sum(v < 0 for v in row_slacks),
                failed_bounds=sum(v < 0 for v in bound_slacks))


def qp_bound(matrix, lower, c, col_lower, col_upper, row_dual, col_dual, x=None):
    """Any nonnegative multipliers bound .5||x||²+c'x; no stationarity needed.

    HiGHS lower-row signs are qualified separately. Clipping negatives is a
    deterministic way to produce valid multipliers, not a candidate repair.
    """
    rows = exact_rows(matrix)
    q = list(map(rational, lower)); c = list(map(rational, c))
    if len(rows) != len(row_dual) or len(c) != len(col_dual):
        raise ValueError('Dual dimension mismatch')
    mu = [max(F(0), rational(v)) for v in row_dual]
    linear = [F(0)]*len(c)
    reward = F(0)
    for row, bound, v in zip(rows, q, mu):
        if v:
            reward += v*bound
            for j, a in row: linear[j] += v*a
    lower_mu, upper_mu = [], []
    for j, (v, lo, hi) in enumerate(zip(col_dual, col_lower, col_upper)):
        ml = max(F(0), rational(v)) if math.isfinite(lo) else F(0)
        mh = max(F(0), -rational(v)) if math.isfinite(hi) else F(0)
        linear[j] += ml-mh
        if ml: reward += ml*rational(lo)
        if mh: reward -= mh*rational(hi)
        lower_mu.append(ml); upper_mu.append(mh)
    lower_bound = reward-sum(((a-b)**2 for a,b in zip(linear,c)), F(0))/2
    out = dict(lower_bound=record(lower_bound), valid_for_any_feasible_point=True,
               clipped_negative_row_duals=sum(rational(v)<0 for v in row_dual),
               row_multipliers=[record(v) for v in mu],
               lower_multipliers=[record(v) for v in lower_mu],
               upper_multipliers=[record(v) for v in upper_mu])
    if x is not None:
        xx = list(map(rational, x))
        out['primal'] = primal(matrix, lower, xx, col_lower, col_upper)
        objective = sum((v*v/2+a*v for v,a in zip(xx,c)), F(0))
        out['primal_objective'] = record(objective)
        out['gap'] = record(objective-lower_bound)
        out['gap_certifies_optimality'] = bool(out['primal']['exact_feasible'])
    return out


def lp_upper(protection, target, target_margin, row_dual, radius=F(1)):
    """Max-min upper bound for C d>=0, m+A d>=t, |d|<=radius."""
    cr, ar = exact_rows(protection), exact_rows(target)
    if len(row_dual) != len(cr)+len(ar): raise ValueError('Dual dimension mismatch')
    nu = [max(F(0), rational(v)) for v in row_dual[:len(cr)]]
    lam = [max(F(0), rational(v)) for v in row_dual[len(cr):]]
    total = sum(lam,F(0))
    if not total: return dict(valid=False, reason='No positive target multiplier')
    lam, nu = [v/total for v in lam], [v/total for v in nu]
    coefficient = [F(0)]*target.shape[1]
    for rows, multipliers in ((cr,nu),(ar,lam)):
        for row,v in zip(rows,multipliers):
            if v:
                for j,a in row: coefficient[j] += v*a
    upper = sum((v*rational(m) for v,m in zip(lam,target_margin)),F(0))
    upper += rational(radius)*sum(map(abs,coefficient),F(0))
    return dict(valid=True, upper_bound=record(upper), lambda_sum=record(sum(lam,F(0))),
                target_multipliers=[record(v) for v in lam],
                retention_multipliers=[record(v) for v in nu], exact=True)
