"""Known-law weight/action search. Binary64 MILP is not an exact certificate."""
from fractions import Fraction as F
import hashlib
import math
import time
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import csc_matrix


def directed(value, upward):
    value = F(value)
    out = float(value)
    wrong = F(out) < value if upward else F(out) > value
    if wrong:
        out = float(np.nextafter(out, math.inf if upward else -math.inf))
    return out


def complete_bounds(graph):
    low, high = [F(0)] * len(graph), [F(0)] * len(graph)
    action_bounds = [None] * len(graph)
    for state in reversed(range(len(graph))):
        rows = []
        for action in graph[state]:
            assert action.reward_lower == action.reward_upper
            if action.edges:
                assert sum(e.lower for e in action.edges) == 1
            lower = upper = action.reward_lower
            for edge in action.edges:
                assert state < edge.child < len(graph)
                assert edge.lower == edge.upper and edge.lower >= 0
                lower += edge.lower * (low[edge.child] - edge.fee)
                upper += edge.upper * (high[edge.child] - edge.fee)
            rows.append((lower, upper))
        assert rows
        action_bounds[state] = rows
        low[state], high[state] = min(a for a, _ in rows), max(b for _, b in rows)
    return low, high, action_bounds


def exact_affine_score(theta, feature, fixed_scores, action):
    if action in (1, 2, 3):
        return sum((F(float(h)) * F(float(t)) for h, t in zip(feature, theta[action - 1])), F(0))
    return F(float(fixed_scores[action]))


def prepare(worlds, theta, box, margin):
    box, margin = F(box), F(margin)
    assert theta.shape == (3, 49) and np.isfinite(theta).all()
    pruned_by_retention = 0
    lower, upper = [-float(box)] * 147, [float(box)] * 147
    integrality, objective = [0] * 147, [0.] * 147
    variables = []
    for world in worlds:
        n = len(world['action_map'])
        assert n > 0 and world['H'].shape == (n, 49)
        assert np.isfinite(world['H']).all() and np.all(world['H'][:, -1] == 1.)
        assert world['base_scores'].shape == (n, 6) and np.isfinite(world['base_scores']).all()
        assert world['points'] and set(world['points']) == set(world['baseline_values'])
        for graph in world['points'].values():
            assert len(graph) == n
            assert all(len(row) == len(ids) and len(ids) > 0 for row, ids in zip(graph,world['action_map']))
        z = []
        for ids in world['action_map']:
            row = []
            for _ in ids:
                row.append(len(lower))
                lower.append(0.); upper.append(1.); integrality.append(1); objective.append(0.)
            z.append(row)
        values, bound_sets = {}, {}
        for law, graph in world['points'].items():
            lo, hi, action_bounds = complete_bounds(graph)
            baseline = world['baseline_values'][law]
            assert len(graph) == len(z) == len(baseline)
            for state, rows in enumerate(action_bounds):
                for local, (_, optimistic) in enumerate(rows):
                    if optimistic < baseline[state] and upper[z[state][local]] != 0.:
                        upper[z[state][local]] = 0.
                        pruned_by_retention += 1
            indices = []
            for i in range(len(graph)):
                assert lo[i] <= baseline[i] <= hi[i]
                indices.append(len(lower))
                lower.append(directed(max(lo[i], baseline[i]), False))
                upper.append(directed(hi[i], True)); integrality.append(0); objective.append(0.)
            objective[indices[0]] = -1. / (len(worlds) * len(world['points']))
            values[law], bound_sets[law] = indices, (lo, hi, action_bounds)
        variables.append(dict(z=z, values=values, bounds=bound_sets))
    row_ids, columns, data, row_low, row_high = [], [], [], [], []
    def add(coefficients, lo=-math.inf, hi=math.inf):
        row = len(row_low)
        for col, val in sorted(coefficients.items()):
            if val:
                row_ids.append(row); columns.append(col); data.append(float(val))
        row_low.append(float(lo)); row_high.append(float(hi))
    counts = dict(onehot=0, editable_score=0, fixed_terminal_eliminations=0,
                  bellman_upper=0, bellman_lower=0)
    maximum_score_m = maximum_value_m = F(0)
    for world, variables_world in zip(worlds, variables):
        for state, ids in enumerate(world['action_map']):
            z = variables_world['z'][state]
            add({i: 1. for i in z}, 1., 1.); counts['onehot'] += 1
            feature, fixed = world['H'][state], world['base_scores'][state]
            base = {a: exact_affine_score(theta, feature, fixed, a) for a in ids}
            for local, chosen in enumerate(ids):
                for other in ids:
                    if chosen == other:
                        continue
                    if chosen not in (1, 2, 3) and other not in (1, 2, 3):
                        if base[chosen] < base[other] or (base[chosen] == base[other] and chosen > other):
                            upper[z[local]] = 0.
                            counts['fixed_terminal_eliminations'] += 1
                        continue
                    coefficients = {}
                    for action, sign in ((chosen, 1), (other, -1)):
                        if action in (1, 2, 3):
                            for j, h in enumerate(feature):
                                idx = (action - 1) * 49 + j
                                coefficients[idx] = coefficients.get(idx, F(0)) + sign * F(float(h))
                    d = base[chosen] - base[other]
                    m_exact = max(F(0), margin - d + box * sum(abs(c) for c in coefficients.values()))
                    m_float = directed(m_exact, True)
                    # The identical represented M occurs on both sides.
                    coefficients[z[local]] = -m_float
                    add(coefficients, lo=directed(margin - d - F(m_float), True))
                    maximum_score_m = max(maximum_score_m, m_exact)
                    counts['editable_score'] += 1
        for law, graph in world['points'].items():
            lo, hi, rows = variables_world['bounds'][law]
            v = variables_world['values'][law]
            for state, actions in enumerate(graph):
                for local, action in enumerate(actions):
                    coefficients = {v[state]: F(1)}
                    immediate = action.reward_lower
                    for edge in action.edges:
                        coefficients[v[edge.child]] = coefficients.get(v[edge.child], F(0)) - edge.lower
                        immediate -= edge.lower * edge.fee
                    action_lo, action_hi = rows[state][local]
                    plus, minus = hi[state] - action_lo, action_hi - lo[state]
                    assert plus >= 0 and minus >= 0
                    plus_float, minus_float = directed(plus, True), directed(minus, True)
                    z = variables_world['z'][state][local]
                    upper_row = dict(coefficients); upper_row[z] = plus_float
                    lower_row = dict(coefficients); lower_row[z] = -minus_float
                    add(upper_row, hi=directed(immediate + F(plus_float), True))
                    add(lower_row, lo=directed(immediate - F(minus_float), False))
                    maximum_value_m = max(maximum_value_m, plus, minus)
                    counts['bellman_upper'] += 1; counts['bellman_lower'] += 1
    matrix = csc_matrix((np.asarray(data), (np.asarray(row_ids), np.asarray(columns))),
                        shape=(len(row_low), len(lower)))
    objective, integrality = np.asarray(objective), np.asarray(integrality, dtype=np.int32)
    lower, upper = np.asarray(lower), np.asarray(upper)
    row_low, row_high = np.asarray(row_low), np.asarray(row_high)
    identity = hashlib.sha256()
    for array in (matrix.data, matrix.indices, matrix.indptr, objective, integrality,
                  lower, upper, row_low, row_high):
        identity.update(array.tobytes())
    report = dict(states=sum(len(w['action_map']) for w in worlds), variables=len(lower),
                  binary_variables=int(integrality.sum()), constraints=len(row_low),
                  nonzero_coefficients=matrix.nnz, counts=counts,
                  exact_known_law_retention_action_prunes=pruned_by_retention,
                  matrix_bundle_sha256=identity.hexdigest(),
                  maximum_score_big_m=float(maximum_score_m), maximum_value_big_m=float(maximum_value_m),
                  target='mean of the declared known-law root values', exact_milp_optimality_certificate=False,
                  baseline_lower_rounding='outward; exact retention rechecked after serialization')
    return dict(c=objective, integrality=integrality, bounds=Bounds(lower, upper),
                constraints=LinearConstraint(matrix, row_low, row_high),
                variable_map=variables, report=report)


def solve(problem, time_limit):
    cpu, wall = time.process_time(), time.perf_counter()
    result = milp(problem['c'], integrality=problem['integrality'], bounds=problem['bounds'],
                  constraints=problem['constraints'], options=dict(time_limit=float(time_limit),
                  mip_rel_gap=0., node_limit=100000, presolve=True, disp=False))
    report = dict(status=int(result.status), success=bool(result.success), message=str(result.message),
                  incumbent_present=result.x is not None,
                  minimized_objective=None if result.fun is None else float(result.fun),
                  numerical_mip_gap=None if result.get('mip_gap') is None else float(result.mip_gap),
                  numerical_objective_bound=None if result.get('mip_dual_bound') is None else float(result.mip_dual_bound),
                  node_count=None if result.get('mip_node_count') is None else int(result.mip_node_count),
                  cpu_seconds=time.process_time()-cpu, wall_seconds=time.perf_counter()-wall,
                  options=dict(time_limit=float(time_limit), mip_rel_gap=0., node_limit=100000, presolve=True),
                  repeated_solve=False, exact_optimality_claim=False)
    if result.x is not None:
        x = np.asarray(result.x)
        constraints = problem['constraints']; residual = constraints.A @ x
        report['maximum_numeric_constraint_violation'] = float(max(0., np.max(constraints.lb-residual), np.max(residual-constraints.ub)))
        mask = problem['integrality'] == 1
        report['maximum_integrality_residual'] = float(np.max(np.abs(x[mask]-np.rint(x[mask]))))
    return result, report
