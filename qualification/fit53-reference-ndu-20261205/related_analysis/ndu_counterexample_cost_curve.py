"""Exact post-hoc cost-context analysis of the actual safe79 NDU witness.

No model/optimizer/entropy interface. Uses the independently enumerated path atoms.
The interval probabilities enclose a shared law; their endpoints are not claimed
to be jointly attainable. The profile assumes C does not enter policy or physics.
"""
from fractions import Fraction as F
from pathlib import Path
import argparse
import hashlib
import json
import time

S = 2 ** 32
WITNESS = 'fbe146010325064b31aa231cdeb5d5a5e5bfc4e1b065c2d3de0587fe9bb8a594'


def band(lo, hi):
    assert lo <= hi
    return {'exact': [str(lo), str(hi)], 'display': [float(lo), float(hi)]}


def positive_atoms(policy):
    atoms = []
    for atom in policy['path_atoms']:
        cost = atom['future_q32_cost_raw']
        assert type(cost) is int and cost >= 0
        reward = F(atom['terminal_payoff_exact'])
        assert reward in (F(-1), F(0), F(1))
        z = max(F(), reward + 1 - F(cost, S))
        lo, hi = map(F, atom['path_probability_enclosure']['exact'])
        assert 0 <= lo <= hi <= 1
        atoms.append((z, lo, hi))
    assert sum(lo for _, lo, _ in atoms) <= 1 <= sum(hi for _, _, hi in atoms)
    return atoms


def value(atoms, cost):
    assert cost >= 0
    # The -1 term uses the exact total probability 1 of the complete path partition.
    # All remaining coefficients are nonnegative, so interval bounds are monotone.
    return (F(-1) + sum(max(z - cost, F()) * lo for z, lo, hi in atoms),
            F(-1) + sum(max(z - cost, F()) * hi for z, lo, hi in atoms))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('witness', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    start = time.perf_counter()
    raw = args.witness.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == WITNESS
    data = json.loads(raw)
    assert data['world_ordinal'] == 28 and data['native_state_index'] == 57 and data['cumulative_cost_raw'] == 0
    policies = data['policies']
    old, new = positive_atoms(policies['baseline']), positive_atoms(policies['candidate'])
    assert len(old) == 6 and len(new) == 2
    fees = {a['future_q32_cost_raw'] for a in policies['baseline']['path_atoms']}
    assert fees == {697932185}
    assert {a['future_q32_cost_raw'] for a in policies['candidate']['path_atoms']} == {0}
    fee = F(697932185, S)
    p = (sum(lo for z, lo, hi in old if z > 0), sum(hi for z, lo, hi in old if z > 0))
    q = (sum(lo for z, lo, hi in new if z > 0), sum(hi for z, lo, hi in new if z > 0))
    assert p[0] > q[1]
    breakpoints = sorted({F(), F(2)} | {z for z, _, _ in old + new})
    assert breakpoints == [F(), 2 - fee, F(2)]
    rows = []
    for c in breakpoints:
        b, a = value(old, c), value(new, c)
        rows.append({'additional_cost': str(c), 'additional_cost_raw': int(c * S),
                     'baseline': band(*b), 'candidate': band(*a),
                     'advantage': band(a[0] - b[1], a[1] - b[0])})
    initial = tuple(map(F, rows[0]['advantage']['exact']))
    original = tuple(map(F, data['clipped_ndu_delta']['exact']))
    assert initial[0] <= original[0] <= original[1] <= initial[1] < 0
    # On [0,2-fee], A(C) = (2-C)q - (2-fee-C)p and slope p-q>0.
    # Its zero is increasing in p and decreasing in q; these extreme boxes
    # therefore enclose the crossing under every shared law in the path bounds.
    def crossing(p0, q0):
        return ((2 - fee) * p0 - 2 * q0) / (p0 - q0)
    cross = crossing(p[0], q[1]), crossing(p[1], q[0])
    assert 0 < cross[0] <= cross[1] < 2 - fee
    assert all(F(x) > 0 for x in rows[1]['advantage']['exact'])
    assert rows[2]['advantage']['exact'] == ['0', '0']
    credit = (fee * (1 - p[1]), fee * (1 - p[0]))
    linear = (2 * (q[0] - p[1]) + fee, 2 * (q[1] - p[0]) + fee)
    clipped = (2 * q[0] - (2 - fee) * p[1], 2 * q[1] - (2 - fee) * p[0])
    assert clipped == initial and linear[0] > 0
    # Additional grid points only check algebra implementation; the endpoint proof
    # and positive slope, not a grid, establish the all-C statement for this state.
    checks = 0
    for k in range(1025):
        c = F(k, 512)
        bv, av = value(old, c), value(new, c)
        closed_old = (-1 + max(2 - fee - c, F()) * p[0], -1 + max(2 - fee - c, F()) * p[1])
        closed_new = (-1 + max(2 - c, F()) * q[0], -1 + max(2 - c, F()) * q[1])
        assert bv == closed_old and av == closed_new
        checks += 2
    result = {'schema': 'hepta.actual-ndu-witness-all-cost-curve.v1',
              'status': 'PASS_EXACT_SINGLE_STATE_PARAMETRIC_ANALYSIS',
              'posthoc_mechanistic_analysis': True, 'model_calls': 0, 'optimizer_calls': 0, 'entropy_calls': 0,
              'witness_sha256': WITNESS, 'world_ordinal': 28, 'native_state_index': 57,
              'baseline_action': '3:REPAIR', 'candidate_action': '4:SUBMIT0',
              'baseline_correct_probability': band(*p), 'candidate_correct_probability': band(*q),
              'baseline_future_cost': str(fee), 'baseline_future_cost_display': float(fee),
              'linear_q32_advantage': band(*linear), 'clipped_ndu_advantage_at_zero': band(*initial),
              'lost_clipping_credit': band(*credit), 'crossing_additional_cost': band(*cross),
              'breakpoints': rows, 'proof': {
                  'identity': 'clip(R-C-F,-1,1) = -1 + (max(R+1-F,0)-C)_+ for C>=0, R<=1, F>=0',
                  'first_segment_slope': band(p[0] - q[1], p[1] - q[0]),
                  'strictly_negative_for_all_laws': '[0,crossing.lo)',
                  'strictly_positive_for_all_laws': '(crossing.hi,2)',
                  'exactly_zero_for_all_laws': '[2,infinity)',
                  'global_minimum_over_C_ge_0_attained_at': '0',
                  'scope': 'one fixed actual state and the two enumerated policies; not an all-state candidate certificate'},
              'algebra_grid_checks': checks, 'wall_seconds': time.perf_counter() - start}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print(json.dumps({k: result[k] for k in ('status', 'baseline_correct_probability', 'candidate_correct_probability', 'baseline_future_cost_display', 'clipped_ndu_advantage_at_zero', 'lost_clipping_credit', 'crossing_additional_cost', 'wall_seconds')}, indent=2))


if __name__ == '__main__':
    main()
