"""Exact, post-observation forward-error bounds; this is not native execution."""
from __future__ import annotations

import argparse
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path

from observe_native import cases, fraction_record
from reference import encode, output_bytes, sequential_binary64, exact_binary64_inputs


def trace_bounds(K, A, b):
    """Triangle-inequality recurrence using each exact observed rounding error.

    For y=fl(x*z), z is an exact input coefficient. Thus
      |y-x_exact*z| <= |z| E_x + |F(y)-F(x)*F(z)|.
    For q=fl(a+y), add the existing E_a and exact local add error.
    The DAG order makes the induction well founded. Underflow is included by
    exact rational subtraction; no normal-number/relative-error assumption is
    used. Inputs and every intermediate must be finite.
    """
    n = len(A)
    delta = list(A)
    ed = [F(0)] * n
    for i in range(n - 1, -1, -1):
        for j in range(i + 1, n):
            term = K[i][j] * delta[j]
            ep = abs(F(term) - F(K[i][j]) * F(delta[j]))
            updated = delta[i] + term
            ea = abs(F(updated) - F(delta[i]) - F(term))
            ed[i] += abs(F(K[i][j])) * ed[j] + ep + ea
            delta[i] = updated
    omega = list(b)
    ew = [F(0)] * n
    for i in range(n):
        for j in range(i + 1, n):
            term = omega[i] * K[i][j]
            ep = abs(F(term) - F(omega[i]) * F(K[i][j]))
            updated = omega[j] + term
            ea = abs(F(updated) - F(omega[j]) - F(term))
            ew[j] += abs(F(K[i][j])) * ew[i] + ep + ea
            omega[j] = updated
    left = right = 0.0
    el = er = F(0)
    for i in range(n):
        pl = b[i] * delta[i]
        pr = omega[i] * A[i]
        new_left = left + pl
        new_right = right + pr
        el += (abs(F(b[i])) * ed[i] + abs(F(pl) - F(b[i]) * F(delta[i]))
               + abs(F(new_left) - F(left) - F(pl)))
        er += (abs(F(A[i])) * ew[i] + abs(F(pr) - F(omega[i]) * F(A[i]))
               + abs(F(new_right) - F(right) - F(pr)))
        left, right = new_left, new_right
    return ed, ew, el, er


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--observation', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    observation_raw = args.observation.read_bytes()
    observation = json.loads(observation_raw)
    observed = {row['name']: row for row in observation['valid_cases']}
    rows = []
    for label, K, A, b in cases():
        row = observed.pop(label)
        expected = sequential_binary64(K, A, b)
        encoded_output = output_bytes(expected)
        if (hashlib.sha256(encode(K, A, b)).hexdigest() != row['input_sha256']
                or hashlib.sha256(encoded_output).hexdigest() != row['output_sha256']):
            raise AssertionError('post-analysis bytes differ from native observation')
        ed, ew, el, er = trace_bounds(K, A, b)
        exact_delta, exact_omega, exact_root = exact_binary64_inputs(K, A, b)
        actual_delta_errors = [abs(F(x) - y) for x, y in zip(expected.delta, exact_delta)]
        actual_omega_errors = [abs(F(x) - y) for x, y in zip(expected.omega, exact_omega)]
        left_error = abs(F(expected.root_backward) - exact_root)
        right_error = abs(F(expected.root_forward) - exact_root)
        checks = [x <= y for x, y in zip(actual_delta_errors, ed)]
        checks += [x <= y for x, y in zip(actual_omega_errors, ew)]
        checks += [left_error <= el, right_error <= er,
                   abs(F(expected.root_backward) - F(expected.root_forward)) <= el + er]
        if not all(checks):
            raise AssertionError('triangle-inequality forward error bound failed')
        rows.append({'name': label, 'all_exact_error_bounds_hold': True,
                     'delta_error_bounds': [fraction_record(x) for x in ed],
                     'omega_error_bounds': [fraction_record(x) for x in ew],
                     'root_backward_error_bound': fraction_record(el),
                     'root_forward_error_bound': fraction_record(er),
                     'root_disagreement_bound': fraction_record(el + er),
                     'root_backward_actual_error': fraction_record(left_error),
                     'root_forward_actual_error': fraction_record(right_error)})
    if observed:
        raise AssertionError('native observation contains unexamined positive cases')
    report = {'schema': 'hepta.runtime.first-hit-influence.exact-error-analysis.v1',
              'status': 'ALL_OBSERVED_CASE_ERROR_BOUNDS_HOLD', 'cases': rows,
              'case_count': len(rows), 'native_observation_sha256': hashlib.sha256(observation_raw).hexdigest(),
              'method': 'exact local rounding error plus DAG forward-error induction',
              'fresh_native_execution': False, 'new_acceptance_gate': False,
              'whole_native_delivery_qualified': False, 'trading_qualified': False}
    with args.output.open('x') as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({'status': report['status'], 'cases': len(rows), 'fresh_native_execution': False}))


if __name__ == '__main__':
    main()
