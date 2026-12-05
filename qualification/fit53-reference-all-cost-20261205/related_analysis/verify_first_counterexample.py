"""Exact, zero-forward local check of the first frozen all-C counterexample."""
from fractions import Fraction as Q
from pathlib import Path
import hashlib
import json
import math
import struct
import sys

S = 1 << 32
INPUT_SHA = '0d018a2c8724457532335aef48134861d4aaf27d2f9f4f325a4172f58c12d343'


def exact(x):
    n = int(x['numerator_hex'], 16)
    d = x['denominator_u64']
    e = x['binary_exponent']
    assert type(d) is int and d > 0 and type(e) is int
    return Q(n * (1 << max(0, e)), d * (1 << max(0, -e)))


def band(x):
    return exact(x['lo']), exact(x['hi'])


def f64s(word):
    raw = bytes.fromhex(word)
    values = struct.unpack('<' + 'd' * (len(raw) // 8), raw)
    assert all(math.isfinite(x) for x in values)
    return tuple(Q.from_float(x) for x in values)


def nearest_even(x):
    n, rest = divmod(x.numerator, x.denominator)
    return n + int(2 * rest > x.denominator or (2 * rest == x.denominator and n % 2 != 0))


def verify(raw):
    assert hashlib.sha256(raw).hexdigest() == INPUT_SHA
    case = json.loads(raw)
    row, witness = case['row'], case['exact_native_witness']
    assert case['ordinal'] == 1 and row['native_state_index'] == 216
    assert (row['baseline_action'], row['candidate_action']) == (4, 1)
    assert row['state_sha256'] == witness['state_sha256']
    assert witness['certified_negative'] is True
    p1 = f64s(row['reference_endpoint_f64_le_hex'])
    assert len(p1) == 2 and 0 <= p1[0] <= p1[1] <= 1
    correctness = 1 - p1[1], 1 - p1[0]
    assert correctness[0] > 0
    branches = [e for e in row['branches'] if e['action'] == 1]
    assert len(branches) == 3
    exact_fees = [f64s(e['fee_f64_le_hex'])[0] for e in branches]
    fees = [nearest_even(x * S) for x in exact_fees]
    assert all(Q(0) <= f <= Q(1) for f in exact_fees)
    assert fees == [53687091] * 3
    assert all(abs(f - Q(q, S)) <= Q(1, 2 * S) for f, q in zip(exact_fees, fees))
    c = witness['extra_cost_raw']
    assert c == 2 * S - min(fees) == 8536247501
    assert all(c + q >= 2 * S for q in fees)
    q = Q(2 * S - c, S)
    baseline = -1 + correctness[0] * q, -1 + correctness[1] * q
    candidate = Q(-1), Q(-1)
    delta = -correctness[1] * q, -correctness[0] * q
    assert baseline == band(witness['baseline_value'])
    assert candidate == band(witness['candidate_value'])
    assert delta == band(witness['joint_delta']) and delta[1] < 0
    return {'status': 'PASS', 'input_sha256': INPUT_SHA, 'model_calls': 0,
        'fixed_policy_forward_calls': 0, 'action_names': ['SUBMIT0', 'WAIT'],
        'ordinal': 1, 'native_state_index': 216, 'extra_cost_exact': str(Q(c, S)),
        'first_fee_f64_exact': [str(x) for x in exact_fees], 'first_fee_q32_raw': fees,
        'correctness_probability_bounds': [str(x) for x in correctness],
        'baseline_exact_bounds': [str(x) for x in baseline], 'candidate_exact_bounds': ['-1', '-1'],
        'delta_exact_bounds': [str(x) for x in delta], 'delta_display_only': [float(x) for x in delta],
        'strict_negative_for_every_common_admitted_law': True,
        'necessary_condition_scope': 'unit discount; nonnegative separately rounded Q32 fees; realized {-1,0,1}; clipping [-1,1]; policy/law independent of extra C',
        'production_or_market_claim': False}


if __name__ == '__main__':
    assert len(sys.argv) == 2
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), sort_keys=True, indent=2))
