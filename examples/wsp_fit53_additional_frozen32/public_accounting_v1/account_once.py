#!/usr/bin/env python3
"""One frozen stdlib audit of retained new32 public scalars. No DP or forward."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
from fractions import Fraction as F

HERE = Path(__file__).resolve().parent
BASE = Path('/workspace/scratch/51771058d29e/pending_sources/wsp_new32_rog_execution_v2/evidence_archive_v1')
OUT = HERE / 'run_v1'
SPLITS = ('iid', 'ood')
LAWS = ('learned', 'independent')
ARMS = ('A', 'Q26', 'B35', 'Q26_B35')
CANDIDATES = ARMS[1:]
ACTIONS = ('STOP', 'WAIT', 'READ', 'REPAIR', 'SUBMIT_0', 'SUBMIT_1')
TERMINAL = frozenset((0, 4, 5))
CONTINUATION = frozenset((1, 2, 3))
BELIEF_FIELDS = ('all_state_expected_bernoulli_brier_exact',
                 'all_state_soft_target_squared_error_exact',
                 'root_expected_bernoulli_brier_exact')
COUNTS = {'public_files_hash_verified': 0, 'public_bytes_hash_verified': 0,
          'public_science_json_decoded': 0, 'worlds': 0, 'world_laws': 0,
          'arm_world_law_groups': 0, 'candidate_world_law_groups': 0,
          'source_reported_states': 0, 'checks': 0,
          'new_DP': 0, 'new_graph_decodes': 0, 'new_model_forward': 0,
          'new_solver': 0, 'new_training': 0, 'new_private_file_reads': 0,
          'new_occupancy_reconstruction': 0}
FAILURES = []


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def save(name, obj):
    raw = json.dumps(obj, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n'
    if len(raw) > 8 * 1024 * 1024:
        raise RuntimeError('output file cap exceeded')
    with (OUT / name).open('xb') as handle:
        handle.write(raw)
    return {'bytes': len(raw), 'sha256': sha(raw)}


def check(ok, label):
    COUNTS['checks'] += 1
    if not ok:
        if len(FAILURES) >= 200:
            raise RuntimeError('failure record cap exceeded')
        FAILURES.append(label)


def frac(value):
    if not isinstance(value, str) or len(value) > 20000:
        raise TypeError('expected bounded retained exact rational string')
    q = F(value)
    if len(str(q.numerator)) > 10000 or len(str(q.denominator)) > 10000:
        raise ValueError('rational magnitude cap exceeded')
    return q


def qrecord(value):
    return {'exact': str(value), 'decimal_display_only': float(value)}


def stats(values):
    if not values:
        raise ValueError('empty frozen vector')
    return {'count': len(values), 'minimum_exact': str(min(values)),
            'maximum_exact': str(max(values)), 'mean_exact': str(sum(values, F(0)) / len(values)),
            'negative': sum(x < 0 for x in values), 'zero': sum(x == 0 for x in values),
            'positive': sum(x > 0 for x in values),
            'signs_fixed_world_order': [(-1 if x < 0 else 1 if x > 0 else 0) for x in values],
            'mean_decimal_display_only': float(sum(values, F(0)) / len(values))}


def compare_summary(values, retained, label):
    observed = stats(values)
    for key in ('count', 'negative', 'zero', 'positive'):
        check(observed[key] == retained[key], label + '/' + key)
    for key in ('minimum_exact', 'maximum_exact', 'mean_exact'):
        check(frac(observed[key]) == frac(retained[key]), label + '/' + key)
    return observed


def read_pinned(path, pin):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('nonregular input: ' + str(path))
    if before.st_size != pin['bytes']:
        raise RuntimeError('input size mismatch: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or sha(raw) != pin['sha256']:
        raise RuntimeError('input identity mismatch: ' + str(path))
    return raw


def matrix_audit(matrix, retained, n, label):
    if len(matrix) != 6 or any(len(row) != 6 for row in matrix):
        raise ValueError('expected 6 by 6 matrix')
    check(all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
              for row in matrix for x in row), label + '/nonnegative_integer')
    check(sum(sum(row) for row in matrix) == n, label + '/state_count')
    check(sum(matrix[i][j] for i in range(6) for j in range(6) if i != j)
          == retained['changed'], label + '/changed')
    check(sum(matrix[i][j] for i in CONTINUATION for j in TERMINAL)
          == retained['continuation_to_terminal'], label + '/continuation_to_terminal')
    check(sum(matrix[i][j] for i in TERMINAL for j in CONTINUATION)
          == retained['terminal_to_continuation'], label + '/terminal_to_continuation')
    check(matrix[4][5] + matrix[5][4] == retained['submit_direction_flips'],
          label + '/submit_direction_flips')


def audit(pins):
    manifest_raw = read_pinned(BASE / 'MANIFEST.json', pins['manifest'])
    manifest = json.loads(manifest_raw)
    check(manifest['schema'] == 'new32-original-evidence-archive-v1', 'manifest/schema')
    names = sorted(pins['public_files'])
    check(len(names) == 40, 'fixed_public_file_count')
    inventory = sorted(str(p.relative_to(BASE / 'public_originals'))
                       for p in (BASE / 'public_originals').rglob('*') if p.is_file())
    check(inventory == names, 'exact_public_inventory')
    inputs = {}
    for name in names:
        check(pins['public_files'][name] == manifest['files'][name], 'manifest_pin/' + name)
        raw = read_pinned(BASE / 'public_originals' / name, pins['public_files'][name])
        COUNTS['public_files_hash_verified'] += 1
        COUNTS['public_bytes_hash_verified'] += len(raw)
        if name == 'RESULTS.json' or name.startswith('worlds/'):
            inputs[name] = json.loads(raw)
            COUNTS['public_science_json_decoded'] += 1
    original = inputs['RESULTS.json']
    check(original['status'] == 'COMPLETE_MEASUREMENT_NO_AUTOMATIC_ADOPTION', 'original/status')
    check(original['actual_counts']['worlds_completed'] == 32, 'original/worlds_completed')
    check(original['actual_counts']['states_enumerated'] == 15066, 'original/states')
    check(original['actual_counts']['actual_predict_calls'] == 60264, 'original/predict_calls')
    records = {split: {law: [] for law in LAWS} for split in SPLITS}
    action_matrices = {split: {arm: [[0] * 6 for _ in range(6)] for arm in CANDIDATES}
                       for split in SPLITS}
    matrix_summaries = {split: {arm: {key: 0 for key in ('changed', 'continuation_to_terminal',
                        'terminal_to_continuation', 'submit_direction_flips')}
                        for arm in CANDIDATES} for split in SPLITS}
    for split in SPLITS:
        for index in range(16):
            name = f'worlds/{split}_{index:02d}.json'
            world = inputs[name]
            n = world['states']
            prefix = f'{split}_{index:02d}'
            check(world['split'] == split, prefix + '/split')
            check(world['world_id'].endswith(f'/{split}/{index}'), prefix + '/world_id')
            check(world['full_forward']['representation_words_identical_across_arms'] is True,
                  prefix + '/recorded_representation_identity')
            check(world['full_forward']['calls'] == 4 * n, prefix + '/recorded_predict_count')
            COUNTS['worlds'] += 1
            COUNTS['source_reported_states'] += n
            for law in LAWS:
                report = world['laws'][law]
                tag = prefix + '/' + law
                check(report['states'] == n, tag + '/states')
                COUNTS['world_laws'] += 1
                base = frac(report['arms']['A']['occupancy']['root_value_exact'])
                row = {'world': prefix, 'states': n, 'arms': {}}
                for arm in ARMS:
                    a = report['arms'][arm]
                    occ = a['occupancy']
                    value = frac(occ['root_value_exact'])
                    reward = frac(occ['expected_terminal_reward_exact'])
                    fee = frac(occ['expected_stored_fee_exact'])
                    delta = frac(occ['root_delta_via_candidate_occupancy_exact'])
                    visits = [frac(occ['by_action_expected_visits_exact'][str(i)]) for i in range(6)]
                    atag = tag + '/' + arm
                    check(value == reward - fee, atag + '/value_reward_minus_fee')
                    check(value == frac(a['normalized_value']['root_exact']), atag + '/root_value_binding')
                    check(delta == value - base, atag + '/pdi_scalar_binding')
                    check(delta == frac(a['normalized_delta_from_A']['root_exact']), atag + '/root_delta_binding')
                    check(occ['reward_minus_cost_identity_exact'] is True, atag + '/producer_identity_flag')
                    check(occ['performance_difference_identity_exact'] is True, atag + '/producer_pdi_flag')
                    check(sum(visits, F(0)) == frac(occ['expected_state_visits_exact']), atag + '/visit_sum')
                    check(all(x >= 0 for x in visits), atag + '/visits_nonnegative')
                    check(sum((visits[i] for i in TERMINAL), F(0)) == frac(occ['terminal_mass_exact']) == 1,
                          atag + '/terminal_mass')
                    counts = a['normalized_delta_from_A']
                    check(counts['count'] == n, atag + '/delta_count')
                    check(sum(counts[k] for k in ('negative', 'zero', 'positive')) == n, atag + '/delta_partition')
                    belief = report['actual_returned_belief_calibration'][arm]
                    check(belief['actual_returned_belief'] is True, atag + '/actual_returned_belief_flag')
                    check(belief['single_class_brier'] is True, atag + '/single_class_brier_flag')
                    b = {key: frac(belief[key]) for key in BELIEF_FIELDS}
                    check(all(0 <= v <= 1 for v in b.values()), atag + '/belief_range')
                    check(b['all_state_expected_bernoulli_brier_exact'] >= b['all_state_soft_target_squared_error_exact'],
                          atag + '/bernoulli_noise_nonnegative')
                    row['arms'][arm] = {'value': value, 'reward': reward, 'fee': fee, 'delta': delta,
                                       'visits': visits, 'belief': b,
                                       'state_delta_counts': {key: counts[key] for key in ('negative', 'zero', 'positive')}}
                    COUNTS['arm_world_law_groups'] += 1
                for left, right in (('A', 'Q26'), ('B35', 'Q26_B35')):
                    for key in BELIEF_FIELDS:
                        check(row['arms'][left]['belief'][key] == row['arms'][right]['belief'][key],
                              tag + '/actual_belief_pair/' + left + '=' + right + '/' + key)
                for arm in CANDIDATES:
                    contrast = report['contrasts'][arm + '-A']
                    change = contrast['action_changes']
                    matrix = change['counts']
                    matrix_audit(matrix, change, n, tag + '/' + arm + '/action_matrix')
                    check(frac(contrast['normalized_delta']['root_exact']) == row['arms'][arm]['delta'],
                          tag + '/' + arm + '/contrast_root_binding')
                    other = world['laws'][LAWS[0]]['contrasts'][arm + '-A']['action_changes']
                    check(change == other, tag + '/' + arm + '/same_policy_action_counts_across_laws')
                    if law == LAWS[0]:
                        for i in range(6):
                            for j in range(6):
                                action_matrices[split][arm][i][j] += matrix[i][j]
                        for key in matrix_summaries[split][arm]:
                            matrix_summaries[split][arm][key] += change[key]
                    COUNTS['candidate_world_law_groups'] += 1
                records[split][law].append(row)
    aggregate = {}
    per_world = {}
    compact = []
    source_summary = original['summary']['by_split']
    for split in SPLITS:
        aggregate[split] = {}
        per_world[split] = {}
        states = sum(row['states'] for row in records[split][LAWS[0]])
        check(states == source_summary[split]['full_states'], split + '/aggregate_states')
        for law in LAWS:
            rows = records[split][law]
            agg = {'worlds': 16, 'states': states, 'arms': {}, 'candidate_deltas': {}}
            per_world[split][law] = []
            for arm in ARMS:
                origin = source_summary[split]['laws'][law]['arms'][arm]
                aout = {}
                for field, origin_key in (('value', 'root_values'), ('reward', 'root_expected_terminal_rewards'),
                                          ('fee', 'root_expected_stored_fees'), ('delta', 'root_deltas_from_A')):
                    vector = [row['arms'][arm][field] for row in rows]
                    aout[field] = compare_summary(vector, origin[origin_key], split + '/' + law + '/' + arm + '/' + field)
                check(frac(aout['value']['mean_exact']) == frac(aout['reward']['mean_exact']) - frac(aout['fee']['mean_exact']),
                      split + '/' + law + '/' + arm + '/aggregate_identity')
                check(origin['all_protected_states'] == states, split + '/' + law + '/' + arm + '/summary_state_count')
                for sign in ('negative', 'zero', 'positive'):
                    check(sum(row['arms'][arm]['state_delta_counts'][sign] for row in rows)
                          == origin['all_state_' + sign + '_from_A'], split + '/' + law + '/' + arm + '/summary_state_' + sign)
                aout['all_state_delta_counts'] = {sign: sum(row['arms'][arm]['state_delta_counts'][sign] for row in rows)
                                                for sign in ('negative', 'zero', 'positive')}
                aout['mean_expected_action_visits'] = {ACTIONS[i]: qrecord(sum((row['arms'][arm]['visits'][i] for row in rows), F(0)) / 16)
                                                       for i in range(6)}
                aout['actual_returned_belief'] = {}
                for key in BELIEF_FIELDS:
                    vector = [row['arms'][arm]['belief'][key] for row in rows]
                    aout['actual_returned_belief'][key] = {'equal_world_mean': stats(vector)}
                    if key.startswith('all_state_'):
                        aout['actual_returned_belief'][key]['pooled_state_mean'] = qrecord(
                            sum((row['states'] * row['arms'][arm]['belief'][key] for row in rows), F(0)) / states)
                agg['arms'][arm] = aout
            for arm in CANDIDATES:
                d = {}
                for field in ('reward', 'fee', 'value'):
                    vector = [row['arms'][arm][field] - row['arms']['A'][field] for row in rows]
                    d[field] = stats(vector)
                check(frac(d['value']['mean_exact']) == frac(d['reward']['mean_exact']) - frac(d['fee']['mean_exact']),
                      split + '/' + law + '/' + arm + '/delta_identity')
                d['mean_expected_action_visit_deltas'] = {ACTIONS[i]: qrecord(sum((row['arms'][arm]['visits'][i] - row['arms']['A']['visits'][i] for row in rows), F(0)) / 16)
                                                         for i in range(6)}
                d['actual_returned_belief'] = {}
                for key in BELIEF_FIELDS:
                    vector = [row['arms'][arm]['belief'][key] - row['arms']['A']['belief'][key] for row in rows]
                    d['actual_returned_belief'][key] = {'equal_world_mean': stats(vector)}
                    if key.startswith('all_state_'):
                        d['actual_returned_belief'][key]['pooled_state_mean_delta'] = qrecord(sum((row['states'] *
                            (row['arms'][arm]['belief'][key] - row['arms']['A']['belief'][key]) for row in rows), F(0)) / states)
                agg['candidate_deltas'][arm] = d
                compact.append({'split': split, 'law': law, 'arm': arm,
                    'mean_delta_reward': d['reward']['mean_decimal_display_only'],
                    'mean_delta_fee': d['fee']['mean_decimal_display_only'],
                    'mean_delta_value': d['value']['mean_decimal_display_only'],
                    'value_world_signs': {k: d['value'][k] for k in ('negative', 'zero', 'positive')},
                    'mean_actual_belief_all_state_brier_delta': d['actual_returned_belief'][BELIEF_FIELDS[0]]['equal_world_mean']['mean_decimal_display_only'],
                    'brier_world_signs': {k: d['actual_returned_belief'][BELIEF_FIELDS[0]]['equal_world_mean'][k] for k in ('negative', 'zero', 'positive')},
                    'mean_action_visit_deltas': {key: value['decimal_display_only'] for key, value in d['mean_expected_action_visit_deltas'].items()}})
            for row in rows:
                per_world[split][law].append({'world': row['world'], 'states': row['states'], 'arms': {
                    arm: {'root_value_exact': str(row['arms'][arm]['value']),
                          'terminal_reward_exact': str(row['arms'][arm]['reward']),
                          'stored_fee_exact': str(row['arms'][arm]['fee']),
                          'root_delta_from_A_exact': str(row['arms'][arm]['delta']),
                          'expected_visits_exact': {ACTIONS[i]: str(row['arms'][arm]['visits'][i]) for i in range(6)},
                          'actual_returned_belief_exact': {key: str(value) for key, value in row['arms'][arm]['belief'].items()}}
                    for arm in ARMS}})
            aggregate[split][law] = agg
    check(COUNTS['arm_world_law_groups'] == 256, 'final/256_groups')
    check(COUNTS['worlds'] == 32 and COUNTS['world_laws'] == 64, 'final/world_counts')
    check(COUNTS['source_reported_states'] == 15066, 'final/source_states')
    return {'aggregates': aggregate, 'per_world': per_world,
            'action_transition_matrices_all_states_not_occupancy_weighted': action_matrices,
            'action_change_counts_counted_once_per_world_not_once_per_law': matrix_summaries,
            'action_order': list(ACTIONS), 'compact_rows': compact,
            'actual_returned_belief_pair_identity_checked': ['A=Q26', 'B35=Q26_B35'],
            'scope': ['posthoc reuse of the already exposed frozen new32 evaluations',
                      'normalized exact retained scalar accounting; not new value or occupancy computation',
                      'PDI equality checks the retained scalar against V difference; no independent edgewise PDI reconstruction',
                      'all-state Brier is the actual returned probability metric; not score-implied calibration',
                      'equal-world and pooled-state means are explicitly distinct',
                      'action matrices are all-state counts, not causal neuron attribution',
                      'no new candidates, selection, graph, forward, solver, training or test data']}


def deadline(_sig, _frame):
    raise TimeoutError('frozen 30-second wall budget exceeded')


def main():
    started = time.monotonic()
    cpu_start = time.process_time()
    sys.set_int_max_str_digits(20000)
    allowed = os.sched_getaffinity(0)
    chosen_cpu = min(allowed)
    os.sched_setaffinity(0, {chosen_cpu})
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (19, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGXCPU, deadline)
    signal.alarm(30)
    OUT.mkdir(exist_ok=False)
    source = Path(__file__).read_bytes()
    pins_raw = (HERE / 'INPUT_PINS.json').read_bytes()
    plan = json.loads((HERE / 'PLAN.json').read_text())
    if sha(source) != plan['source_sha256'] or sha(pins_raw) != plan['input_pins_sha256']:
        raise RuntimeError('source/plan identity mismatch')
    save('ATTEMPT.json', {'schema': 'new32-public-accounting-attempt-v1', 'source_sha256': sha(source),
         'input_pins_sha256': sha(pins_raw), 'selected_cpu': chosen_cpu,
         'limits': {'address_space_bytes': 268435456, 'cpu_soft_seconds': 19,
                    'cpu_hard_seconds': 20, 'wall_seconds': 30},
         'one_attempt_no_automatic_retry': True})
    result = {'schema': 'new32-public-accounting-result-v1'}
    try:
        result.update(audit(json.loads(pins_raw)))
        result['status'] = 'PASS_EXACT_PUBLIC_ACCOUNTING' if not FAILURES else 'FAILED_ACCOUNTING_CHECKS'
    except BaseException as exc:
        result['status'] = 'FAILED_OR_PARTIAL'
        result['exception'] = {'type': type(exc).__name__, 'message': str(exc)}
    result['checks_failed'] = FAILURES
    result['counts'] = COUNTS
    result['wall_seconds'] = time.monotonic() - started
    result['cpu_seconds'] = time.process_time() - cpu_start
    result['maxrss_kib'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    identity = save('RESULTS.json', result)
    save('COMPACT.json', {key: result[key] for key in ('schema', 'status', 'counts', 'checks_failed',
         'wall_seconds', 'cpu_seconds', 'maxrss_kib')} | {'result_identity': identity,
         'rows': result.get('compact_rows', []), 'exception': result.get('exception')})
    signal.alarm(0)
    print(json.dumps({'status': result['status'], 'counts': COUNTS, 'failed_checks': len(FAILURES),
                      'wall_seconds': result['wall_seconds'], 'cpu_seconds': result['cpu_seconds'],
                      'result_identity': identity}, sort_keys=True))
    return 0 if result['status'] == 'PASS_EXACT_PUBLIC_ACCOUNTING' else 1


if __name__ == '__main__':
    raise SystemExit(main())
