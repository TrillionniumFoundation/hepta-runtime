#!/usr/bin/env python3
"""One frozen exact factorial accounting pass over retained public scalar evidence."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
from fractions import Fraction as F

HERE = Path(__file__).resolve().parent
OUT = HERE / 'run_v1'
INPUT = Path('/workspace/scratch/51771058d29e/pending_sources/wsp_new32_public_accounting_v1/run_v1/RESULTS.json')
INPUT_BYTES = 683341
INPUT_SHA256 = '653f356331cc33ace3ce88d9dce1cadca4ef52f550b6f7856a93bf0032fadc54'
ARMS = ('A', 'Q26', 'B35', 'Q26_B35')
SPLITS = ('iid', 'ood')
LAWS = ('learned', 'independent')
QUANTITIES = {'V': 'root_value_exact', 'reward': 'terminal_reward_exact', 'fee': 'stored_fee_exact'}
CONTRASTS = ('Q-A', 'B-A', 'QB-A', 'QB-B', 'QB-Q', 'QB-Q-B+A')
BELIEF = ('all_state_expected_bernoulli_brier_exact',
          'all_state_soft_target_squared_error_exact',
          'root_expected_bernoulli_brier_exact')
COUNTS = {'input_files': 0, 'input_bytes': 0, 'world_laws': 0, 'value_reward_fee_identities': 0,
          'belief_summary_metric_interactions': 0, 'contrast_scalar_values': 0,
          'conditional_effect_pairs': 0, 'aggregate_vectors': 0, 'checks': 0,
          'new_model_forward': 0, 'new_DP': 0, 'new_graph': 0, 'new_solver': 0,
          'new_training': 0, 'new_candidates': 0, 'new_data': 0, 'private_arrays': 0}
FAILURES = []


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def check(ok, label):
    COUNTS['checks'] += 1
    if not ok:
        FAILURES.append(label)
        if len(FAILURES) > 100:
            raise RuntimeError('failure evidence cap')


def exact(value):
    if not isinstance(value, str) or len(value) > 20000:
        raise ValueError('bounded exact scalar string required')
    return F(value)


def sign(value):
    return -1 if value < 0 else 1 if value > 0 else 0


def summary(values):
    return {'count': len(values), 'mean_exact': str(sum(values, F(0)) / len(values)),
            'minimum_exact': str(min(values)), 'maximum_exact': str(max(values)),
            'negative': sum(value < 0 for value in values), 'zero': sum(value == 0 for value in values),
            'positive': sum(value > 0 for value in values),
            'signs_in_fixed_world_order': [sign(value) for value in values],
            'mean_decimal_display_only': float(sum(values, F(0)) / len(values))}


def effects(values):
    a, q, b, qb = (values[arm] for arm in ARMS)
    return {'Q-A': q-a, 'B-A': b-a, 'QB-A': qb-a,
            'QB-B': qb-b, 'QB-Q': qb-q, 'QB-Q-B+A': qb-q-b+a}


def conditional_pairs(rows, first, second):
    matrix = [[0] * 3 for _ in range(3)]
    witnesses = {'positive_to_negative': [], 'negative_to_positive': []}
    for world, values in rows:
        a, b = values[first], values[second]
        matrix[sign(a)+1][sign(b)+1] += 1
        COUNTS['conditional_effect_pairs'] += 1
        if a > 0 and b < 0:
            witnesses['positive_to_negative'].append(world)
        if a < 0 and b > 0:
            witnesses['negative_to_positive'].append(world)
    return {'unconditional_contrast': first, 'conditional_contrast': second,
            'strict_sign_reversals': sum(len(v) for v in witnesses.values()),
            'positive_to_negative': len(witnesses['positive_to_negative']),
            'negative_to_positive': len(witnesses['negative_to_positive']),
            'reversal_worlds': witnesses, 'sign_order': [-1, 0, 1],
            'sign_transition_counts': matrix,
            'zero_is_never_counted_as_strict_reversal': True}


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    if len(raw) > 4 * 1024 * 1024:
        raise RuntimeError('output file cap')
    with (OUT / name).open('xb') as handle:
        handle.write(raw)
    return {'bytes': len(raw), 'sha256': sha(raw)}


def audit():
    raw = INPUT.read_bytes()
    check(len(raw) == INPUT_BYTES and sha(raw) == INPUT_SHA256, 'sole input identity')
    if FAILURES:
        raise ValueError('sole input identity failed')
    COUNTS['input_files'] = 1
    COUNTS['input_bytes'] = len(raw)
    data = json.loads(raw)
    check(data['schema'] == 'new32-public-accounting-result-v1', 'upstream schema')
    check(data['status'] == 'PASS_EXACT_PUBLIC_ACCOUNTING', 'upstream status')
    aggregates, per_world, compact = {}, {}, []
    belief_nonzero = []
    for split in SPLITS:
        aggregates[split], per_world[split] = {}, {}
        for law in LAWS:
            records = data['per_world'][split][law]
            expected_worlds = [f'{split}_{i:02d}' for i in range(16)]
            check([row['world'] for row in records] == expected_worlds, split+'/'+law+'/fixed_order')
            check(len(records) == 16, split+'/'+law+'/count')
            vectors = {quantity: [] for quantity in QUANTITIES}
            per_world[split][law] = []
            for row in records:
                world = row['world']
                arms = row['arms']
                check(set(arms) == set(ARMS), world+'/'+law+'/arms')
                for arm in ARMS:
                    check(exact(arms[arm]['root_value_exact']) == exact(arms[arm]['terminal_reward_exact']) - exact(arms[arm]['stored_fee_exact']),
                          world+'/'+law+'/'+arm+'/V=reward-fee')
                    COUNTS['value_reward_fee_identities'] += 1
                current = {}
                for quantity, field in QUANTITIES.items():
                    e = effects({arm: exact(arms[arm][field]) for arm in ARMS})
                    vectors[quantity].append((world, e))
                    current[quantity] = {name: str(e[name]) for name in CONTRASTS}
                    COUNTS['contrast_scalar_values'] += len(CONTRASTS)
                    check(e['QB-Q-B+A'] == e['QB-B'] - e['Q-A'], world+'/'+law+'/'+quantity+'/Q_interaction_identity')
                    check(e['QB-Q-B+A'] == e['QB-Q'] - e['B-A'], world+'/'+law+'/'+quantity+'/B_interaction_identity')
                interactions = {}
                for metric in BELIEF:
                    values = {arm: exact(arms[arm]['actual_returned_belief_exact'][metric]) for arm in ARMS}
                    interaction = values['Q26_B35'] - values['Q26'] - values['B35'] + values['A']
                    interactions[metric] = str(interaction)
                    check(interaction == 0, world+'/'+law+'/belief_summary/'+metric+'/interaction')
                    if interaction != 0:
                        belief_nonzero.append({'world': world, 'law': law, 'metric': metric, 'interaction_exact': str(interaction)})
                    COUNTS['belief_summary_metric_interactions'] += 1
                per_world[split][law].append({'world': world, 'contrasts_exact': current,
                                             'belief_summary_interactions_exact': interactions})
                COUNTS['world_laws'] += 1
            group = {}
            for quantity in QUANTITIES:
                pairs = vectors[quantity]
                stats = {name: summary([e[name] for _world, e in pairs]) for name in CONTRASTS}
                COUNTS['aggregate_vectors'] += len(CONTRASTS)
                reversals = {'Q_effect_B0_to_B1': conditional_pairs(pairs, 'Q-A', 'QB-B'),
                             'B_effect_Q0_to_Q1': conditional_pairs(pairs, 'B-A', 'QB-Q')}
                group[quantity] = {'contrasts': stats, 'conditional_effect_reversals': reversals}
                compact.append({'split': split, 'law': law, 'quantity': quantity,
                                'means': {name: stats[name]['mean_decimal_display_only'] for name in CONTRASTS},
                                'contrast_sign_counts': {name: {s:stats[name][s] for s in ('negative','zero','positive')} for name in CONTRASTS},
                                'strict_reversals': {key: {k:v[k] for k in ('strict_sign_reversals','positive_to_negative','negative_to_positive')} for key,v in reversals.items()}})
            for name in CONTRASTS:
                check(exact(group['V']['contrasts'][name]['mean_exact']) == exact(group['reward']['contrasts'][name]['mean_exact']) - exact(group['fee']['contrasts'][name]['mean_exact']),
                      split+'/'+law+'/'+name+'/mean_V=reward-fee')
            aggregates[split][law] = group
    check(COUNTS['world_laws'] == 64, '64 world-law pairs')
    check(COUNTS['value_reward_fee_identities'] == 256, '256 V identities')
    check(COUNTS['belief_summary_metric_interactions'] == 192, '192 retained belief-summary interactions')
    check(COUNTS['contrast_scalar_values'] == 1152, '1152 frozen contrast scalars')
    check(COUNTS['conditional_effect_pairs'] == 384, '384 conditional-effect pairs')
    check(COUNTS['aggregate_vectors'] == 72, '72 vectors of 16 worlds')
    return {'aggregates': aggregates, 'per_world': per_world, 'compact_rows': compact,
            'nonzero_belief_summary_interactions': belief_nonzero,
            'scope': ['posthoc algebra on already exposed frozen new32 public accounting',
                      'paired conditional effects are within the same retained world-law and scalar quantity',
                      'two laws of one world and four arms are correlated, not independent samples',
                      'positive fee means higher cost; signs are numerical, not uniformly beneficial',
                      '192 checks are 64 world-law times three retained summary metrics, not 192 individual states',
                      'belief metrics are all-state expected Bernoulli Brier, all-state soft-target MSE, and root expected Brier',
                      'no significance claim, neuron-level causal attribution, new policy selection or new holdout']}


def timeout(_sig, _frame):
    raise TimeoutError('frozen CPU or wall limit')


def main():
    started, cpu = time.monotonic(), time.process_time()
    sys.set_int_max_str_digits(20000)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS, (128*1024*1024, 128*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU, (9, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4*1024*1024, 4*1024*1024))
    signal.signal(signal.SIGALRM, timeout)
    signal.signal(signal.SIGXCPU, timeout)
    signal.alarm(12)
    OUT.mkdir(exist_ok=False)
    plan_raw = (HERE/'PLAN.json').read_bytes()
    plan = json.loads(plan_raw)
    seal = json.loads((HERE/'SOURCE_SEAL.json').read_text())
    if sha(Path(__file__).read_bytes()) != seal['source_sha256'] or sha(plan_raw) != seal['plan_sha256']:
        raise ValueError('frozen source/plan identity')
    save('ATTEMPT.json', {'source_sha256':seal['source_sha256'],'plan_sha256':seal['plan_sha256'],
                         'input_sha256':INPUT_SHA256,'attempts_max':1,'automatic_retries':0,
                         'one_cpu':True,'AS_bytes':134217728,'CPU_hard_seconds':10,'inner_alarm_seconds':12,'outer_hard_seconds':15})
    result = {'schema':'new32-factorial-accounting-result-v1'}
    try:
        result.update(audit())
        result['status'] = 'PASS_EXACT_FACTORIAL_ACCOUNTING' if not FAILURES else 'FAILED_CHECKS'
    except BaseException as exc:
        result['status'] = 'FAILED_OR_PARTIAL_NO_RETRY'
        result['exception'] = {'type':type(exc).__name__,'message':str(exc)}
    result.update(counts=COUNTS, failed_checks=FAILURES, cpu_seconds=time.process_time()-cpu,
                  wall_seconds=time.monotonic()-started, maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    identity = save('RESULTS.json',result)
    save('COMPACT.json',{key:result[key] for key in ('schema','status','counts','failed_checks','cpu_seconds','wall_seconds','maxrss_kib')} |
         {'rows':result.get('compact_rows',[]),'result_identity':identity,'exception':result.get('exception')})
    signal.alarm(0)
    print(json.dumps({'status':result['status'],'counts':COUNTS,'cpu_seconds':result['cpu_seconds'],
                      'wall_seconds':result['wall_seconds'],'result_identity':identity},sort_keys=True))
    return 0 if result['status']=='PASS_EXACT_FACTORIAL_ACCOUNTING' else 1


if __name__ == '__main__':
    raise SystemExit(main())
