"""Review-gated read-only substitution into fixed177 saved E6 values."""
from pathlib import Path
from collections import Counter
from fractions import Fraction as F
import argparse, copy, json, resource, signal, sys, time, traceback
from common import *
from core import prepare_law, fixed_terminals, diagnose_rows

ROOT = Path(__file__).resolve().parents[1]

def load_checked(root, item, counts):
    return decode(checked(root, item, counts), item['relative_path'].endswith('.gz'))

def baseline_binding(input_root, manifest, counts):
    models = {}
    for arm in ('parent', 'e6'):
        item = manifest['globals']['run_v1/baselines/'+arm+'/MODEL.json.gz']
        models[arm] = load_checked(input_root, item, counts)
        net = models[arm]['network']
        need(len(net['w2']) == len(net['b2']) == 4 and all(len(r) == 48 for r in net['w2']),
             'actual original four-by48 head plus four biases')
    fixed = copy.deepcopy(models['e6'])
    fixed['network']['w2'][:3] = copy.deepcopy(models['parent']['network']['w2'][:3])
    fixed['network']['b2'][:3] = copy.deepcopy(models['parent']['network']['b2'][:3])
    need(canonical(fixed) == canonical(models['parent']), 'all literal non-Q model fields fixed')
    return {'non_Q_model_literals_equal': True,
            'parent_sha256': manifest['globals']['run_v1/baselines/parent/MODEL.json.gz']['sha256'],
            'e6_sha256': manifest['globals']['run_v1/baselines/e6/MODEL.json.gz']['sha256']}

def process_case(input_root, case, baseline, counts, budget):
    f = case['files']
    world = load_checked(input_root, f['world'], counts)
    n = case['states']
    need(world['root'] == 0 and len(world['states']) == len(world['masks']) == n,
         'bound root0 and original world extent')
    need(set(world['raw_laws']) == set(LAWS), 'both and only original laws')
    binding = load_checked(input_root, f['body_binding'], counts)
    need(binding['model_sha256'] == baseline['parent_sha256'] and binding['same_call_tanh_observation'] is True,
         'current full original parent body binding')
    need({k: binding['forward'][k] for k in ('bytes', 'sha256')} ==
         {k: f['forward'][k] for k in ('bytes', 'sha256')}, 'saved forward belongs to body binding')
    forward = checked(input_root, f['forward'], counts)
    terminals = fixed_terminals(forward, world['masks'])
    saved = load_checked(input_root, f['values'], counts)
    need(set(saved) == {'actions', 'paths', 'values'}, 'saved exact-value schema')
    action_vectors, values = {}, {}
    for arm in ('e6', 'parent'):
        binary = checked(input_root, f[arm+'_actions'], counts)
        actions = saved['actions'][arm]
        need(len(binary) == len(actions) == n and all(type(a) is int for a in actions)
             and list(binary) == actions, 'saved binary and JSON action identity')
        need(set(saved['values'][arm]) == set(LAWS), 'saved two-law baseline values')
        action_vectors[arm] = actions
        values[arm] = {law: tuple(map(exact_text, saved['values'][arm][law])) for law in LAWS}
        need(all(len(v) == n for v in values[arm].values()), 'complete saved baseline values')
    need(action_vectors['e6'] == action_vectors['parent'], 'current epoch E6 and parent actions still equal')
    need(values['e6'] == values['parent'], 'current epoch E6 and parent exact values still equal')
    occupancy = {law: tuple(map(exact_text, saved['paths']['e6'][law]['root_occupancy'])) for law in LAWS}
    need(all(len(v) == n and v[0] == 1 for v in occupancy.values()), 'saved root occupancy extent and root mass')
    summary = load_checked(input_root, f['case_summary'], counts)
    need(summary['case_id'] == case['case_id'] and summary['states'] == n and
         summary['role'] == case['role'], 'original summary case/state/role')
    conflicts = summary['two_law_restricted_optimal_action_conflict_states']
    laws = {law: prepare_law(world['raw_laws'][law], world['states'], world['masks'], counts, budget)
            for law in LAWS}
    rows, stats = diagnose_rows(world['states'], world['masks'], laws, action_vectors['e6'],
                                values['e6'], terminals, conflicts, occupancy, counts, budget)
    return rows, stats

def add_group(groups, name, stats):
    group = groups.setdefault(name, {'counts': Counter(), 'safe_action_cardinality_histogram': Counter()})
    group['counts'].update(stats['counts'])
    group['safe_action_cardinality_histogram'].update(stats['safe_action_cardinality_histogram'])

def interruption(signum, frame):
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(2)
    raise TimeoutError('frozen diagnostic resource deadline signal '+str(signum))

def admit(review_path):
    review = decode(Path(review_path).read_bytes())
    need(review.get('schema') == 'hepta.e6-safe-actions.review.v1' and
         review.get('actual_diagnostic_authorized') is True and
         review.get('one_actual_run_only') is True, 'separate root review before actual diagnostic')
    freeze_raw = (ROOT/'SOURCE_FROZEN.json').read_bytes()
    need(pin(freeze_raw)['sha256'] == review['source_freeze_sha256'], 'review binds complete source freeze')
    frozen = decode(freeze_raw)
    for item in frozen['files']:
        checked(ROOT, item)
    protocol = decode((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
    manifest_raw = (ROOT/'INPUTS_FROZEN.json').read_bytes()
    need(pin(manifest_raw) == {k: protocol['input_manifest'][k] for k in ('bytes', 'sha256')},
         'protocol binds exact input inventory')
    return review, protocol, decode(manifest_raw), pin(freeze_raw)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--review', required=True)
    args = parser.parse_args()
    sys.set_int_max_str_digits(50000)
    budget = Budget()
    signal.signal(signal.SIGALRM, interruption)
    signal.signal(signal.SIGXCPU, interruption)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (118, 120))
    signal.alarm(178)
    review, protocol, manifest, frozen_pin = admit(args.review)
    output = ROOT/'run_v1'
    output.mkdir(exist_ok=False)
    counts, groups, case_reports, conflicts, output_pins = Counter(), {}, [], [], []
    save(output/'STARTED.json', {'source_freeze': frozen_pin, 'review': review,
         'diagnostic_only': True, 'all177_previously_exposed': True})
    try:
        input_root = Path(manifest['input_root'])
        for item in manifest['globals'].values():
            checked(input_root, item, counts)
        baseline = baseline_binding(input_root, manifest, counts)
        for case in manifest['cases']:
            budget.check()
            wall, cpu, previous = time.monotonic(), time.process_time(), counts.copy()
            rows, stats = process_case(input_root, case, baseline, counts, budget)
            relative = 'cases/'+case['case_id']+'/STATE_ROWS.json.gz'
            saved = save(output/relative, {'case_id': case['case_id'], 'rows': rows}, compressed=True)
            saved['relative_path'] = relative
            output_pins.append(saved)
            conflicts.extend({'case_id': case['case_id'], 'role': case['role'],
                              'historical_guard_member': case['historical_guard_member'], **row}
                             for row in rows if row['saved_optimal_conflict'])
            counts['completed_cases'] += 1
            for group in ('all', 'role:'+case['role'], 'source:'+case['source_group'],
                          'stratum:'+case['stratum'], 'historical_guard:'+str(case['historical_guard_member'])):
                add_group(groups, group, stats)
            case_reports.append({k: case[k] for k in ('case_id', 'ordinal', 'role', 'states', 'historical_guard_member')}
                | {'statistics': stats, 'output': saved,
                   'CPU_seconds': time.process_time()-cpu, 'wall_seconds': time.monotonic()-wall,
                   'logical_work': dict(counts-previous)})
        need(counts['completed_cases'] == 177 and groups['all']['counts']['states'] == 76984,
             'all177 complete before aggregate publication')
        need(len(conflicts) == 493, 'exact original saved optimal-conflict extent493')
        need(counts['E6_exact_zero_checks'] == 2*76984, 'every state/law baseline equality checked')
        output_pins.append(save(output/'CASE_SUMMARIES.json', case_reports))
        output_pins.append(save(output/'CONFLICT_STATES.json.gz', conflicts, compressed=True))
        result = {'schema': 'hepta.e6-safe-actions.result.v1',
                  'status': 'COMPLETED_POSTFREEZE_SAVED_VALUE_DIAGNOSTIC',
                  'baseline': baseline, 'groups': groups, 'counts': dict(counts),
                  'source_freeze': frozen_pin, 'input_manifest': protocol['input_manifest'],
                  'Actor_calls': 0, 'fit_calls': 0, 'DP_recomputations': 0, 'candidate_count': 0,
                  'policy_selection_changed': False, 'owner_writes': 0,
                  'all177_previously_exposed': True, 'task_value_A_safe_only': True,
                  'NDU_price_or_offline_amortization_admitted': False,
                  'shared_Q147_parameter_realizability_claimed': False,
                  'whole_new_policy_or_root_gain_claimed': False,
                  'logical_work_is_not_total_machine_instruction_count': True,
                  'CPU_seconds': time.process_time()-budget.cpu,
                  'wall_seconds': time.monotonic()-budget.wall,
                  'peak_rss_KiB': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        output_pins.append(save(output/'RESULT.json', result))
        save(output/'OUTPUT_MANIFEST.json', {'files': output_pins, 'source_freeze': frozen_pin})
        print(json.dumps({'status': result['status'], 'cases': 177, 'states': 76984,
                          'CPU_seconds': result['CPU_seconds'], 'wall_seconds': result['wall_seconds']}))
    except BaseException as error:
        save(output/'FAILED.json', {'status': 'FAILED', 'type': type(error).__name__,
             'message': str(error), 'traceback': traceback.format_exc(), 'counts': dict(counts),
             'source_freeze': frozen_pin, 'completed_output_files': output_pins,
             'CPU_seconds': time.process_time()-budget.cpu, 'wall_seconds': time.monotonic()-budget.wall,
             'partial_results_are_not_complete_domain_claims': True,
             'Actor_calls': 0, 'fit_calls': 0, 'DP_recomputations': 0, 'candidate_count': 0})
        raise
    finally:
        signal.alarm(0)

if __name__ == '__main__':
    main()
