"""Describe sufficient safe intervals of an exposed saved-score family, without creating weights."""
from fractions import Fraction as F
from pathlib import Path
import argparse, ctypes, json, os, resource, signal, sys, time, traceback
from interval_core import UNIT, need, contains, intersect, union, complement, intersection_union, winner_regions, first_argmax, representative
from fixed_value_core import prepare_law, verify_baseline
from attribution_core import action_parts
from saved_io import ROOT, BOOT, C, sha, canonical, read_pin, save, unpack_gzip, saved_forward, budget

EVENT = 'wsp4e1f-fresh6-scalar-score-safe-region-20261220-r1'
STATUS = 'COMPLETE_EXPOSED_SCORE_PATH_DESCRIPTION'
NAMES = ('STOP', 'WAIT', 'READ', 'REPAIR', 'SUBMIT_0', 'SUBMIT_1')

def execution(protocol, pins):
    C['symbolic_interval_planning_runs'] = 1
    all_bad = []
    by_law_bad = {'learned': [], 'independent': []}
    all_changed = []
    all_rows = []
    world_reports = []
    unsafe_records = []
    state_total = 0
    for wi in range(128):
        budget()
        prefix = f'inputs/world_{wi:03d}/'
        inp = unpack_gzip(read_pin(pins[prefix + 'INPUTS.json.gz']))
        values = unpack_gzip(read_pin(pins[prefix + 'ALL_EXACT_VALUES.json.gz']))['values']
        receipt = json.loads(read_pin(pins[prefix + 'WORLD_COMPLETE.json']))
        states, masks, root = inp['states'], inp['masks'], inp['root']
        n = len(states)
        need(receipt['global_index'] == wi and receipt['root'] == root and receipt['states'] == n and 0 < n <= 5461, 'original world extent')
        need(sha(canonical(inp['public']).rstrip(b'\n')) == receipt['public_sha256'], 'original public identity')
        old_a, old_q = saved_forward(read_pin(pins[prefix + 'base.npz']), n, masks)
        new_a, new_q = saved_forward(read_pin(pins[prefix + 'candidate.npz']), n, masks)
        changed = [i for i in range(n) if old_a[i] != new_a[i]]
        need(len(changed) == receipt['action_changes']['candidate_939b']['f32_576'], 'original endpoint change count')
        C['changed_action_states'] += len(changed)
        C['unchanged_endpoint_winner_lemmas'] += n - len(changed)
        state_total += n
        for i in range(n):
            need(all(old_q[i][a] == new_q[i][a] for a in (0, 4, 5)), 'unchanged saved STOP/Belief terminal scores')
            C['stable_terminal_score_rows'] += 1
        rows = []
        for i in changed:
            q0, q1 = tuple(map(F, old_q[i])), tuple(map(F, new_q[i]))
            legal = [a for a in range(6) if masks[i][a]]
            regions = winner_regions(q0, q1, legal, C)
            need(contains(regions[old_a[i]], F(0)) and contains(regions[new_a[i]], F(1)), 'regions reproduce saved endpoint actions')
            rows.append({'world': wi, 'split': receipt['split'], 'state_index': i, 'root_state': i == root,
                         'old_action': old_a[i], 'endpoint_action': new_a[i], 'q0': q0, 'q1': q1,
                         'legal': legal, 'regions': regions, 'advantages': {}})
        for law_name in ('learned', 'independent'):
            budget()
            law = prepare_law(inp['raw_laws'][law_name], states, masks, C)
            v = [F(int(a, 16), int(b, 16)) for a, b in values[law_name]['f32_576']]
            verify_baseline(law, old_a, v, C)
            original_root = receipt['root_utility'][law_name]['f32_576']
            need(v[root] == F(int(original_root['numerator_hex'], 16), int(original_root['denominator_hex'], 16)), 'original baseline root identity')
            for row in rows:
                i = row['state_index']
                advs = {}
                for a in row['regions']:
                    advs[a] = sum(action_parts(law, i, a, v), F(0)) - v[i]
                    C['state_action_advantage_evaluations'] = C.get('state_action_advantage_evaluations', 0) + 1
                need(advs[row['old_action']] == 0, 'baseline action exact zero advantage')
                row['advantages'][law_name] = advs
        world_bad = []
        world_changed = []
        for row in rows:
            for a, region in row['regions'].items():
                if a != row['old_action']:
                    all_changed.append(region)
                    world_changed.append(region)
                negative_laws = [law for law in ('learned', 'independent') if row['advantages'][law][a] < 0]
                for law in negative_laws:
                    by_law_bad[law].append(region)
                if negative_laws:
                    need(a != row['old_action'] and not contains(region, F(0)), 'baseline alpha zero always safe')
                    all_bad.append(region)
                    world_bad.append(region)
                    unsafe_records.append({'world': wi, 'split': row['split'], 'state_index': row['state_index'],
                        'old_action': row['old_action'], 'selected_action': a, 'region': region,
                        'negative_laws': negative_laws,
                        'advantages': {law: row['advantages'][law][a] for law in ('learned', 'independent')}})
        safe = complement(world_bad)
        changed_set = union(world_changed)
        need(any(contains(x, F(0)) for x in safe), 'world baseline included')
        report = {'world': wi, 'split': receipt['split'], 'states': n, 'root': root,
                  'endpoint_action_changes': len(changed), 'action_regions': sum(len(row['regions']) for row in rows),
                  'unsafe_action_regions': len(world_bad), 'pointwise_safe_intervals_both_laws': safe,
                  'any_state_action_change_intervals': changed_set,
                  'pointwise_safe_nontrivial_intervals': intersection_union(safe, changed_set)}
        save(f'world_{wi:03d}/ENVELOPES_AND_ADVANTAGES.json.gz', rows, True)
        save(f'world_{wi:03d}/COMPLETE.json', report)
        all_rows.extend(rows)
        world_reports.append(report)
        C['worlds_completed'] += 1
    need(state_total == 55930 and C['changed_action_states'] == 993 and C['unchanged_endpoint_winner_lemmas'] == 54937, 'fixed scientific extents')
    need(C['baseline_residual_rows'] == 111860 and C['saved_argmax_checks'] == 111860 and C['stable_terminal_score_rows'] == 55930, 'all original state checks')
    need(C['law_graphs_validated'] == 256 and C['changed_state_envelopes'] == 993, 'complete graph/envelope counts')
    need(C['affine_pair_constraints'] <= 29790 and C.get('state_action_advantage_evaluations', 0) <= 11916, 'predeclared combinatorial caps')
    unsafe_union = union(all_bad)
    safe = complement(unsafe_union)
    changed_set = union(all_changed)
    nontrivial = intersection_union(safe, changed_set)
    alpha = representative(nontrivial if nontrivial else safe)
    need(alpha is not None and any(contains(x, F(0)) for x in safe), 'nonempty safe set contains original policy')
    need(any(contains(x, alpha) for x in safe), 'selected descriptive representative safe')
    witness_rows = []
    selected_changes = {'iid': 0, 'ood': 0}
    root_changes = {'iid': 0, 'ood': 0}
    C['score_family_representatives_described'] = 1
    law_min_advantage = {law: F(0) for law in ('learned', 'independent')}
    for row in all_rows:
        a = first_argmax(row['q0'], row['q1'], row['legal'], alpha)
        C['representative_saved_score_argmax_checks'] = C.get('representative_saved_score_argmax_checks', 0) + 1
        need(contains(row['regions'][a], alpha), 'representative exact interval selection')
        need(all(row['advantages'][law][a] >= 0 for law in ('learned', 'independent')), 'representative both-law nonnegative advantages')
        for law in ('learned', 'independent'):
            law_min_advantage[law] = min(law_min_advantage[law], row['advantages'][law][a])
        if a != row['old_action']:
            split = row['split']
            need(split in selected_changes, 'known original split')
            selected_changes[split] += 1
            root_changes[split] += int(row['root_state'])
            witness_rows.append({'world': row['world'], 'split': split, 'state_index': row['state_index'],
                                 'root_state': row['root_state'], 'old_action': row['old_action'], 'selected_action': a,
                                 'advantages': {law: row['advantages'][law][a] for law in ('learned', 'independent')}})
    if nontrivial:
        need(sum(selected_changes.values()) > 0, 'nontrivial representative changes at least one exposed state')
    else:
        need(sum(selected_changes.values()) == 0, 'no claimed nontrivial safe representative')
    save('GLOBAL_UNSAFE_REGION_WITNESSES.json.gz', unsafe_records, True)
    save('REPRESENTATIVE_CHANGED_STATES.json.gz', witness_rows, True)
    return {'worlds': 128, 'states': state_total, 'endpoint_action_changes': 993,
            'unsafe_action_regions_with_multiplicity': len(all_bad), 'global_unsafe_union': unsafe_union,
            'global_pointwise_safe_intervals_both_laws': safe,
            'global_safe_by_law': {law: complement(bad) for law, bad in by_law_bad.items()},
            'any_state_action_change_intervals': changed_set, 'global_safe_nontrivial_intervals': nontrivial,
            'representative_alpha': alpha, 'representative_selection': 'midpoint of rightmost nontrivial-safe component; otherwise rightmost safe component; singleton kept exact',
            'representative_action_changes_by_split': selected_changes, 'representative_root_action_changes_by_split': root_changes,
            'representative_minimum_all_state_advantage_by_law': law_min_advantage,
            'world_reports': world_reports,
            'proof_scope': 'Finite saved DAGs, exact rational lift of stored F64 scores and normalized stored transition words. All-state nonnegative baseline advantage is sufficient for nondecrease at every state under each of two endpoint laws separately.',
            'not_yet_qualified': ['actual interpolated weight execution and rounding', 'intermediate mixed transition laws', 'old49 protection set for a new candidate', 'fresh held-out quality', 'physical CTMC or live trading'],
            'new_weights_emitted': False, 'quality_admission': False}

def main(a):
    pb = (ROOT / 'preparation/PROTOCOL_FROZEN.json').read_bytes()
    need(sha(pb) == a.protocol_sha256, 'frozen protocol identity')
    p = json.loads(pb)
    need(p['status'] == 'ROOT_APPROVED_EXPOSED_SCORE_PATH_DESCRIPTION' and p['event_key'] == EVENT, 'specific authorized event')
    need(os.getppid() == a.parent, 'owner parent')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == a.parent, 'parent guard')
    need(resource.getrlimit(resource.RLIMIT_CPU) == (180, 181) and resource.getrlimit(resource.RLIMIT_AS) == (2147483648, 2147483648), 'inherited fixed limits')
    def timeout(signum, frame):
        raise TimeoutError('score path wall cap')
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(240)
    need(sys.byteorder == 'little' and sys.version == p['python_version'], 'fixed Python')
    manifest = json.loads(read_pin(p['manifest_pin']))
    pins = {x['path']: x for x in manifest['files']}
    need(len(pins) == len(manifest['files']), 'complete unique source/input manifest')
    result = {'status': 'INCOMPLETE', 'event_key': EVENT, 'protocol_sha256': a.protocol_sha256,
              'posthoc_exposed_data': True, 'actual_weight_path_qualified': False, 'quality_admission': False}
    try:
        for x in pins.values(): read_pin(x)
        prior = json.loads(read_pin(pins['inputs/PRIOR_OUTER_RESULT.json']))
        need(prior['status'] == 'COMPLETE', 'completed original world event')
        save('STARTED.json', {'protocol_sha256': a.protocol_sha256, 'counts': dict(C), 'input_files': len(pins)})
        result['score_path'] = execution(p, pins)
        for x in pins.values(): read_pin(x)
        need((ROOT / 'preparation/PROTOCOL_FROZEN.json').read_bytes() == pb, 'unchanged protocol')
        budget()
        result['status'] = STATUS
    except BaseException as error:
        result['status'] = 'FAILED_PRESERVED_NO_RETRY'
        result['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    finally:
        signal.alarm(0)
        result.update(counts=dict(C), worker_CPU_seconds=time.process_time(), worker_wall_before_result=time.monotonic() - BOOT,
                      max_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024)
        save('RESULT.json', result)
    print(json.dumps({'status': result['status'], 'counts': C, 'error': result.get('error')}, sort_keys=True))
    return 0 if result['status'] == STATUS else 1

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol-sha256', required=True)
    parser.add_argument('--parent', required=True, type=int)
    raise SystemExit(main(parser.parse_args()))
