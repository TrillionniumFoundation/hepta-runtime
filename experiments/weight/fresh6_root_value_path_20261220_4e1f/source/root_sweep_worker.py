"""Exact root-value cells of the exposed affine saved-score path; no weight execution."""
from fractions import Fraction as F
from pathlib import Path
import argparse, ctypes, json, os, resource, signal, sys, time, traceback
from interval_core import UNIT, need, interval, contains, intersect, union, intersection_union, first_argmax
from fixed_value_core import prepare_law, verify_baseline, evaluate
from saved_io import ROOT, BOOT, C, sha, canonical, read_pin, save, unpack_gzip, saved_forward, budget

EVENT = 'wsp4e1f-fresh6-exact-root-value-reproduction-20261220-r2'
STATUS = 'COMPLETE_EXPOSED_ROOT_VALUE_SCORE_PATH'
LAWS = ('learned', 'independent')
PASS_CAP, UPDATE_CAP, CELL_CAP, ARGMAX_CAP = 3460, 1603700, 1730, 22437

def rational(x):
    need(type(x) is dict and set(x) == {'n', 'd', 'display'}, 'encoded exact rational')
    need(type(x['n']) is str and type(x['d']) is str and len(x['n']) <= 2048 and len(x['d']) <= 2048, 'bounded input rational')
    n, d = int(x['n'], 16), int(x['d'], 16)
    need(d > 0 and hex(n) == x['n'] and hex(d) == x['d'], 'canonical positive denominator')
    q = F(n, d)
    need(q.numerator == n and q.denominator == d and float(q) == x['display'], 'reduced original rational and display')
    return q

def region(x):
    need(type(x) is list and len(x) == 4, 'saved interval extent')
    r = interval(rational(x[0]), rational(x[1]), x[2], x[3])
    need(r is not None and intersect(r, UNIT) == r, 'saved nonempty unit interval')
    return r

def cells_for(boundaries):
    b = sorted(set(boundaries))
    need(b[0] == 0 and b[-1] == 1 and all(type(x) is F for x in b), 'unit partition boundaries')
    cells = []
    for j, x in enumerate(b):
        cells.append(interval(x, x))
        if j + 1 < len(b):
            cells.append(interval(x, b[j + 1], False, False))
    need(union(cells) == [UNIT], 'singleton and open-cell full cover')
    return cells

def packed_values(v):
    return [[hex(x.numerator), hex(x.denominator)] for x in v]

def execution(protocol, pins):
    C.update(root_value_sweep_events=1, world_cells=0, cell_changed_state_argmax=0,
             unique_world_policies=0, reused_world_policy_cells=0, saved_endpoint_value_comparisons=0,
             world_root_safe_regions=0, global_cells=0, new_weight_candidates=0,
             actual_weight_path_executions=0, full_unchanged_action_lemmas=0)
    bounds = json.loads(read_pin(pins['inputs/ROOT_SWEEP_METADATA_BOUNDS.json']))
    need((bounds['upper_total_cells'], bounds['upper_total_two_law_value_DP_passes'],
          bounds['upper_total_two_law_value_DP_state_updates'], bounds['upper_total_cell_changed_state_argmax']) ==
         (CELL_CAP, PASS_CAP, UPDATE_CAP, ARGMAX_CAP), 'predeclared metadata bounds')
    prior = json.loads(read_pin(pins['inputs/PRIOR_SCORE_PATH_RESULT.json']))
    need(prior['status'] == 'COMPLETE_EXPOSED_SCORE_PATH_DESCRIPTION' and prior['score_path']['states'] == 55930, 'completed exact envelope study')
    world_reports, all_boundaries = [], {F(0), F(1)}
    state_total = changed_total = 0
    for wi in range(128):
        budget()
        prefix = f'inputs/world_{wi:03d}/'
        inp = unpack_gzip(read_pin(pins[prefix + 'INPUTS.json.gz']))
        original_values = unpack_gzip(read_pin(pins[prefix + 'ALL_EXACT_VALUES.json.gz']))['values']
        receipt = json.loads(read_pin(pins[prefix + 'WORLD_COMPLETE.json']))
        states, masks, root = inp['states'], inp['masks'], inp['root']
        n = len(states)
        need(receipt['global_index'] == wi and receipt['states'] == n and receipt['root'] == root and 0 < n <= 5461, 'original world extent')
        need(sha(canonical(inp['public']).rstrip(b'\n')) == receipt['public_sha256'], 'original world public identity')
        old_a, old_q = saved_forward(read_pin(pins[prefix + 'base.npz']), n, masks)
        end_a, end_q = saved_forward(read_pin(pins[prefix + 'candidate.npz']), n, masks)
        changed = [i for i in range(n) if old_a[i] != end_a[i]]
        need(len(changed) == receipt['action_changes']['candidate_939b']['f32_576'], 'original changed-state extent')
        C['full_unchanged_action_lemmas'] += n - len(changed)
        state_total += n
        changed_total += len(changed)
        raw_rows = unpack_gzip(read_pin(pins[prefix + 'ENVELOPES_AND_ADVANTAGES.json.gz']))
        need([x['state_index'] for x in raw_rows] == changed, 'exact complete changed-state envelope order')
        rows, boundaries = [], {F(0), F(1)}
        for r in raw_rows:
            i = r['state_index']
            need(r['world'] == wi and r['split'] == receipt['split'] and r['old_action'] == old_a[i] and r['endpoint_action'] == end_a[i], 'envelope provenance')
            q0, q1 = tuple(map(rational, r['q0'])), tuple(map(rational, r['q1']))
            need(q0 == tuple(map(F, old_q[i])) and q1 == tuple(map(F, end_q[i])), 'envelope score-word identity')
            legal = [a for a in range(6) if masks[i][a]]
            need(r['legal'] == legal, 'envelope legal order')
            regions = {int(a): region(x) for a, x in r['regions'].items()}
            need(all(a in legal for a in regions) and union(regions.values()) == [UNIT], 'saved winner domain')
            for x in regions.values(): boundaries.update(x[:2])
            rows.append((i, q0, q1, legal, regions))
        cells = cells_for(boundaries)
        bound = bounds['worlds'][wi]
        need((bound['world'], bound['states'], bound['changed_states'], bound['cells']) == (wi, n, len(changed), len(cells)), 'world metadata exact match')
        all_boundaries.update(boundaries)
        laws, base_values, end_values = {}, {}, {}
        for law_name in LAWS:
            laws[law_name] = prepare_law(inp['raw_laws'][law_name], states, masks, C)
            base_values[law_name] = [F(int(a, 16), int(b, 16)) for a, b in original_values[law_name]['f32_576']]
            end_values[law_name] = [F(int(a, 16), int(b, 16)) for a, b in original_values[law_name]['candidate_939b']]
            verify_baseline(laws[law_name], old_a, base_values[law_name], C)
            root_words = receipt['root_utility'][law_name]['f32_576']
            need(base_values[law_name][root] == F(int(root_words['numerator_hex'], 16), int(root_words['denominator_hex'], 16)), 'original root identity')
        # Cache only complete action vectors in this world; no cross-world reuse.
        cache = {tuple(old_a): (0, base_values)}
        C['unique_world_policies'] += 1
        cell_reports = []
        for ci, cell in enumerate(cells):
            budget()
            alpha = (cell[0] + cell[1]) / 2
            actions = list(old_a)
            for i, q0, q1, legal, regions in rows:
                a = first_argmax(q0, q1, legal, alpha)
                C['cell_changed_state_argmax'] += 1
                need(a in regions and intersect(regions[a], cell) == cell, 'first legal winner constant on complete cell including ties')
                actions[i] = a
            C['world_cells'] += 1
            need(C['world_cells'] <= CELL_CAP and C['cell_changed_state_argmax'] <= ARGMAX_CAP, 'cell and argmax caps')
            key = tuple(actions)
            reused = key in cache
            if reused:
                policy_id, values = cache[key]
                C['reused_world_policy_cells'] += 1
            else:
                policy_id = len(cache)
                values = {law_name: evaluate(laws[law_name], actions, C, PASS_CAP, UPDATE_CAP) for law_name in LAWS}
                cache[key] = (policy_id, values)
                C['unique_world_policies'] += 1
                save(f'world_{wi:03d}/policy_{policy_id:03d}.json.gz',
                     {'world': wi, 'policy_id': policy_id, 'first_cell': ci, 'actions': actions,
                      'all_state_values': {name: packed_values(v) for name, v in values.items()}}, True)
            if ci == 0:
                need(key == tuple(old_a) and all(values[x] == base_values[x] for x in LAWS), 'alpha zero exact baseline')
            if ci == len(cells) - 1:
                need(key == tuple(end_a), 'alpha one original candidate action vector')
                for law_name in LAWS:
                    need(values[law_name] == end_values[law_name], 'alpha one all-state original candidate exact-value equality')
                    C['saved_endpoint_value_comparisons'] += n
            deltas = {name: values[name][root] - base_values[name][root] for name in LAWS}
            cell_reports.append({'cell_index': ci, 'region': cell, 'representative': alpha, 'policy_id': policy_id,
                                 'reused_complete_policy': reused, 'action_changes': sum(a != b for a, b in zip(actions, old_a)),
                                 'root_action_changed': actions[root] != old_a[root], 'root_deltas': deltas,
                                 'both_roots_nondecreasing': all(x >= 0 for x in deltas.values())})
        safe = union(x['region'] for x in cell_reports if x['both_roots_nondecreasing'])
        report = {'world': wi, 'split': receipt['split'], 'states': n, 'root': root, 'cells': cell_reports,
                  'unique_policies': len(cache), 'baseline_policy_source': prefix + 'ALL_EXACT_VALUES.json.gz',
                  'root_safe_intervals_both_laws': safe}
        C['world_root_safe_regions'] += len(safe)
        save(f'world_{wi:03d}/ROOT_VALUE_CELLS.json.gz', report, True)
        world_reports.append(report)
        C['worlds_completed'] += 1
        # Full values remain in original input or emitted per-policy arrays, not global RAM.
        del cache, laws, base_values, end_values, original_values
    need(state_total == 55930 and changed_total == 993 and C['world_cells'] == CELL_CAP and
         C['cell_changed_state_argmax'] == ARGMAX_CAP and C['saved_endpoint_value_comparisons'] == 111860, 'complete fixed extents')
    need(C['baseline_residual_rows'] == 111860 and C['saved_argmax_checks'] == 111860 and C['law_graphs_validated'] == 256, 'complete baseline and graph checks')
    need(all(sum(w['split'] == split for w in world_reports) == 64 for split in ('iid', 'ood')), 'fixed split counts for group means')
    global_cells = cells_for(all_boundaries)
    need(len(global_cells) <= CELL_CAP, 'global cell bound from world boundary counts')
    pointers = [0] * 128
    current = [{name: F(0) for name in LAWS} for _ in range(128)]
    group_sums = {split + '_' + name: F(0) for split in ('iid', 'ood') for name in LAWS}
    safe_regions, strict_regions, optimal_regions = [], [], []
    best = None
    pending, global_rows = [], []
    for gi, cell in enumerate(global_cells):
        budget()
        alpha = (cell[0] + cell[1]) / 2
        selected = []
        for wi, report in enumerate(world_reports):
            cells = report['cells']
            while pointers[wi] < len(cells) and not contains(cells[pointers[wi]]['region'], alpha):
                pointers[wi] += 1
            need(pointers[wi] < len(cells), 'global ordered world-cell lookup')
            row = cells[pointers[wi]]
            need(intersect(row['region'], cell) == cell, 'entire global cell belongs to one world cell')
            for name in LAWS:
                value = row['root_deltas'][name]
                if value != current[wi][name]:
                    group_sums[report['split'] + '_' + name] += value - current[wi][name]
                    current[wi][name] = value
                    C['aggregate_exact_root_updates'] = C.get('aggregate_exact_root_updates', 0) + 1
            selected.append(row)
        safe = all(v >= 0 for row in current for v in row.values())
        strict = safe and any(v > 0 for row in current for v in row.values())
        mean = sum(group_sums.values(), F(0)) / 256
        if safe:
            safe_regions.append(cell)
            if best is None or mean > best:
                best, optimal_regions = mean, [cell]
            elif mean == best:
                optimal_regions.append(cell)
        if strict: strict_regions.append(cell)
        row = {'global_cell': gi, 'region': cell, 'representative': alpha, 'world_cell_indices': list(pointers),
               'all_256_roots_nondecreasing': safe, 'at_least_one_strict_root_gain': strict,
               'mean_all_256_root_deltas': mean,
               'mean_by_split_and_law': {key: value / 64 for key, value in group_sums.items()},
               'root_sign_counts': {name: {'positive': sum(r[name] > 0 for r in current),
                                         'zero': sum(r[name] == 0 for r in current),
                                         'negative': sum(r[name] < 0 for r in current)} for name in LAWS},
               'state_action_changes': sum(r['action_changes'] for r in selected),
               'root_action_changes': sum(r['root_action_changed'] for r in selected)}
        pending.append(row)
        global_rows.append(row)
        C['global_cells'] += 1
        if len(pending) == 64 or gi == len(global_cells) - 1:
            save(f'global_cells/chunk_{gi // 64:03d}.json.gz', pending, True)
            pending = []
    global_safe = union(safe_regions)
    cross_safe = [UNIT]
    for world in world_reports:
        cross_safe = intersection_union(cross_safe, world['root_safe_intervals_both_laws'])
    need(global_safe == cross_safe and any(contains(x, F(0)) for x in global_safe), 'independent world-safe set intersection agrees with global root predicates')
    optimal = union(optimal_regions)
    need(best is not None and best >= 0 and optimal, 'original baseline provides feasible zero lower bound')
    # Predeclared: midpoint of LEFTMOST optimal connected component, exact singleton retained.
    alpha = (optimal[0][0] + optimal[0][1]) / 2
    need(contains(optimal[0], alpha), 'selected exact representative lies in optimal component')
    selected_row = next(x for x in global_rows if contains(x['region'], alpha))
    need(selected_row['all_256_roots_nondecreasing'] and selected_row['mean_all_256_root_deltas'] == best, 'selected exact maximum on exposed root-safe path')
    selected_worlds = []
    for wi, ci in enumerate(selected_row['world_cell_indices']):
        r = world_reports[wi]['cells'][ci]
        need(contains(r['region'], alpha), 'selected representative world cell')
        selected_worlds.append({'world': wi, 'split': world_reports[wi]['split'], 'cell_index': ci,
                                'policy_id': r['policy_id'], 'root_deltas': r['root_deltas'],
                                'action_changes': r['action_changes'], 'root_action_changed': r['root_action_changed']})
    save('SELECTED_EXPOSED_REPRESENTATIVE.json', {'alpha': alpha, 'global_cell': selected_row,
                                               'worlds': selected_worlds, 'new_weights_emitted': False})
    return {'worlds': 128, 'states': state_total, 'endpoint_action_changes': changed_total,
            'global_root_safe_intervals_both_laws': global_safe, 'global_strict_root_gain_intervals': union(strict_regions),
            'optimal_root_safe_intervals': optimal, 'optimal_mean_all_256_root_deltas': best,
            'representative_alpha': alpha, 'representative_global_cell': selected_row,
            'representative_selection': 'midpoint of leftmost optimal connected component; exact singleton retained',
            'objective': 'equal mean over 128 worlds and both endpoint laws, subject to no negative root delta in any of these 256 exposed cases',
            'source_family': 'exact rational affine interpolation of stored F64 score rows, with first legal action index winning ties',
            'baseline_endpoint_all_state_checks': True, 'new_weights_emitted': False,
            'quality_admission': False, 'posthoc_exposed_data': True,
            'not_yet_qualified': ['actual F32/F64 interpolated weight execution and rounding',
                                  'new candidate old49 protection', 'intermediate mixed transition laws',
                                  'fresh holdout quality', 'real trading returns or physical CTMC']}

def main(a):
    pb = (ROOT / 'preparation/PROTOCOL_FROZEN.json').read_bytes()
    need(sha(pb) == a.protocol_sha256, 'frozen protocol identity')
    p = json.loads(pb)
    need(p['status'] == 'ROOT_APPROVED_EXPOSED_ROOT_VALUE_SCORE_PATH' and p['event_key'] == EVENT, 'specific authorized event')
    need(os.getppid() == a.parent, 'owner parent')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == a.parent, 'parent guard')
    need(resource.getrlimit(resource.RLIMIT_CPU) == (240, 241) and resource.getrlimit(resource.RLIMIT_AS) == (2147483648, 2147483648), 'inherited fixed limits')
    def timeout(signum, frame):
        raise TimeoutError('root sweep wall cap')
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(300)
    need(sys.byteorder == 'little' and sys.version == p['python_version'], 'fixed Python')
    manifest = json.loads(read_pin(p['manifest_pin']))
    pins = {x['path']: x for x in manifest['files']}
    need(len(pins) == len(manifest['files']), 'unique complete source/input manifest')
    result = {'status': 'INCOMPLETE', 'event_key': EVENT, 'protocol_sha256': a.protocol_sha256,
              'quality_admission': False, 'posthoc_exposed_data': True, 'actual_weight_path_qualified': False}
    try:
        for pin in pins.values(): read_pin(pin)
        save('STARTED.json', {'protocol_sha256': a.protocol_sha256, 'counts': dict(C), 'input_files': len(pins)})
        result['root_value_path'] = execution(p, pins)
        for pin in pins.values(): read_pin(pin)
        need((ROOT / 'preparation/PROTOCOL_FROZEN.json').read_bytes() == pb, 'unchanged protocol')
        budget()
        result['status'] = STATUS
    except BaseException as error:
        result['status'] = 'FAILED_PRESERVED_NO_RETRY'
        result['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    finally:
        signal.alarm(0)
        C['value_DP_passes'] = C.get('fresh_value_passes', 0)
        C['value_DP_state_updates'] = C.get('fresh_value_updates', 0)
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
