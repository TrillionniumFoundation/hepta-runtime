"""Post-hoc exact-key necessary precheck, using only retained scientific outputs.

No model or optimizer. No new value/occupancy DP or graph path search.
The only new scientific arithmetic is the declared all-legal-action substitution,
safe-set intersections, and direct checking of the 88 already retained paths.
"""
from fractions import Fraction as F
from pathlib import Path
import io
import ctypes
import os
import resource
import signal
import sys
import time
import types
from alias_core import alias_key, add_member, check_requirements, public_group
from support import need, parse, read_pin, uncompress, load_protocol, check_profile, sha, Output

TERMINAL = (0, 4, 5)
C = {'Actor_calls': 0, 'model_calls': 0, 'candidate_constructions': 0,
     'optimizer_calls': 0, 'autograd_backward_calls': 0, 'scientific_RNG_calls': 0,
     'new_value_DP_passes': 0, 'new_occupancy_DP_passes': 0,
     'occupancy_flow_checks': 0, 'path_graph_passes': 0, 'synthetic_value_DP_passes': 0,
     'all_action_Bellman_substitutions': 0, 'baseline_zero_advantage_assertions': 0,
     'old_center_records': 0, 'old_membership_entries': 0, 'fresh_state_records': 0,
     'saved_paths_checked': 0, 'saved_path_edges_checked': 0,
     'target_conditions_checked': 0}


def fraction_record(d):
    need(type(d) is dict and type(d['numerator_hex']) is str
         and type(d['denominator_hex']) is str, 'packed exact rational')
    n, den = int(d['numerator_hex'], 16), int(d['denominator_hex'], 16)
    need(den > 0, 'positive denominator')
    return F(n, den)


def value_vector(items):
    result = []
    for pair in items:
        need(type(pair) is list and len(pair) == 2 and all(type(v) is str for v in pair), 'saved exact value pair')
        n, den = map(lambda x: int(x, 16), pair)
        need(den > 0, 'positive saved denominator')
        result.append(F(n, den))
    return result


def packed(x):
    return [hex(x.numerator), hex(x.denominator)]


def main():
    start = time.monotonic()
    os.umask(0o077)
    need(len(sys.argv) == 3, 'protocol path and SHA')
    p, protocol_raw = load_protocol(sys.argv[1], sys.argv[2])
    parent = os.getppid()
    need(parent > 1, 'live owner parent')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent,
         'parent-death guard installed without launch race')
    r = p['resources']
    resource.setrlimit(resource.RLIMIT_CPU, (r['CPU_soft_seconds'], r['CPU_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_AS, (r['AS_bytes'],)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (r['output_total_bytes'],)*2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(set(r['affinity']).issubset(os.sched_getaffinity(0)), 'fixed affinity available')
    os.sched_setaffinity(0, set(r['affinity']))
    for key, value in r['thread_env'].items():
        need(os.environ.get(key) == value, 'fixed single-thread environment')
    def timeout(*_):
        raise TimeoutError('frozen scientific wall cap')
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(r['wall_seconds'])
    out = Output(p['output_root'], r['output_total_bytes'])
    out.save('STARTED.json', {'protocol_sha256': sha(protocol_raw), 'counts': C,
        'pid': os.getpid(), 'automatic_retry': False})
    try:
        b = {k: read_pin(pin) for k, pin in p['inputs'].items()}
        import numpy as np
        before_profile = check_profile(p, np)
        for name in ('scan/outer', 'scan/supervisor'):
            d = parse(b[name]); need(d['status'] == 'COMPLETE' and d['exit_code'] == 0, 'original fresh successful terminal')
        scan = parse(b['prior_scan/result'])
        need(scan['status'] == 'COMPLETE' and scan['states'] == 7140 and scan['targets'] == 44,
             'completed original target domain')
        need(scan['complete_targets']['sha256'] == sha(b['prior_scan/targets']), 'saved target commitment')
        capture = parse(b['tail/result'])
        need(capture['status'] == 'COMPLETE' and capture['counts']['model_output_words_checked'] == 57120
             and capture['H49']['sha256'] == sha(b['tail/H49']), 'qualified saved hidden capture')
        need(capture['model_sha256'] == sha(b['old/r3_model']) == p['r3_model_sha256'], 'same R3 baseline')
        original_protocol = parse(b['scan/original_protocol'])
        need(original_protocol['models']['r3']['sha256'] == p['r3_model_sha256'], 'original fresh model identity')
        manifest = parse(b['scan/manifest'])
        for name, raw in b.items():
            if name.startswith('scan/private/'):
                need(manifest['files'][name[len('scan/'):]] == {'bytes': len(raw), 'sha256': sha(raw)}, 'original output manifest')
        # Execute only the retained pure law functions; never invoke its evaluate().
        core = types.ModuleType('pinned_original_value_core')
        exec(compile(b['scan/value_core'], '<pinned-original-value-core>', 'exec'), core.__dict__)
        with np.load(io.BytesIO(b['old/problem_numeric']), allow_pickle=False) as z:
            old_h = z['H'].copy()  # C, gradients and curvature are not materialized.
        centers = parse(uncompress(b['old/problem_exact']))['centers']
        need(old_h.dtype.str == '<f8' and old_h.shape == (8202, 49)
             and len(centers) == 8202 and np.isfinite(old_h).all()
             and np.all(old_h[:, -1] == 1), 'complete original old center matrix')
        with np.load(io.BytesIO(b['tail/H49']), allow_pickle=False) as z:
            need(set(z.files) == {'H', 'masks', 'world_offsets'}, 'saved hidden schema')
            H, masks, offsets = z['H'].copy(), z['masks'].copy(), z['world_offsets'].copy()
        need(H.dtype.str == '<f8' and H.shape == (7140, 49) and np.isfinite(H).all()
             and np.all(H[:, -1] == 1), 'complete F64 fresh hidden words')
        need(masks.dtype == np.bool_ and masks.shape == (7140, 6)
             and offsets.dtype == np.int64 and offsets.shape == (17,)
             and int(offsets[0]) == 0 and int(offsets[-1]) == 7140
             and np.all(np.diff(offsets) > 0), 'complete masks and original world indexing')
        groups, old_member_ids, old_group_ids = {}, set(), set()
        for i, center in enumerate(centers):
            legal, safe, members = center['legal'], center['safe'], center['members']
            need(type(legal) is list and legal == sorted(set(legal))
                 and all(type(a) is int and 0 <= a < 6 for a in legal), 'old legal action list')
            need(type(center['group']) is int and center['group'] not in old_group_ids, 'old group identity')
            old_group_ids.add(center['group'])
            need(type(members) is list and members and all(type(v) is int and 0 <= v < 13452 for v in members)
                 and not old_member_ids.intersection(members) and len(members) == len(set(members)), 'old members partition')
            old_member_ids.update(members)
            need(safe and center['witness'] in safe, 'nonempty original safe set with witness')
            key = alias_key(old_h[i].tobytes(order='C'), [a in legal for a in range(6)])
            add_member(groups, key, safe, {'domain': 'old_design_center', 'center_index': i,
                'original_group': center['group'], 'original_members': members, 'safe_actions': safe})
            C['old_center_records'] += 1; C['old_membership_entries'] += len(members)
        need(old_member_ids == set(range(13452)), 'all original old state membership IDs')
        fresh_keys, fresh_rows, worlds = {}, [], []
        for wi in range(16):
            prefix = f'scan/private/world_{wi:02d}/'
            data = parse(uncompress(b[prefix+'INPUTS.json.gz']))
            saved = parse(uncompress(b[prefix+'ALL_EXACT_VALUES.json.gz']))
            receipt = parse(b[prefix+'WORLD_COMPLETE.json'])
            n, root = len(data['states']), data['root']
            begin, end = map(int, offsets[wi:wi+2])
            need(end-begin == n == receipt['states'] and root == receipt['root']
                 and receipt['global_index'] == wi, 'same original world indexing')
            need(np.array_equal(masks[begin:end], np.asarray(data['masks'], dtype=bool)), 'capture legal masks match world')
            with np.load(io.BytesIO(b[prefix+'r3_ORIGINAL_FORWARD.npz']), allow_pickle=False) as z:
                actions, q = z['actions'].copy(), z['q'].copy()
                need(actions.dtype == np.int64 and actions.shape == (n,)
                     and q.dtype.str == '<f8' and q.shape == (n, 6) and np.isfinite(q).all()
                     and np.array_equal(z['legal_masks'], masks[begin:end]), 'original saved actions and scores')
            actions = list(map(int, actions))
            laws, adv = {}, {}
            fixed = [[a]*n for a in range(6)]
            for law_name in ('learned', 'independent'):
                law = core.prepare_law(data['raw_laws'][law_name], data['states'], data['masks'], C)
                values = value_vector(saved['values'][law_name]['r3'])
                need(len(values) == n, 'complete saved R3 exact values')
                advantages = [[None]*6 for _ in range(n)]
                for i in range(n):
                    for a in range(6):
                        if law['masks'][i][a]:
                            advantages[i][a] = core._row(law, fixed[a], i, values)-values[i]
                            C['all_action_Bellman_substitutions'] += 1
                    need(advantages[i][actions[i]] == 0, 'baseline Bellman equality within counted legal substitutions')
                    C['baseline_zero_advantage_assertions'] += 1
                laws[law_name], adv[law_name] = law, advantages
            for i in range(n):
                legal = [a for a in range(6) if data['masks'][i][a]]
                need(actions[i] == max(legal, key=lambda a: (q[i, a], -a)), 'original first legal maximum')
                safe = [a for a in legal if all(adv[name][i][a] >= 0 for name in ('learned', 'independent'))]
                need(actions[i] in safe, 'baseline jointly safe')
                key = alias_key(H[begin+i].tobytes(order='C'), list(map(bool, masks[begin+i])))
                fresh_keys[(wi, i)] = key
                gid = add_member(groups, key, safe, {'domain': 'fresh5', 'world': wi,
                    'state': i, 'safe_actions': safe})
                fresh_rows.append({'world': wi, 'state': i, 'global_index': begin+i,
                    'group_index': gid, 'R3_action': actions[i], 'legal': legal, 'common_safe_actions': safe,
                    'advantages': {name: [None if v is None else packed(v) for v in adv[name][i]]
                                   for name in ('learned', 'independent')}})
                C['fresh_state_records'] += 1
            worlds.append({'data': data, 'receipt': receipt, 'actions': actions, 'q': q, 'laws': laws, 'adv': adv})
        need(C['all_action_Bellman_substitutions'] == 53766 and C['baseline_zero_advantage_assertions'] == 14280
             and C['law_graphs_validated'] == 32 and C['all_action_edges_validated'] == 15530
             and len(fresh_rows) == 7140, 'complete predeclared substitution extent')
        empty_group_indices = [g['group_index'] for g in groups.values() if not g['safe_intersection']]
        targets = parse(uncompress(b['prior_scan/targets']))
        need(type(targets) is list and len(targets) == 44, 'all retained targets')
        targets.sort(key=lambda t: (-fraction_record(t['joint_occupancy_advantage_ranking_score']),
                                   t['world'], t['state'], t['target_action']))
        checked, seen_targets = [], set()
        for rank, target in enumerate(targets):
            wi, state, action = target['world'], target['state'], target['target_action']
            need(all(type(x) is int for x in (wi, state, action)) and 0 <= wi < 16
                 and (wi, state, action) not in seen_targets, 'unique target identity')
            seen_targets.add((wi, state, action))
            w = worlds[wi]; n = len(w['actions'])
            need(0 <= state < n and 0 <= action < 6 and w['data']['masks'][state][action]
                 and target['R3_action'] == w['actions'][state], 'saved target legal identity')
            reqs = [{'key': fresh_keys[(wi, state)], 'action': action, 'world': wi,
                     'state': state, 'kind': 'target'}]
            score_terms = []
            for law_name in ('learned', 'independent'):
                record = target['laws'][law_name]
                advantage = w['adv'][law_name][state][action]
                need(advantage == fraction_record(record['advantage']) and advantage > 0, 'same strict positive target advantage')
                occupancy = fraction_record(record['original_occupancy'])
                need(0 < occupancy <= 1, 'retained qualified positive occupancy')
                score_terms.append(occupancy*advantage)
                cur, probability = w['data']['root'], F(1)
                path = record['path_to_preserve']
                need(type(path) is list and len(path) <= 6, 'bounded retained path')
                for step in path:
                    u, ac, child = step['state'], step['action'], step['child']
                    prob = fraction_record(step['probability'])
                    need(all(type(x) is int for x in (u, ac, child)) and u == cur and u < child < n
                         and u != state and ac == w['actions'][u] and ac not in TERMINAL and prob > 0,
                         'retained original policy path step excludes target action')
                    need(any(pr == prob and ch == child for pr, ch, _ in w['laws'][law_name]['edges'][u][ac]),
                         'retained step is an actual normalized original edge')
                    reqs.append({'key': fresh_keys[(wi, u)], 'action': ac, 'world': wi,
                                 'state': u, 'kind': 'preserved_path', 'law': law_name})
                    probability *= prob; cur = child; C['saved_path_edges_checked'] += 1
                need(cur == state and probability == fraction_record(record['one_path_probability'])
                     and 0 < probability <= occupancy
                     and probability*advantage == fraction_record(record['conditional_root_gain_lower_bound']),
                     'complete saved root-to-target path and exact product')
                C['saved_paths_checked'] += 1
            need(min(score_terms) == fraction_record(target['joint_occupancy_advantage_ranking_score']), 'fixed exact ranking score')
            legal = [a for a in range(6) if w['data']['masks'][state][a]]
            safe = [a for a in legal if all(w['adv'][name][state][a] >= 0 for name in ('learned', 'independent'))]
            need(safe == target['common_safe_actions'], 'saved target safe set exact match')
            terminal_legal = [a for a in TERMINAL if a in legal]
            best_terminal = max(terminal_legal, key=lambda a: (w['q'][state, a], -a)) if terminal_legal else None
            blocked = action in TERMINAL and action != best_terminal
            need(blocked is target['fixed_B_unlimited_Q_cannot_choose_target'], 'unchanged fixed-B terminal order')
            condition = check_requirements(groups, reqs)
            row = {'rank': rank, 'world': wi, 'state': state, 'target_action': action,
                   'joint_occupancy_advantage_ranking_score': packed(min(score_terms)),
                   'fixed_B_terminal_order_pass': not blocked,
                   'fixed_B_best_legal_terminal': best_terminal, **condition}
            row['global_nonempty_safe_intersections'] = not empty_group_indices
            row['all_necessary_conditions_pass'] = (condition['alias_necessary_condition_pass']
                and not blocked and not empty_group_indices)
            checked.append(row); C['target_conditions_checked'] += 1
        need(C['saved_paths_checked'] == 88 and C['target_conditions_checked'] == 44, 'all targets and both retained paths')
        selected = next((row for row in checked if row['all_necessary_conditions_pass']), None)
        pins = {
            'fresh_safe_advantages': out.save('FRESH_SAFE_ADVANTAGES.private.json.gz', fresh_rows, True),
            'complete_groups': out.save('COMPLETE_ALIAS_GROUPS.private.json.gz', [public_group(g) for g in groups.values()], True),
            'all_target_results': out.save('ALL_44_TARGET_CONDITIONS.private.json.gz', checked, True),
            'selected': out.save('SELECTED_TARGET.private.json', {'selected': selected,
                'empty_safe_intersection_group_indices': empty_group_indices,
                'parameter_feasibility_proved': False, 'candidate_generated': False})}
        need(check_profile(p, np) == before_profile, 'terminal runtime closure')
        for pin in list(p['inputs'].values())+list(p['source_pins'].values()):
            read_pin(pin)
        need(Path(sys.argv[1]).read_bytes() == protocol_raw, 'terminal protocol closure')
        result = {'schema': 'wsp.fresh5.exact-hidden-alias-necessary-precheck.v1', 'status': 'COMPLETE',
            'protocol_sha256': sha(protocol_raw), 'counts': C, 'unique_alias_groups': len(groups),
            'empty_safe_intersection_groups': sum(not g['safe_intersection'] for g in groups.values()),
            'targets_alias_pass': sum(t['alias_necessary_condition_pass'] for t in checked),
            'targets_all_necessary_pass': sum(t['all_necessary_conditions_pass'] for t in checked),
            'selected': None if selected is None else {k: selected[k] for k in ('rank', 'world', 'state', 'target_action')},
            'complete_private_outputs': pins, 'runtime': before_profile,
            'scope': 'Post-hoc exposed finite-design necessary conditions for a deterministic fixed-hidden readout constrained to the prescribed common-safe sets and retained paths. Passing is not parameter feasibility. Failing is not global NDU or quality impossibility.',
            'old_membership_scope': 'The 8202 old saved center rows and inherited safe/membership contracts are used. Individual old member hidden arrays are not reloaded or requalified under a new raw-word equality claim.',
            'no_cross_mask_inference': True, 'actual_weight_candidate_generated': False,
            'CPU_seconds_before_final_receipts': time.process_time(),
            'wall_seconds_before_final_receipts': time.monotonic()-start,
            'max_RSS_bytes': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024}
        rp = out.save('RESULT.json', result)
        out.save('COMPLETE.json', {'status': 'COMPLETE', 'result': rp, 'counts': C, 'automatic_retry': False})
        print(__import__('json').dumps({'status': 'COMPLETE', 'result': rp, 'counts': C,
            'selected': result['selected']}, sort_keys=True), flush=True)
    except BaseException as error:
        out.save('FAILURE.json', {'status': 'INCOMPLETE_NO_RETRY', 'error': repr(error), 'counts': C,
                 'CPU_seconds': time.process_time(), 'wall_seconds': time.monotonic()-start})
        raise
    finally:
        signal.alarm(0)


if __name__ == '__main__':
    main()
