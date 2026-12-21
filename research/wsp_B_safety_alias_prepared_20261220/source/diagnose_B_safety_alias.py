"""One exact saved-data diagnostic of S_B; no policy DP, forward, solver, or edit."""
from pathlib import Path
import copy
import ctypes
from fractions import Fraction as F
import gzip
import hashlib
import json
import os
import resource
import signal
import struct
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
EVENT = 'wsp4e1f-joint196-b-safety-alias-20261220-r1'
LAWS = ('learned', 'independent')
TERMINALS = (0, 4, 5)
CONTINUATIONS = (1, 2, 3)


def bootstrap():
    if len(sys.argv) != 2:
        raise ValueError('one frozen protocol SHA')
    raw = (ROOT / 'preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != sys.argv[1]:
        raise ValueError('frozen protocol identity')
    p = json.loads(raw)
    if p['event_key'] != EVENT:
        raise ValueError('fixed event identity')
    release = json.loads((ROOT / 'preparation/ROOT_RELEASE.json').read_text())
    if release.get('authorized') is not True or release.get('event_key') != EVENT or release.get('protocol_sha256') != sys.argv[1]:
        raise ValueError('exact independent root release')
    for name, pin in p['source_pins'].items():
        path = ROOT / pin['path']
        if path.resolve() != path or Path(pin['path']).is_absolute() or '..' in Path(pin['path']).parts:
            raise ValueError('frozen local source path')
        b = path.read_bytes()
        if len(b) != pin['bytes'] or hashlib.sha256(b).hexdigest() != pin['sha256']:
            raise ValueError('frozen source: ' + name)
    sys.path.insert(0, str(ROOT / 'source'))
    return p


def limit(kind, soft, hard):
    current = resource.getrlimit(kind)
    if not all(a == resource.RLIM_INFINITY or a >= b for a, b in zip(current, (soft, hard))):
        raise ValueError('inherited resource ceiling is insufficient; no limit may be raised')
    resource.setrlimit(kind, (soft, hard))


def worker_setup(p):
    expected = int(os.environ['WSP_B_DIAGNOSTIC_EXPECTED_PARENT_PID'])
    if os.getppid() != expected:
        raise ValueError('original owned parent')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != expected:
        raise ValueError('owned parent-death binding')
    r = p['resources']
    limit(resource.RLIMIT_CPU, r['worker_CPU_soft_seconds'], r['worker_CPU_hard_seconds'])
    limit(resource.RLIMIT_AS, r['worker_AS_bytes'], r['worker_AS_bytes'])
    limit(resource.RLIMIT_FSIZE, r['single_file_bytes'], r['single_file_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    available = os.sched_getaffinity(0)
    if not set(p['cpu_affinity']).issubset(available):
        raise ValueError('fixed available affinity')
    os.sched_setaffinity(0, p['cpu_affinity'])
    def stop(*_):
        raise TimeoutError('frozen worker CPU/wall limit')
    signal.signal(signal.SIGALRM, stop)
    signal.signal(signal.SIGXCPU, stop)
    signal.alarm(r['worker_wall_seconds'])
    return sorted(available)


def outside_Q(model, need, canonical):
    need(type(model) is dict and model.get('schema') == 'joint-policy-v1'
         and model.get('public_dimensions') == 43 and model.get('head_dimensions') == [85, 48, 4], 'original model schema')
    out = copy.deepcopy(model)
    net = out['network']
    need(len(net['w1']) == len(net['b1']) == 48 and all(len(row) == 85 for row in net['w1']), 'fixed upstream dimensions')
    need(len(net['w2']) == len(net['b2']) == 4 and all(len(row) == 48 for row in net['w2']), 'fixed head dimensions')
    net['w2'][:3] = [[0] * 48 for _ in range(3)]
    net['b2'][:3] = [0] * 3
    return canonical(out)


def main():
    os.umask(0o077)
    start, cpu_start = time.monotonic(), time.process_time()
    p = bootstrap()
    inherited_affinity = worker_setup(p)
    from saved_bytes_io import (need, sha, canonical, pinned, pin_file, npz,
                                fractions_old, fractions_hex, rational,
                                finite_words, actions_from_bytes, Writer)
    import fixed_value_core as core
    run = ROOT / 'run'
    run.mkdir(mode=0o700)
    writer = Writer(run, p['resources']['single_file_bytes'], p['resources']['total_output_bytes'])
    counts = {
        'worlds_loaded': 0, 'worlds_baseline_verified': 0, 'law_graphs_validated': 0,
        'all_action_edges_validated': 0, 'law_continuation_rows': 0,
        'baseline_residual_rows': 0, 'legal_advantage_checks': 0,
        'baseline_zero_reuses': 0, 'nonbaseline_Bellman_substitutions_started': 0,
        'nonbaseline_Bellman_substitutions_completed': 0,
        'states_assigned_to_alias': 0, 'same_input_fixed_word_checks': 0,
        'same_model_alias_saved_output_checks': 0, 'terminal_ordered_pair_comparisons': 0,
        'new_network_forward': 0, 'new_hidden': 0, 'new_head': 0, 'new_Actor': 0,
        'new_argmax': 0, 'new_value_DP': 0, 'new_occupancy_DP': 0,
        'optimizer': 0, 'new_candidate': 0, 'RNG': 0, 'new_target_selection': 0,
        'source_pin_checks_before': len(p['source_pins']), 'source_pin_checks_after': 0,
        'input_pin_checks_before': 0, 'input_pin_checks_after': 0,
    }
    result = {
        'schema': 'wsp.joint196.B-safety-alias-diagnostic.v1', 'event_key': EVENT,
        'protocol_sha256': sys.argv[1], 'status': 'FAILED', 'quality_admission': False,
        'root_value_goal_decided': False, 'all_worlds_already_design_exposed': True,
        'automatic_retry': False, 'counts': counts,
        'scope': 'Exact necessary exclusions for the designated sufficient all-state S_B only; no necessity claim for root-value protection R_B.',
    }
    writer.write('RUN_STARTED.json', {'event_key': EVENT, 'protocol_sha256': sys.argv[1],
                                     'pid': os.getpid(), 'parent_pid': os.getppid(),
                                     'source_pins': p['source_pins']})
    phase = 'FROZEN_INPUT_IDENTITY'
    try:
        need(sys.byteorder == 'little' and sys.platform == 'linux', 'frozen binary64 host interpretation')
        runtime = p['runtime_python']
        need(Path(sys.executable).resolve() == Path(runtime['path']).resolve()
             and pin_file(Path(runtime['path'])) == {'bytes': runtime['bytes'], 'sha256': runtime['sha256']}, 'original Python image')
        source_manifest = json.loads(pinned(ROOT, p['source_manifest']))
        need(source_manifest['files'] == p['source_pins'], 'complete frozen source-manifest binding')
        manifest = json.loads(pinned(ROOT, p['input_manifest']))
        catalog = json.loads(pinned(ROOT, p['catalog']))
        pins = manifest['files']
        for pin in pins.values():
            pinned(ROOT, pin)
            counts['input_pin_checks_before'] += 1
        need(len(catalog['worlds']) == 177 and catalog['contract'] == 'B', 'complete fixed B catalogue')
        model_bytes = {name: pinned(ROOT, pins['model/' + name]) for name in ('candidate_939b', 'f32_576', 'r3')}
        models = {name: json.loads(gzip.decompress(raw)) for name, raw in model_bytes.items()}
        outside = {name: outside_Q(model, need, canonical) for name, model in models.items()}
        need(outside['candidate_939b'] == outside['f32_576'] == outside['r3'], 'complete fixed non-Q artifact equality')
        result['non_Q147_artifact_values_identical'] = True
        result['fixed_non_Q_canonical_sha256'] = sha(outside['r3'])
        result['baseline_model_sha256'] = {name: sha(raw) for name, raw in model_bytes.items()}
        hidden = {}
        for name, spec in catalog['hidden_sources'].items():
            wanted = {spec['H_member']: ((spec['rows'], 49), '<f8'),
                      'masks': ((spec['rows'], 6), '|b1')}
            if spec['world_offsets_count']:
                wanted['world_offsets'] = ((spec['world_offsets_count'],), '<i8')
            loaded = npz(pinned(ROOT, pins[spec['role']]), wanted, spec['members'])
            h = loaded[spec['H_member']]
            finite_words(h, spec['rows'] * 49)
            need(all(h[i * 392 + 384:(i + 1) * 392] == struct.pack('<d', 1.) for i in range(spec['rows'])), 'captured H49 constant-one word')
            need(all(x in (0, 1) for x in loaded['masks']), 'saved hidden legal-mask words')
            offsets = None
            if spec['world_offsets_count']:
                offsets = struct.unpack('<' + str(spec['world_offsets_count']) + 'q', loaded['world_offsets'])
            hidden[name] = {'H': h, 'masks': loaded['masks'], 'offsets': offsets}
        state_map = json.loads(gzip.decompress(pinned(ROOT, pins['mapping/old33_states'])))
        need(len(state_map) == 13452, 'original old33 H49 mapping extent')
        h49_receipt = json.loads(pinned(ROOT, pins['evidence/fresh6_H49_result']))
        need(h49_receipt['status'] == 'COMPLETE'
             and h49_receipt['all_q_belief_logit_words_equal'] is True
             and h49_receipt['counts']['q_belief_logit_words_checked'] == 447440
             and h49_receipt['H49']['sha256'] == pins['hidden/fresh6']['sha256'], 'completed saved Fresh6 H49 word qualification')
        phase = 'ALL_BASELINE_BELLMAN_PRECHECK'
        prepared = []
        for wi, item in enumerate(catalog['worlds']):
            need(item['world'] == wi and item['baseline'] == ('candidate_939b' if wi < 49 else 'f32_576'), 'fixed B baseline assignment')
            world = json.loads(gzip.decompress(pinned(ROOT, pins[item['world_role']])))
            values_doc = json.loads(gzip.decompress(pinned(ROOT, pins[item['values_role']])))
            n, masks = item['states'], world['masks']
            need(set(world) == {'masks', 'public', 'raw_laws', 'root', 'states'}
                 and len(world['states']) == len(masks) == n and world['root'] == item['root'], 'original complete world identity/order')
            mask_bytes = bytes(int(v) for row in masks for v in row)
            saved = npz(pinned(ROOT, pins[item['forward_role']]), {
                'q': ((n, 6), '<f8'), 'belief': ((n,), '<f8'), 'logit': ((n,), '<f8'),
                'actions': ((n,), '<i8'), 'legal_masks': ((n, 6), '|b1')},
                ['q.npy', 'belief.npy', 'logit.npy', 'mass.npy', 'bank.npy', 'actions.npy', 'legal_masks.npy'])
            need(saved['legal_masks'] == mask_bytes, 'baseline saved mask equals original task mask')
            actions = actions_from_bytes(saved['actions'], masks)
            for name, width in (('q', 6), ('belief', 1), ('logit', 1)):
                finite_words(saved[name], n * width)
            hsource = hidden[item['hidden_source']]
            lo, hi = item['hidden_start'], item['hidden_start'] + n
            need(hsource['masks'][lo * 6:hi * 6] == mask_bytes, 'captured H/world mask identity')
            if item['hidden_source'] == 'old33':
                need(all(record['world'] == wi and record['state'] == si for si, record in enumerate(state_map[lo:hi])), 'old33 complete saved global-to-world H49 map')
            else:
                oi = item['hidden_world_index']
                need(hsource['offsets'][oi:oi + 2] == (lo, hi), 'captured world offsets')
            laws, values = {}, {}
            for law_name in LAWS:
                laws[law_name] = core.prepare_law(world['raw_laws'][law_name], world['states'], masks, counts)
                counts['law_continuation_rows'] += laws[law_name]['continuation_rows']
                if item['domain'] == 'old49':
                    need(set(values_doc) == set(LAWS), 'old49 complete saved two-law values')
                    values[law_name] = fractions_old(values_doc[law_name]['candidate'], n)
                else:
                    need(values_doc['encoding'] == 'signed numerator hex, positive denominator hex'
                         and set(values_doc['values']) == set(LAWS), 'Fresh6 original value encoding')
                    values[law_name] = fractions_hex(values_doc['values'][law_name]['f32_576'], n)
                core.verify_baseline(laws[law_name], actions, values[law_name], counts)
            prepared.append({'item': item, 'laws': laws, 'values': values, 'actions': actions,
                             'saved': saved, 'mask_bytes': mask_bytes})
            counts['worlds_loaded'] += 1
            counts['worlds_baseline_verified'] += 1
            writer.write(f'baseline_receipts/world_{wi:03d}.json', {
                'world': wi, 'domain': item['domain'], 'baseline': item['baseline'], 'states': n,
                'world_input': pins[item['world_role']], 'values_input': pins[item['values_role']],
                'forward_input': pins[item['forward_role']], 'exact_Bellman_equalities': 2 * n})
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= p['resources']['worker_RSS_bytes'], 'frozen peak-RSS budget')
        for key, value in p['exact_precheck_counts'].items():
            need(counts[key] == value, 'complete original baseline precheck count: ' + key)
        writer.write('BASELINE_PRECHECK_COMPLETE.json', {'status': 'COMPLETE', 'counts': dict(counts),
                                                       'advantages_computed_so_far': 0})
        phase = 'EXACT_ADVANTAGES_AND_ALIAS_INTERSECTIONS'
        groups, group_index = [], {}
        world_artifacts = []
        for data in prepared:
            item, actions, saved = data['item'], data['actions'], data['saved']
            wi, n = item['world'], item['states']
            adv = {}
            for law_name in LAWS:
                law, values = data['laws'][law_name], data['values'][law_name]
                rows = []
                trial = list(actions)
                for i in range(n):
                    row = [None] * 6
                    for a in range(6):
                        if not law['masks'][i][a]:
                            continue
                        counts['legal_advantage_checks'] += 1
                        if a == actions[i]:
                            row[a] = F(0)
                            counts['baseline_zero_reuses'] += 1
                        else:
                            counts['nonbaseline_Bellman_substitutions_started'] += 1
                            trial[i] = a
                            try:
                                row[a] = core._row(law, trial, i, values) - values[i]
                            finally:
                                trial[i] = actions[i]
                            counts['nonbaseline_Bellman_substitutions_completed'] += 1
                    rows.append(row)
                adv[law_name] = rows
            world_rows = []
            hsource = hidden[item['hidden_source']]
            for i in range(n):
                mask_raw = data['mask_bytes'][i * 6:(i + 1) * 6]
                mask_bits = sum((1 << a) for a, flag in enumerate(mask_raw) if flag)
                hi = item['hidden_start'] + i
                hraw = hsource['H'][hi * 392:(hi + 1) * 392]
                key = hraw + mask_raw
                qraw = saved['q'][i * 48:(i + 1) * 48]
                fixed_words = saved['logit'][i * 8:(i + 1) * 8] + saved['belief'][i * 8:(i + 1) * 8] + qraw[:8] + qraw[32:48]
                safe_bits = sum(1 << a for a in range(6) if mask_raw[a]
                                and adv['learned'][i][a] >= 0 and adv['independent'][i][a] >= 0)
                need(safe_bits & (1 << actions[i]), 'own baseline action is exact two-law safe')
                member = [wi, i]
                if key not in group_index:
                    gi = len(groups)
                    group_index[key] = gi
                    groups.append({'id': gi, 'first_member': member, 'members': [],
                        'mask_bits': mask_bits, 'common_bits': mask_bits, 'first_exclusion': [None] * 6,
                        'fixed_words': fixed_words, 'terminals': {a: F(struct.unpack_from('<d', qraw, a * 8)[0]) for a in TERMINALS},
                        'saved_by_baseline': {}, 'domains': set(), 'H49_sha256': sha(hraw),
                        'decision_input_sha256': sha(key), 'hidden_source': item['hidden_source'], 'hidden_row': hi})
                group = groups[group_index[key]]
                if group['fixed_words'] != fixed_words:
                    writer.write('ALIAS_ASSUMPTION_REJECTED.private.json', {'group': group['id'], 'first': group['first_member'],
                        'observed': member, 'reason': 'same H49/mask but fixed logit/belief/terminal words differ',
                        'first_fixed_words_hex': group['fixed_words'].hex(), 'observed_fixed_words_hex': fixed_words.hex()})
                    raise ValueError('complete saved numerical alias identity is unqualified')
                counts['same_input_fixed_word_checks'] += 1
                arm = item['baseline']
                identity = (qraw, actions[i])
                if arm in group['saved_by_baseline']:
                    first = group['saved_by_baseline'][arm]
                    if first['identity'] != identity:
                        writer.write('ALIAS_ASSUMPTION_REJECTED.private.json', {'group': group['id'], 'first': first['member'],
                            'observed': member, 'baseline': arm, 'reason': 'same baseline artifact and H49/mask but saved q/action differ'})
                        raise ValueError('same-model saved selector identity is unqualified')
                    counts['same_model_alias_saved_output_checks'] += 1
                else:
                    group['saved_by_baseline'][arm] = {'identity': identity, 'member': member}
                group['members'].append(member)
                group['domains'].add(item['domain'])
                group['common_bits'] &= safe_bits
                for a in range(6):
                    if mask_raw[a] and group['first_exclusion'][a] is None:
                        for law_name in LAWS:
                            if adv[law_name][i][a] < 0:
                                group['first_exclusion'][a] = {'member': member, 'law': law_name,
                                    'baseline': arm, 'advantage': rational(adv[law_name][i][a])}
                                break
                counts['states_assigned_to_alias'] += 1
                world_rows.append({'state': i, 'group': group['id'], 'baseline_action': actions[i],
                    'safe_actions': [a for a in range(6) if safe_bits & (1 << a)],
                    'advantages': {law_name: [None if v is None else rational(v) for v in adv[law_name][i]] for law_name in LAWS}})
            artifact = writer.write(f'worlds/world_{wi:03d}.private.json.gz', {
                'world': wi, 'domain': item['domain'], 'local_world': item['local_world'], 'name': item['name'],
                'root': item['root'], 'states': n, 'baseline': item['baseline'],
                'baseline_model_sha256': result['baseline_model_sha256'][item['baseline']],
                'world_input': pins[item['world_role']], 'values_input': pins[item['values_role']],
                'forward_input': pins[item['forward_role']], 'fraction_encoding': 'canonical signed numerator hex and positive denominator hex',
                'rows': world_rows}, compressed=True)
            world_artifacts.append({'world': wi, 'artifact': artifact})
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= p['resources']['worker_RSS_bytes'], 'frozen peak-RSS budget')
        for key, value in p['exact_final_counts'].items():
            need(counts[key] == value, 'complete fixed diagnostic count: ' + key)
        phase = 'FIXED_B_TERMINAL_NECESSARY_RELAXATION'
        stats = {'groups': len(groups), 'groups_with_multiple_members': 0, 'groups_spanning_both_baselines': 0,
                 'common_safe_empty_groups': 0, 'states_in_common_safe_empty_groups': 0,
                 'fixed_B_additional_empty_groups': 0, 'states_in_fixed_B_additional_empty_groups': 0,
                 'total_S_B_excluded_groups': 0}
        excluded_roots = set()
        def group_rows():
            for group in groups:
                mb, common = group['mask_bits'], group['common_bits']
                legal_t = [a for a in TERMINALS if mb & (1 << a)]
                need(legal_t, 'original metadata: every state has a legal terminal')
                best_t, exclusions = [], {}
                for a in legal_t:
                    blocker = None
                    for b in legal_t:
                        if b == a:
                            continue
                        counts['terminal_ordered_pair_comparisons'] += 1
                        qa, qb = group['terminals'][a], group['terminals'][b]
                        if blocker is None and (qb > qa or (qb == qa and b < a)):
                            blocker = b
                    if blocker is None:
                        best_t.append(a)
                    else:
                        exclusions[str(a)] = {'blocking_terminal': blocker,
                            'score': rational(group['terminals'][a]),
                            'blocking_score': rational(group['terminals'][blocker]),
                            'equal_score_lower_index_blocks': group['terminals'][a] == group['terminals'][blocker]}
                need(len(best_t) == 1, 'unique original first-index terminal maximum')
                relaxed = sum(1 << a for a in CONTINUATIONS if mb & (1 << a)) | (1 << best_t[0])
                common_fixed = common & relaxed
                if len(group['saved_by_baseline']) == 1:
                    action = next(iter(group['saved_by_baseline'].values()))['identity'][1]
                    need(common_fixed & (1 << action), 'single-baseline alias group retains its qualified original action')
                if common == 0:
                    need(all(group['first_exclusion'][a] is not None for a in range(6) if mb & (1 << a)), 'complete finite alias contradiction witness')
                    stats['common_safe_empty_groups'] += 1
                    stats['states_in_common_safe_empty_groups'] += len(group['members'])
                elif common_fixed == 0:
                    stats['fixed_B_additional_empty_groups'] += 1
                    stats['states_in_fixed_B_additional_empty_groups'] += len(group['members'])
                if common_fixed == 0:
                    stats['total_S_B_excluded_groups'] += 1
                    for wi, si in group['members']:
                        if si == catalog['worlds'][wi]['root']:
                            excluded_roots.add(wi)
                stats['groups_with_multiple_members'] += int(len(group['members']) > 1)
                stats['groups_spanning_both_baselines'] += int(len(group['saved_by_baseline']) > 1)
                yield {'group': group['id'], 'first_member': group['first_member'], 'members': group['members'],
                    'H49_sha256': group['H49_sha256'], 'decision_input_sha256': group['decision_input_sha256'],
                    'hidden_source': group['hidden_source'], 'hidden_row': group['hidden_row'],
                    'legal_actions': [a for a in range(6) if mb & (1 << a)],
                    'common_safe_actions': [a for a in range(6) if common & (1 << a)],
                    'fixed_B_relaxed_selectable_actions': [a for a in range(6) if relaxed & (1 << a)],
                    'common_safe_fixed_B_actions': [a for a in range(6) if common_fixed & (1 << a)],
                    'fixed_logit_belief_q0_q4_q5_words_hex': group['fixed_words'].hex(),
                    'saved_by_baseline': {arm: {'member': value['member'], 'q_words_hex': value['identity'][0].hex(),
                        'saved_action': value['identity'][1]} for arm, value in group['saved_by_baseline'].items()},
                    'first_negative_advantage_witnesses': group['first_exclusion'],
                    'terminal_order_exclusions': exclusions, 'scope': 'designated all-state sufficient S_B only; R_B not decided'}
        groups_pin = writer.jsonlines('GROUPS_AND_WITNESSES.private.jsonl', group_rows())
        need(counts['terminal_ordered_pair_comparisons'] <= 6 * len(groups), 'predeclared terminal comparison cap')
        stats['worlds_whose_root_state_is_in_an_excluded_S_B_group'] = len(excluded_roots)
        writer.write('GROUP_AGGREGATE.private.json', {'counts': stats,
            'worlds_whose_root_state_is_in_an_excluded_S_B_group': sorted(excluded_roots),
            'root_value_infeasibility_claim': False})
        phase = 'FINAL_SOURCE_AND_INPUT_IDENTITY'
        for pin in p['source_pins'].values():
            pinned(ROOT, pin)
            counts['source_pin_checks_after'] += 1
        for pin in pins.values():
            pinned(ROOT, pin)
            counts['input_pin_checks_after'] += 1
        need(pin_file(Path(runtime['path'])) == {'bytes': runtime['bytes'], 'sha256': runtime['sha256']}, 'original Python image unchanged')
        need(sorted(os.sched_getaffinity(0)) == p['cpu_affinity'], 'fixed worker affinity unchanged')
        result.update(status='COMPLETE', baseline_Bellman_equalities_all_exact=True,
            alias_saved_numerical_identity_qualified=True, statistics=stats,
            S_B_exact_alias_necessary_exclusion_found=stats['common_safe_empty_groups'] > 0,
            S_B_fixed_B_necessary_exclusion_found=stats['total_S_B_excluded_groups'] > 0,
            R_B_root_only_feasibility_not_decided=True,
            nonempty_alias_intersections_do_not_establish_global_Q147_feasibility=True,
            rigid_DeltaW_H_zero_constraint_used=False, target_or_anchor_witness_selected=False,
            zero_probability_edges_retained_by_original_prepare_law=True,
            world_artifacts=world_artifacts, groups_artifact=groups_pin)
    except BaseException as error:
        result['error'] = repr(error)
        result['failed_phase'] = phase
        result['prefix_results_are_not_a_complete_geometry_conclusion'] = True
    finally:
        result['CPU_seconds'] = time.process_time() - cpu_start
        result['wall_seconds'] = time.monotonic() - start
        result['max_RSS_bytes'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        result['inherited_affinity'] = inherited_affinity
        result['worker_affinity'] = sorted(os.sched_getaffinity(0))
        result['artifacts_before_result'] = dict(writer.artifacts)
        pin = writer.write('RESULT.json', result, final=True)
        writer.write('COMPLETE.json' if result['status'] == 'COMPLETE' else 'FAILED.json',
                     {'status': result['status'], 'event_key': EVENT, 'protocol_sha256': sys.argv[1], 'result': pin}, final=True)
        signal.alarm(0)
        print(json.dumps({'status': result['status'], 'result': pin, 'counts': counts,
                          'CPU_seconds': result['CPU_seconds'], 'wall_seconds': result['wall_seconds']}), flush=True)
    return 0 if result['status'] == 'COMPLETE' else 2


if __name__ == '__main__':
    raise SystemExit(main())
