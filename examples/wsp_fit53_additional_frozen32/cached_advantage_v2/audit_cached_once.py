#!/usr/bin/env python3
"""Proposed, not dispatched: audit cached A/Q26 Bellman and occupancy equations.

No value iteration, occupancy recursion, model, optimizer or new action is used.
All values and occupancies on the right-hand side are immutable input vectors.
"""
from __future__ import annotations
import argparse
from fractions import Fraction as F
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import signal
import stat
import struct
import sys
import time
import zipfile

HERE = Path(__file__).resolve().parent
SPLITS = ('iid', 'ood')
LAWS = ('learned', 'independent')
ARMS = ('A', 'Q26')
TERMINAL = (0, 4, 5)
ACTION_NAMES = ('STOP', 'WAIT', 'READ', 'REPAIR', 'SUBMIT_0', 'SUBMIT_1')
CAPS = {'states': 15066, 'world_law_states': 30132, 'bellman_expressions': 90396,
        'normalized_selected_edge_records': 100000,
        'rational_edge_contributions': 500000,
        'private_json_bytes': 27066668, 'one_json_bytes': 1048576,
        'private_output_bytes': 33554432}
COUNT = {'worlds': 0, 'world_laws': 0, 'states': 0, 'world_law_states': 0,
         'bellman_expressions': 0, 'normalized_selected_edge_records': 0,
         'rational_edge_contributions': 0, 'private_json_files': 0,
         'private_json_bytes': 0, 'public_json_files': 0, 'checks': 0,
         'retained_graph_json_files_decoded': 0, 'private_output_bytes': 0,
         'new_graph_generation': 0, 'new_value_DP': 0, 'new_occupancy_solve': 0,
         'new_model_forward': 0, 'new_solver': 0, 'new_candidates': 0,
         'new_training': 0, 'new_test_data': 0}


def need(ok, label):
    COUNT['checks'] += 1
    if not ok:
        raise ValueError(label)


def bump(key, amount=1):
    COUNT[key] += amount
    if key in CAPS and COUNT[key] > CAPS[key]:
        raise RuntimeError('frozen budget exceeded: ' + key)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest_vector(values):
    return sha(canonical([str(x) for x in values]))


def exact(value):
    if not isinstance(value, str) or len(value) > 20000:
        raise ValueError('bounded exact cache scalar required')
    return F(value)


def word(value):
    if type(value) not in (int, float):
        raise ValueError('numeric binary64 JSON word required')
    value = float(value)
    if not math.isfinite(value):
        raise ValueError('nonfinite stored graph word')
    return F.from_float(value)


def stable_file(path, pin, retain=True):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size == pin['bytes'], 'regular input size')
    digest = hashlib.sha256()
    chunks = [] if retain else None
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            if retain:
                chunks.append(chunk)
    after = path.lstat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(identity(before) == identity(after), 'stable input file identity')
    need(digest.hexdigest() == pin['sha256'], 'input SHA256')
    return b''.join(chunks) if retain else identity(after)


def read_member(archive, name, pin):
    entry = archive.getinfo(name)
    need(entry.file_size == pin['bytes'] <= CAPS['one_json_bytes'], 'selected member size')
    need(not entry.is_dir() and not entry.flag_bits & 1, 'unencrypted file member')
    with archive.open(entry, 'r') as handle:
        raw = handle.read(pin['bytes'] + 1)
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'selected member SHA256')
    bump('private_json_files')
    bump('private_json_bytes', len(raw))
    return json.loads(raw)


def save(out, name, value, private=False):
    raw = canonical(value) + b'\n'
    if private:
        raw = gzip.compress(raw, compresslevel=6, mtime=0)
        bump('private_output_bytes', len(raw))
    need(len(raw) <= 8 * 1024 * 1024, 'output file cap')
    path = out / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as handle:
        handle.write(raw)
    return {'bytes': len(raw), 'sha256': sha(raw)}


def row_factory(world, law):
    n = len(world['states'])
    cache = {}
    graph = world['raw'][law]
    need(len(graph['edges']) == len(graph['terminal_rewards']) == n, 'law graph extent')

    def row(i, action):
        key = i, action
        if key in cache:
            return cache[key]
        need(type(action) is int and 0 <= action < 6 and world['masks'][i][action], 'legal frozen action')
        if action in TERMINAL:
            result = (word(graph['terminal_rewards'][i][action]), (), F(0))
        else:
            raw = graph['edges'][i][action - 1]
            need(bool(raw), 'selected continuation nonempty')
            edges = []
            for record in raw:
                need(len(record) == 3, 'edge triple')
                p, child, fee = record
                need(type(child) is int and i < child < n, 'topological child')
                need(world['states'][child]['tick'] == world['states'][i]['tick'] + 1, 'one-tick child')
                p, fee = word(p), word(fee)
                need(p >= 0 and fee >= 0, 'nonnegative probability and fee')
                edges.append((p, child, fee))
            mass = sum((p for p, _, _ in edges), F(0))
            need(mass > 0, 'positive row mass')
            edges = tuple((p / mass, child, fee) for p, child, fee in edges)
            bump('normalized_selected_edge_records', len(edges))
            bump('rational_edge_contributions', len(edges))
            expected_fee = sum((p * fee for p, _child, fee in edges), F(0))
            result = (None, edges, expected_fee)
        cache[key] = result
        return result
    return row


def cached_backup(row, values, state, action):
    bump('bellman_expressions')
    reward, edges, _fee = row(state, action)
    if reward is not None:
        return reward
    bump('rational_edge_contributions', len(edges))
    return sum((p * (values[child] - fee) for p, child, fee in edges), F(0))


def fraction_matrix():
    return [[F(0) for _ in range(6)] for _ in range(6)]


def audit_law(world, law, values, public):
    n = len(world['states'])
    base = [exact(x) for x in values['values']['normalized']['A']]
    candidate = [exact(x) for x in values['values']['normalized']['Q26']]
    baseline_occupancy = [exact(x) for x in values['occupancy']['A']]
    occupancy = [exact(x) for x in values['occupancy']['Q26']]
    actions = {arm: values['actions'][arm] for arm in ARMS}
    need(all(len(v) == n for v in (base, candidate, occupancy, baseline_occupancy, *actions.values())), 'cached vector extent')
    for arm, vector in (('A', base), ('Q26', candidate)):
        need(digest_vector(vector) == public['arms'][arm]['normalized_value']['exact_vector_sha256'], 'cached value vector binding')
        need(sha(b''.join(struct.pack('<q', a) for a in actions[arm])) == world['_public_forward_sha'][arm], 'cached action vector binding')
    need(digest_vector(occupancy) == public['arms']['Q26']['occupancy']['candidate_occupancy_sha256'], 'cached occupancy binding')
    need(digest_vector(baseline_occupancy) == public['arms']['A']['occupancy']['candidate_occupancy_sha256'], 'baseline occupancy binding')
    row = row_factory(world, law)
    # This is a residual accumulator using frozen d[i], never an occupancy solve.
    flow_rhs = [F(0)] * n
    flow_rhs[0] = F(1)
    baseline_flow_rhs = [F(0)] * n
    baseline_flow_rhs[0] = F(1)
    advantages = []
    base_residuals = []
    candidate_residuals = []
    pdi = F(0)
    terminal_mass = F(0)
    baseline_terminal_mass = F(0)
    action_fees = {arm: [F(0)] * 6 for arm in ARMS}
    action_rewards = {arm: [F(0)] * 6 for arm in ARMS}
    decomposition = {key: F(0) for key in ('reward_direct_at_candidate_occupancy',
        'reward_occupancy_shift_with_baseline_action', 'fee_direct_at_candidate_occupancy',
        'fee_occupancy_shift_with_baseline_action', 'future_baseline_value_direct_at_candidate_occupancy')}
    contributions = fraction_matrix()
    negative_contributions = fraction_matrix()
    positive_contributions = fraction_matrix()
    occupancy_by_pair = fraction_matrix()
    counts = [[0] * 6 for _ in range(6)]
    sign_counts = {'negative': 0, 'zero': 0, 'positive': 0}
    zero_occupancy_negative = 0
    by_tick = {}
    private_rows = []
    for i in range(n):
        bump('world_law_states')
        old, new = actions['A'][i], actions['Q26'][i]
        need(type(old) is int and type(new) is int, 'integer cached actions')
        base_residual = cached_backup(row, base, i, old) - base[i]
        advantage = cached_backup(row, base, i, new) - base[i]
        candidate_residual = cached_backup(row, candidate, i, new) - candidate[i]
        base_residuals.append(base_residual)
        candidate_residuals.append(candidate_residual)
        need(base_residual == 0, 'baseline local Bellman equation')
        need(candidate_residual == 0, 'candidate local Bellman equation')
        need(0 <= occupancy[i] <= 1, 'cached occupancy range in acyclic graph')
        need(0 <= baseline_occupancy[i] <= 1, 'baseline occupancy range in acyclic graph')
        if old == new:
            need(advantage == 0, 'unchanged action has zero baseline-relative advantage')
        old_reward, old_edges, old_fee = row(i, old)
        reward, edges, new_fee = row(i, new)
        if old_reward is not None:
            baseline_terminal_mass += baseline_occupancy[i]
        else:
            for p, child, _fee in old_edges:
                bump('rational_edge_contributions')
                baseline_flow_rhs[child] += baseline_occupancy[i] * p
        if reward is not None:
            terminal_mass += occupancy[i]
        else:
            for p, child, _fee in edges:
                bump('rational_edge_contributions')
                flow_rhs[child] += occupancy[i] * p
        old_reward = F(0) if old_reward is None else old_reward
        reward = F(0) if reward is None else reward
        action_fees['A'][old] += baseline_occupancy[i] * old_fee
        action_fees['Q26'][new] += occupancy[i] * new_fee
        action_rewards['A'][old] += baseline_occupancy[i] * old_reward
        action_rewards['Q26'][new] += occupancy[i] * reward
        decomposition['reward_direct_at_candidate_occupancy'] += occupancy[i] * (reward - old_reward)
        decomposition['reward_occupancy_shift_with_baseline_action'] += (occupancy[i] - baseline_occupancy[i]) * old_reward
        decomposition['fee_direct_at_candidate_occupancy'] += occupancy[i] * (new_fee - old_fee)
        decomposition['fee_occupancy_shift_with_baseline_action'] += (occupancy[i] - baseline_occupancy[i]) * old_fee
        decomposition['future_baseline_value_direct_at_candidate_occupancy'] += occupancy[i] * (advantage - (reward-old_reward) + (new_fee-old_fee))
        weighted = occupancy[i] * advantage
        pdi += weighted
        counts[old][new] += 1
        contributions[old][new] += weighted
        occupancy_by_pair[old][new] += occupancy[i]
        sign = 'negative' if advantage < 0 else 'positive' if advantage > 0 else 'zero'
        sign_counts[sign] += 1
        if advantage < 0:
            negative_contributions[old][new] += weighted
            zero_occupancy_negative += occupancy[i] == 0
        elif advantage > 0:
            positive_contributions[old][new] += weighted
        tick = str(world['states'][i]['tick'])
        by_tick[tick] = by_tick.get(tick, F(0)) + weighted
        advantages.append(advantage)
        private_rows.append({'state_index': i, 'tick': world['states'][i]['tick'],
            'baseline_action': old, 'candidate_action': new,
            'baseline_relative_advantage_exact': str(advantage),
            'cached_baseline_occupancy_exact': str(baseline_occupancy[i]),
            'cached_candidate_occupancy_exact': str(occupancy[i]),
            'baseline_action_expected_fee_exact': str(old_fee),
            'candidate_action_expected_fee_exact': str(new_fee),
            'baseline_action_terminal_reward_exact': str(old_reward),
            'candidate_action_terminal_reward_exact': str(reward),
            'weighted_advantage_exact': str(weighted),
            'cached_candidate_minus_baseline_value_exact': str(candidate[i] - base[i])})
    need(flow_rhs == occupancy, 'all cached occupancy flow equations')
    need(baseline_flow_rhs == baseline_occupancy, 'all baseline occupancy flow equations')
    need(terminal_mass == baseline_terminal_mass == 1, 'terminal mass')
    need(pdi == candidate[0] - base[0], 'exact PDI')
    retained = public['arms']['Q26']['occupancy']
    need(pdi == exact(retained['root_delta_via_candidate_occupancy_exact']), 'original PDI scalar binding')
    need(digest_vector(advantages) == retained['baseline_relative_advantage_sha256'], 'original advantage vector binding')
    need(counts == public['contrasts']['Q26-A']['action_changes']['counts'], 'action matrix binding')
    for arm in ARMS:
        need(sum(action_fees[arm], F(0)) == exact(public['arms'][arm]['occupancy']['expected_stored_fee_exact']), 'action fee attribution')
        need(sum(action_rewards[arm], F(0)) == exact(public['arms'][arm]['occupancy']['expected_terminal_reward_exact']), 'terminal reward attribution')
    delta_fee = sum(action_fees['Q26'], F(0)) - sum(action_fees['A'], F(0))
    delta_reward = sum(action_rewards['Q26'], F(0)) - sum(action_rewards['A'], F(0))
    need(decomposition['fee_direct_at_candidate_occupancy'] + decomposition['fee_occupancy_shift_with_baseline_action'] == delta_fee,
         'fee direct and occupancy-shift decomposition')
    need(decomposition['reward_direct_at_candidate_occupancy'] + decomposition['reward_occupancy_shift_with_baseline_action'] == delta_reward,
         'reward direct and occupancy-shift decomposition')
    need(delta_reward - delta_fee == pdi, 'attribution net value')
    need(decomposition['reward_direct_at_candidate_occupancy'] - decomposition['fee_direct_at_candidate_occupancy']
         + decomposition['future_baseline_value_direct_at_candidate_occupancy'] == pdi, 'direct Bellman component decomposition')
    need(sum((x for row in negative_contributions for x in row), F(0))
         + sum((x for row in positive_contributions for x in row), F(0)) == pdi,
         'positive and negative PDI decomposition')
    delta_counts = {name: sum((v < 0 if name == 'negative' else v > 0 if name == 'positive' else v == 0)
                             for v in (x-y for x,y in zip(candidate,base)))
                    for name in ('negative', 'zero', 'positive')}
    for sign in delta_counts:
        need(delta_counts[sign] == public['arms']['Q26']['normalized_delta_from_A'][sign], 'cached all-state value signs')
    stringify = lambda matrix: [[str(x) for x in row] for row in matrix]
    return {'root_delta_exact': str(pdi), 'advantage_sign_counts': sign_counts,
        'zero_candidate_occupancy_negative_advantage_states': zero_occupancy_negative,
        'candidate_all_state_value_delta_counts': delta_counts,
        'all_state_one_step_safe_sufficient_condition': sign_counts['negative'] == 0,
        'pdi_by_action_pair_exact': stringify(contributions),
        'negative_pdi_by_action_pair_exact': stringify(negative_contributions),
        'positive_pdi_by_action_pair_exact': stringify(positive_contributions),
        'candidate_occupancy_by_action_pair_exact': stringify(occupancy_by_pair),
        'all_state_action_pair_counts': counts,
        'pdi_by_tick_exact': {key: str(value) for key,value in by_tick.items()},
        'action_expected_fees_exact': {arm: {ACTION_NAMES[i]: str(value) for i,value in enumerate(vector)} for arm,vector in action_fees.items()},
        'action_terminal_rewards_exact': {arm: {ACTION_NAMES[i]: str(value) for i,value in enumerate(vector)} for arm,vector in action_rewards.items()},
        'reference_ordered_decomposition_exact': {key: str(value) for key,value in decomposition.items()},
        'delta_expected_fee_by_action_exact': {ACTION_NAMES[i]: str(action_fees['Q26'][i] - action_fees['A'][i]) for i in range(6)},
        'delta_expected_reward_by_action_exact': {ACTION_NAMES[i]: str(action_rewards['Q26'][i] - action_rewards['A'][i]) for i in range(6)},
        'baseline_bellman_residuals_zero': True, 'candidate_bellman_residuals_zero': True,
        'cached_occupancy_flow_residuals_zero': True,
        'advantage_vector_sha256': digest_vector(advantages)}, private_rows, advantages, actions


def deadline(_sig, _frame):
    raise TimeoutError('frozen wall or CPU budget')


def execute(args):
    sys.set_int_max_str_digits(20000)
    started, cpu = time.monotonic(), time.process_time()
    allowed = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(allowed)})
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (44, 45))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
    signal.signal(signal.SIGALRM, deadline)
    signal.signal(signal.SIGXCPU, deadline)
    # Five seconds remain for preserving partial evidence before the 60 s outer kill.
    signal.alarm(55)
    out = Path(args.output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    status = {'schema': 'new32-cached-advantage-audit-v1', 'status': 'STARTED',
              'counts': COUNT, 'action_order': ACTION_NAMES, 'arms': ARMS,
              'no_automatic_retry': True}
    outputs = {}
    stage = 'source_and_input_admission'
    try:
        pins_raw = (HERE / 'INPUT_PINS.json').read_bytes()
        plan = json.loads((HERE / 'PLAN.json').read_text())
        need(sha(Path(__file__).read_bytes()) == plan['source_sha256'], 'frozen source SHA')
        need(sha(pins_raw) == plan['input_pins_sha256'], 'frozen pins SHA')
        pins = json.loads(pins_raw)
        save(out, 'ATTEMPT.json', {'source_sha256': plan['source_sha256'],
             'pins_sha256': plan['input_pins_sha256'], 'private_archive': pins['private_archive'],
             'CPU': 1, 'AS_bytes': 536870912, 'CPU_seconds_max': 45,
             'inner_alarm_seconds': 55, 'outer_hard_wall_seconds': 60})
        disk = os.statvfs(out)
        need(disk.f_bavail * disk.f_frsize >= 256 * 1024 * 1024, 'disk admission 256 MiB')
        original_manifest = json.loads(stable_file(MANIFEST, pins['manifest']))
        for name,pin in pins['private_members'].items():
            need(original_manifest['files'][name] == pin, 'selected member manifest binding')
        private_path = Path(args.private_zip).resolve()
        archive_identity = stable_file(private_path, pins['private_archive'], retain=False)
        summary = json.loads(stable_file(PUBLIC / 'RESULTS.json', pins['public_files']['RESULTS.json']))
        bump('public_json_files')
        worlds = []
        stage = 'retained_arrays_only'
        with zipfile.ZipFile(private_path, 'r') as archive:
            infos = archive.infolist()
            names = [entry.filename for entry in infos]
            need(len(names) == len(set(names)), 'unique ZIP member names')
            expected = sorted(name for name in original_manifest['files'] if name.startswith('private/'))
            need(sorted(names) == expected and len(expected) == 192, 'whole private ZIP metadata coverage')
            for entry in infos:
                need(entry.file_size == original_manifest['files'][entry.filename]['bytes'], 'all-member metadata size')
            for split in SPLITS:
                for index in range(16):
                    name = f'{split}_{index:02d}'
                    public_name = 'worlds/' + name + '.json'
                    public = json.loads(stable_file(PUBLIC / public_name, pins['public_files'][public_name]))
                    bump('public_json_files')
                    member = 'private/' + name + '/INPUTS.json'
                    world = read_member(archive, member, pins['private_members'][member])
                    bump('retained_graph_json_files_decoded')
                    n = len(world['states'])
                    bump('states', n)
                    need(n == public['states'], 'world state count')
                    need(world['schema'] == 'additional-frozen-fit53-new-graph-v1', 'retained world schema')
                    need(sha(canonical(world['public'])) == public['public_sha256'], 'public world identity')
                    need(sha(canonical(world['state_keys'])) == public['state_order_sha256'], 'state order identity')
                    need(len(world['masks']) == n and all(len(row) == 6 for row in world['masks']), 'mask extent')
                    need(sha(bytes(int(x) for row in world['masks'] for x in row)) == public['mask_sha256'], 'mask identity')
                    world['_public_forward_sha'] = public['full_forward']['actions_sha256']
                    result = {'world': name, 'split': split, 'states': n, 'laws': {}}
                    private = {'world': name, 'laws': {}}
                    all_advantages, all_actions = {}, {}
                    for law in LAWS:
                        member = 'private/' + name + '/' + law + '_VALUES.json'
                        values = read_member(archive, member, pins['private_members'][member])
                        report, rows, advantages, actions = audit_law(world, law, values, public['laws'][law])
                        result['laws'][law] = report
                        private['laws'][law] = rows
                        all_advantages[law], all_actions[law] = advantages, actions
                        bump('world_laws')
                    need(all_actions['learned'] == all_actions['independent'], 'same policy in both laws')
                    result['same_state_both_laws_advantage_nonnegative_count'] = sum(
                        all(all_advantages[law][i] >= 0 for law in LAWS) for i in range(n))
                    result['all_state_both_laws_sufficient_condition'] = all(
                        report['all_state_one_step_safe_sufficient_condition'] for report in result['laws'].values())
                    result['no_viewwise_action_selection_or_hybrid_created'] = True
                    outputs['private/' + name + '.json.gz'] = save(out, 'private/' + name + '.json.gz', private, private=True)
                    worlds.append(result)
                    bump('worlds')
        after = private_path.stat()
        need((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) == archive_identity,
             'private archive stable through selected reads')
        aggregate = {}
        for split in SPLITS:
            aggregate[split] = {}
            selected = [world for world in worlds if world['split'] == split]
            for law in LAWS:
                roots = [exact(world['laws'][law]['root_delta_exact']) for world in selected]
                mean = sum(roots, F(0)) / 16
                retained = summary['summary']['by_split'][split]['laws'][law]['arms']['Q26']['root_deltas_from_A']
                need(mean == exact(retained['mean_exact']), 'original split-law root mean')
                aggregate[split][law] = {'mean_root_delta_exact': str(mean),
                    'negative_advantage_states': sum(world['laws'][law]['advantage_sign_counts']['negative'] for world in selected),
                    'positive_advantage_states': sum(world['laws'][law]['advantage_sign_counts']['positive'] for world in selected),
                    'zero_advantage_states': sum(world['laws'][law]['advantage_sign_counts']['zero'] for world in selected),
                    'mean_delta_fee_by_action_exact': {action: str(sum((exact(world['laws'][law]['delta_expected_fee_by_action_exact'][action]) for world in selected), F(0)) / 16) for action in ACTION_NAMES},
                    'mean_delta_reward_by_action_exact': {action: str(sum((exact(world['laws'][law]['delta_expected_reward_by_action_exact'][action]) for world in selected), F(0)) / 16) for action in ACTION_NAMES},
                    'mean_reference_ordered_decomposition_exact': {key: str(sum((exact(world['laws'][law]['reference_ordered_decomposition_exact'][key]) for world in selected), F(0)) / 16)
                        for key in selected[0]['laws'][law]['reference_ordered_decomposition_exact']},
                    'mean_pdi_by_action_pair_exact': [[str(sum((exact(world['laws'][law]['pdi_by_action_pair_exact'][i][j]) for world in selected), F(0)) / 16) for j in range(6)] for i in range(6)],
                    'mean_negative_pdi_by_action_pair_exact': [[str(sum((exact(world['laws'][law]['negative_pdi_by_action_pair_exact'][i][j]) for world in selected), F(0)) / 16) for j in range(6)] for i in range(6)],
                    'mean_positive_pdi_by_action_pair_exact': [[str(sum((exact(world['laws'][law]['positive_pdi_by_action_pair_exact'][i][j]) for world in selected), F(0)) / 16) for j in range(6)] for i in range(6)]}
        need(COUNT['worlds'] == 32 and COUNT['world_laws'] == 64 and COUNT['states'] == 15066, 'fixed world completion')
        need(COUNT['world_law_states'] == 30132 and COUNT['bellman_expressions'] == 90396, 'fixed expression completion')
        need(COUNT['private_json_files'] == 96 and COUNT['private_json_bytes'] == 27066668, 'fixed selected private reads')
        status.update(status='COMPLETE_RETAINED_CACHE_DIAGNOSTIC_NO_POLICY_CHANGE', worlds=worlds, aggregate=aggregate,
            scope=['A and Q26 only; other fields in the original JSON are decoded but not used numerically',
                   '64 retained law graphs decoded from 32 INPUTS members; zero new graph generation',
                   'local Bellman and flow residual verification, not DP or occupancy recomputation',
                   'negative one-step advantage does not alone prove negative full-policy value',
                   'sufficient condition is only on these retained states and two fixed laws',
                   'no common-view hybrid, readout fitting, candidate or new holdout selection'])
    except BaseException as exc:
        status.update(status='FAILED_OR_PARTIAL_NO_RETRY', stage=stage,
                      exception={'type': type(exc).__name__, 'message': str(exc)})
    status.update(counts=COUNT, wall_seconds=time.monotonic()-started,
                  cpu_seconds=time.process_time()-cpu, maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    outputs['RESULTS.json'] = save(out, 'RESULTS.json', status)
    save(out, 'OUTPUT_MANIFEST.json', {'files': outputs, 'private_members_must_remain_private': True})
    signal.alarm(0)
    print(json.dumps({'status': status['status'], 'counts': COUNT, 'result': outputs['RESULTS.json']}))
    return 0 if status['status'].startswith('COMPLETE_') else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--private-zip', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--public-root', required=True)
    parser.add_argument('--manifest', required=True)
    args = parser.parse_args()
    PUBLIC = Path(args.public_root).resolve()
    MANIFEST = Path(args.manifest).resolve()
    raise SystemExit(execute(args))
