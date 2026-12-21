"""Original deployment tail on captured H, then exact original finite-DAG values."""
import io
import struct
from fractions import Fraction as F
from saved_bytes_io import need, rational
from witness_math import LAWS
import fixed_value_core as core


def tail_world(np, model, world, phase, writer, counts, budget):
    """Same w2 @ H48 + b2 and sigmoid arithmetic as pinned JointDeployment."""
    need(phase in ('baseline', 'candidate'), 'fixed tail phase')
    n = world['item']['states']
    hidden = np.frombuffer(world['H'], dtype='<f8').reshape(n, 49)
    w2 = np.asarray(model['network']['w2'], dtype=np.float64)
    b2 = np.asarray(model['network']['b2'], dtype=np.float64)
    need(w2.shape == (4, 48) and b2.shape == (4,), 'original head layout')
    records = []
    completed = False
    try:
        for si in range(n):
            counts[phase + '_head_calls_started'] += 1
            need(counts[phase + '_head_calls_started'] <= 76522, 'one complete saved-state tail pass')
            out = w2 @ hidden[si, :48] + b2
            p = float(1 / (1 + np.exp(-np.clip(out[3], -700, 700))))
            q = [0., *out[:3].tolist(), 1 - 2 * p, 2 * p - 1]
            row = q + [p, float(out[3])]
            records.append(row)
            counts[phase + '_head_calls_returned'] += 1
            need(all(np.isfinite(x) for x in row), 'finite returned tail row')
            observed = struct.pack('<8d', *row)
            expected = world['saved']['q'][si * 48:(si + 1) * 48]
            expected += world['saved']['belief'][si * 8:(si + 1) * 8]
            expected += world['saved']['logit'][si * 8:(si + 1) * 8]
            if phase == 'baseline':
                counts['baseline_output_words_compared'] += 8
                need(observed == expected, 'assigned-baseline tail differs from saved original forward')
            else:
                counts['candidate_fixed_words_compared'] += 5
                need(observed[:8] + observed[32:] == expected[:8] + expected[32:],
                     'candidate fixed q0/q4/q5/Belief/logit words changed')
            if si % 256 == 0:
                budget()
        array = np.asarray(records, dtype=np.float64)
        masks = np.asarray(world['doc']['masks'], dtype=bool)
        # Literal original masked first-index NumPy selector; no alternative tie rule.
        actions = np.argmax(np.where(masks, array[:, :6], -np.inf), axis=1).astype(np.int64)
        counts[phase + '_argmax_states'] += n
        if phase == 'baseline':
            need(actions.tolist() == world['actions'], 'original baseline selector identity')
        else:
            memory = io.BytesIO()
            np.savez_compressed(memory, q=array[:, :6], belief=array[:, 6], logit=array[:, 7],
                                actions=actions, legal_masks=masks)
            writer.raw_write(f'candidate_forward/world_{world["item"]["world"]:03d}.npz', memory.getvalue())
        completed = True
        return actions.tolist()
    finally:
        if not completed:
            raw = b''.join(struct.pack('<8d', *row) for row in records)
            writer.raw_write(f'failed_tail/{phase}_world_{world["item"]["world"]:03d}.f64.raw', raw)
            writer.write(f'failed_tail/{phase}_world_{world["item"]["world"]:03d}.json',
                         {'returned_rows': len(records), 'complete_world': False,
                          'columns': ['q0', 'q1', 'q2', 'q3', 'q4', 'q5', 'belief', 'logit']})


def baseline_preflight(np, system, writer, counts, budget):
    for wi in range(177):
        world = system.world(wi)
        tail_world(np, system.models[world['item']['baseline']], world, 'baseline', writer, counts, budget)
        budget()
    need(counts['baseline_head_calls_started'] == counts['baseline_head_calls_returned'] == 76522
         and counts['baseline_output_words_compared'] == 612176
         and counts['baseline_argmax_states'] == 76522, 'full current-runtime baseline tail identity')
    writer.write('BASELINE_TAIL_IDENTITY_COMPLETE.json', {'passed': True,
        'head_calls': 76522, 'output_words': 612176, 'argmax_states': 76522,
        'new_represent_calls': 0, 'new_full_Actor_calls': 0})


def candidate_actions(np, system, model, forced, target, writer, counts, budget):
    all_actions = []
    for wi in range(177):
        world = system.world(wi)
        actions = tail_world(np, model, world, 'candidate', writer, counts, budget)
        for si, action in enumerate(actions):
            gi = world['groups'][si]
            need(action in system.groups[gi]['safe'], 'actual action not in common-safe group intersection')
            if gi in forced:
                need(action == forced[gi], 'actual forced target/path group action mismatch')
            counts['actual_action_safety_checks'] += 1
        all_actions.append(actions)
        budget()
    need(counts['candidate_head_calls_returned'] == counts['candidate_argmax_states'] ==
         counts['actual_action_safety_checks'] == 76522, 'one complete candidate safety pass')
    for edge in target['path']:
        need(all_actions[target['world']][edge['state']] == edge['action'], 'actual selected path retained')
    need(all_actions[target['world']][target['state']] == target['action'], 'actual unique target selected')
    writer.write('ACTUAL_ACTION_SAFETY_COMPLETE.json', {'passed': True, 'states': 76522,
                 'all_target_path_actions_preserved': True, 'new_full_Actor_calls': 0})
    return all_actions


def values_once(system, all_actions, target, writer, counts, budget):
    roots = []
    for wi in range(177):
        world = system.world(wi)
        baseline = system.baseline_values(wi)
        values, changes = {}, {}
        for name in LAWS:
            law = core.prepare_law(world['doc']['raw_laws'][name],
                                   world['doc']['states'], world['doc']['masks'], counts)
            values[name] = core.evaluate(law, all_actions[wi], counts, 354, 153044)
            changes[name] = [a - b for a, b in zip(values[name], baseline[name])]
        root = world['item']['root']
        report = {'world': wi, 'baseline': world['item']['baseline'], 'root': root,
            'values': {name: [rational(v) for v in values[name]] for name in LAWS},
            'root_deltas': {name: rational(changes[name][root]) for name in LAWS},
            'first_regression': {name: next((i for i, d in enumerate(changes[name]) if d < 0), None)
                                for name in LAWS},
            'strict_state_improvements': {name: sum(d > 0 for d in changes[name]) for name in LAWS}}
        writer.write(f'values/world_{wi:03d}.private.json.gz', report, compressed=True)
        need(all(all(d >= 0 for d in changes[name]) for name in LAWS), 'original all-state baseline value gate')
        counts['all_state_value_comparisons'] += 2 * world['item']['states']
        need(all(changes[name][root] >= 0 for name in LAWS), 'both original root values nondecreasing')
        counts['root_value_comparisons'] += 2
        if wi == target['world']:
            need(all(changes[name][root] >= target['root_lower_bound_exact'][name] > 0 for name in LAWS),
                 'selected both-law roots meet strict positive canonical-path lower bound')
        roots.append({'world': wi, 'baseline': world['item']['baseline'],
                      'root_deltas': report['root_deltas']})
        budget()
    need(counts['fresh_value_passes'] == 354 and counts['fresh_value_updates'] ==
         counts['all_state_value_comparisons'] == 153044 and counts['root_value_comparisons'] == 354,
         'complete original finite-DAG value gate')
    writer.write('ROOT_VALUE_AGGREGATE.private.json', {'worlds': roots,
        'all_354_roots_non_decreasing': True, 'selected_both_law_roots_strictly_improve': True,
        'a_new_equal_weight_mean_was_not_defined_as_NDU': True})
    return roots

