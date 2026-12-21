"""Actual F64 extended tail and original first-index selector on saved H49."""
import io
import struct
from fractions import Fraction as F
from saved_bytes_io import need, rational
from extension_layout import parameter_bytes, centers
from semantic_inputs import bank_words, feature_words
from semantic_features import upward_sqrt


def norm_diagnostics(system, wrapper, writer):
    raw = parameter_bytes(wrapper, system)
    point = [F(x) for x in struct.unpack('<162d', raw)]
    center = [F(x) for x in struct.unpack('<162d', centers(system))]
    delta = [x-c for x, c in zip(point, center)]
    report = {'common_Linf_cap': rational(F(1, 8)),
        'equal_dimension_or_equal_total_L2_budget_claim': False, 'groups': {}}
    for name, values in [('original_Q147_delta', delta[:147]),
                         ('new15_weights', delta[147:]), ('combined162_delta', delta)]:
        square = sum((x*x for x in values), F(0))
        report['groups'][name] = {'coordinates': len(values),
            'L1_exact': rational(sum((abs(x) for x in values), F(0))),
            'Linf_exact': rational(max(abs(x) for x in values)),
            'L2_squared_exact': rational(square), 'L2_up128': rational(upward_sqrt(square))}
    writer.write('PARAMETER_NORM_DIAGNOSTICS.private.json', report)
    return report


def candidate_actions(np, system, wrapper, features, forced, target, writer, counts, budget):
    parameter_bytes(wrapper, system)
    base = wrapper['base_policy']
    ext = wrapper['semantic_q_extension']['weights_f64']
    w2 = np.asarray(base['network']['w2'], dtype=np.float64)
    b2 = np.asarray(base['network']['b2'], dtype=np.float64)
    need(w2.shape == (4, 48) and b2.shape == (4,), 'original four-row base tail')
    all_actions = []
    for wi in range(177):
        world = system.world(wi)
        n = world['item']['states']
        hidden = np.frombuffer(world['H'], dtype='<f8').reshape(n, 49)
        bank = bank_words(system, world)
        features.world(wi, n)
        records = []
        complete = False
        try:
            for si, state in enumerate(world['doc']['states']):
                counts['candidate_head_calls_started'] += 1
                need(counts['candidate_head_calls_started'] <= 76522, 'unique candidate-tail pass')
                out = w2 @ hidden[si, :48] + b2
                p = float(1 / (1 + np.exp(-np.clip(out[3], -700, 700))))
                q = [0., *out[:3].tolist(), 1 - 2*p, 2*p - 1]
                fixed = struct.pack('<5d', q[0], q[4], q[5], p, float(out[3]))
                expected = world['saved']['q'][48*si:48*si+8] + world['saved']['q'][48*si+32:48*si+48]
                expected += world['saved']['belief'][8*si:8*(si+1)] + world['saved']['logit'][8*si:8*(si+1)]
                need(fixed == expected, 'fixed scores, Belief and logit words unchanged')
                counts['candidate_fixed_words_compared'] += 5
                phi = feature_words(state['tick'], struct.pack('<d', q[5]), bank, si)
                counts['candidate_feature_rows_recomputed'] += 1
                counts['candidate_feature_F64_subtractions'] += 1
                counts['candidate_feature_F64_products_including_tau'] += 3
                need(phi == features.at(wi, si), 'actual observable words equal compiled words')
                values = struct.unpack('<5d', phi)
                for channel in range(3):
                    acc = 0.0
                    for j in range(5):
                        term = float(ext[channel][j]) * values[j]
                        acc = acc + term
                        counts['candidate_extension_F64_products'] += 1
                        counts['candidate_extension_F64_accumulations'] += 1
                    q[channel+1] = q[channel+1] + acc
                    counts['candidate_extension_score_additions'] += 1
                row = q + [p, float(out[3])]
                records.append(row)
                counts['candidate_head_calls_returned'] += 1
                need(all(np.isfinite(x) for x in row), 'finite returned extended tail')
                if si % 256 == 0:
                    budget()
            array = np.asarray(records, dtype=np.float64)
            masks = np.asarray(world['doc']['masks'], dtype=bool)
            actions = np.argmax(np.where(masks, array[:, :6], -np.inf), axis=1).astype(np.int64)
            counts['candidate_argmax_states'] += n
            memory = io.BytesIO()
            np.savez_compressed(memory, q=array[:, :6], belief=array[:, 6], logit=array[:, 7],
                                actions=actions, legal_masks=masks)
            writer.raw_write(f'candidate_forward/world_{wi:03d}.npz', memory.getvalue())
            for si, action in enumerate(actions.tolist()):
                gi = world['groups'][si]
                need(action in system.groups[gi]['safe'], 'actual action outside retained common-safe intersection')
                if gi in forced:
                    need(action == forced[gi], 'actual forced target group not selected')
                counts['actual_action_safety_checks'] += 1
            all_actions.append(actions.tolist())
            complete = True
            budget()
        finally:
            if not complete:
                writer.raw_write(f'failed_tail/candidate_world_{wi:03d}.f64.raw',
                                 b''.join(struct.pack('<8d', *row) for row in records))
                writer.write(f'failed_tail/candidate_world_{wi:03d}.json',
                    {'returned_rows': len(records), 'complete_world': False,
                     'columns': ['q0', 'q1', 'q2', 'q3', 'q4', 'q5', 'belief', 'logit']})
    need(counts['candidate_head_calls_returned'] == counts['candidate_argmax_states'] ==
         counts['actual_action_safety_checks'] == counts['candidate_feature_rows_recomputed'] == 76522,
         'one complete original-state selector gate')
    for edge in target['path']:
        need(all_actions[target['world']][edge['state']] == edge['action'], 'original target path retained')
    need(all_actions[target['world']][target['state']] == target['action'], 'original target selected')
    writer.write('ACTUAL_ACTION_SAFETY_COMPLETE.json', {'passed': True, 'states': 76522,
        'all_original_target_path_actions_preserved': True, 'new_full_Actor_calls': 0,
        'new_upstream_hidden_or_native_calls': 0, 'new_schema_not_legacy_joint196': True})
    return all_actions
