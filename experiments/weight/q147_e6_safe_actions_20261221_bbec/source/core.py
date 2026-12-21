"""One-step substitution into saved E6 values; no Bellman value solver exists here."""
from fractions import Fraction as F
import math, struct
from common import LAWS, CONTINUATIONS, TERMINALS, need, stored_word

def prepare_law(raw, states, masks, counts, budget):
    """Match the pinned original frozen_value_core.prepare_law semantics."""
    need(type(raw) is dict and set(raw) == {'posterior', 'terminal_rewards', 'edges',
         'probability_sum_error_max'}, 'complete original four-key raw law')
    n = len(states)
    need(0 < n <= 25000 and len(masks) == len(raw['posterior']) ==
         len(raw['terminal_rewards']) == len(raw['edges']) == n, 'complete law extent')
    stored_word(raw['probability_sum_error_max'])
    counts['stored_F64_to_Fraction_conversions'] += 1
    rewards, edges = [], []
    for i in range(n):
        if i % 128 == 0:
            budget.check()
        need(type(states[i]['tick']) is int and 0 <= states[i]['tick'] <= 6, 'frozen clock domain')
        need(len(masks[i]) == 6 and all(type(x) is bool for x in masks[i]) and any(masks[i]),
             'complete boolean legal mask')
        need(0 <= stored_word(raw['posterior'][i]) <= 1, 'evaluator posterior domain')
        need(len(raw['terminal_rewards'][i]) == 6 and len(raw['edges'][i]) == 3,
             'original six-action / three-edge axes')
        rewards.append(tuple(map(stored_word, raw['terminal_rewards'][i])))
        counts['stored_F64_to_Fraction_conversions'] += 7
        out = [None]*6
        for a in CONTINUATIONS:
            row = raw['edges'][i][a-1]
            need(type(row) is list, 'stored continuation row')
            if not masks[i][a]:
                need(not row, 'illegal continuation must have no edges')
                continue
            need(0 < len(row) <= 64, 'bounded complete legal continuation')
            words = []
            for item in row:
                need(type(item) is list and len(item) == 3, 'probability/child/fee triple')
                p, child, fee = item
                need(type(child) is int and i < child < n and
                     states[child]['tick'] == states[i]['tick']+1, 'closed strict original DAG')
                p, fee = stored_word(p), stored_word(fee)
                need(p >= 0 and fee >= 0, 'nonnegative mass and one stored fee')
                words.append((p, child, fee))
            total = sum((p for p, _, _ in words), F(0))
            need(total > 0, 'positive original row mass')
            out[a] = tuple((p/total, child, fee) for p, child, fee in words)
            counts['stored_F64_to_Fraction_conversions'] += 2*len(words)
            counts['original_edge_records_validated'] += len(words)
            counts['row_probability_sum_additions'] += len(words)
            counts['row_probability_normalization_divisions'] += len(words)
            counts['legal_continuation_rows_normalized'] += 1
        edges.append(tuple(out))
    counts['law_graphs_validated'] += 1
    return {'n': n, 'rewards': tuple(rewards), 'edges': tuple(edges), 'masks': masks}

def fixed_terminals(raw_forward, masks):
    need(len(raw_forward) == len(masks)*50*8, 'complete saved forward50 extent')
    out = []
    for row, mask in zip(struct.iter_unpack('<50d', raw_forward), masks):
        need(all(math.isfinite(x) for x in row), 'finite saved forward words')
        allowed = [a for a in TERMINALS if mask[a]]
        need(bool(allowed), 'at least one fixed terminal remains legal')
        best = allowed[0]
        for a in allowed[1:]:
            if row[a] > row[best]:
                best = a
        out.append(best)
    return out

def one_step(law, i, a, saved_values, counts):
    need(type(a) is int and 0 <= a < 6 and law['masks'][i][a], 'legal one-step action')
    counts['one_step_action_substitutions'] += 1
    if a in TERMINALS:
        counts['terminal_reward_reads'] += 1
        return law['rewards'][i][a]
    value = F(0)
    for p, child, fee in law['edges'][i][a]:
        value += p*(saved_values[child]-fee)
        counts['advantage_edge_visits'] += 1
        counts['edge_subtractions'] += 1
        counts['edge_multiplications'] += 1
        counts['edge_additions'] += 1
    return value

def safe_sets(deltas, baseline):
    need(type(baseline) is int, 'integer E6 action')
    allowed = tuple(deltas[LAWS[0]])
    need(tuple(deltas[LAWS[1]]) == allowed, 'same legal action domain for both laws')
    need(baseline in allowed, 'E6 action lies in fixed-terminal restricted domain')
    need(all(deltas[law][baseline] == 0 for law in LAWS), 'E6 chosen action exact zero advantage')
    safe = [a for a in allowed if all(deltas[law][a] >= 0 for law in LAWS)]
    weak_strict = [a for a in safe if any(deltas[law][a] > 0 for law in LAWS)]
    both_strict = [a for a in safe if all(deltas[law][a] > 0 for law in LAWS)]
    return {'safe_actions': safe, 'weak_strict_actions': weak_strict,
            'both_strict_actions': both_strict,
            'safe_alternatives': [a for a in safe if a != baseline],
            'weak_strict_alternatives': [a for a in weak_strict if a != baseline],
            'both_strict_alternatives': [a for a in both_strict if a != baseline]}

def diagnose_rows(states, masks, laws, actions, values, terminals, conflicts,
                  occupancy, counts, budget):
    from collections import Counter
    n = len(states)
    need(len(masks) == len(actions) == len(terminals) == n, 'complete state/action axes')
    need(all(len(values[l]) == len(occupancy[l]) == n for l in LAWS), 'complete saved value/path axes')
    need(type(conflicts) is list and conflicts == sorted(set(conflicts)) and
         all(type(i) is int and 0 <= i < n for i in conflicts), 'saved conflict index set')
    conflict_set, rows, summary = set(conflicts), [], Counter()
    histogram = Counter()
    for i in range(n):
        if i % 128 == 0:
            budget.check()
        a0, terminal = actions[i], terminals[i]
        allowed = tuple(a for a in range(6) if masks[i][a] and
                        (a in CONTINUATIONS or a == terminal))
        deltas = {law: {a: one_step(laws[law], i, a, values[law], counts)-values[law][i]
                        for a in allowed} for law in LAWS}
        counts['baseline_advantage_subtractions'] += 2*len(allowed)
        sets = safe_sets(deltas, a0)
        counts['E6_exact_zero_checks'] += 2
        histogram[str(len(sets['safe_actions']))] += 1
        reached = [law for law in LAWS if occupancy[law][i] > 0]
        need(all(occupancy[law][i] >= 0 for law in LAWS), 'nonnegative saved root occupancy')
        row = {'state_index': i, 'baseline_action': a0, 'fixed_terminal': terminal,
               'restricted_legal_actions': list(allowed), **sets,
               'delta_exact': {law: {str(a): str(v) for a, v in ds.items()} for law, ds in deltas.items()},
               'is_root': i == 0, 'saved_optimal_conflict': i in conflict_set,
               'positive_saved_baseline_occupancy_laws': reached}
        rows.append(row)
        flags = {'has_safe_alternative': bool(sets['safe_alternatives']),
                 'has_weak_strict_alternative': bool(sets['weak_strict_alternatives']),
                 'has_both_strict_alternative': bool(sets['both_strict_alternatives']),
                 'has_safe_continuation_alternative': any(a in CONTINUATIONS for a in sets['safe_alternatives']),
                 'has_safe_terminal_alternative': terminal in sets['safe_alternatives']}
        summary['states'] += 1
        summary['conflict_states'] += int(i in conflict_set)
        for name, flag in flags.items():
            summary['states_'+name] += int(flag)
            summary['roots_'+name] += int(i == 0 and flag)
            summary['conflict_states_'+name] += int(i in conflict_set and flag)
            for law in LAWS:
                summary['baseline_reached_'+law+'_'+name] += int(law in reached and flag)
        summary['safe_action_memberships'] += len(sets['safe_actions'])
        summary['weak_strict_action_memberships'] += len(sets['weak_strict_actions'])
        summary['both_strict_action_memberships'] += len(sets['both_strict_actions'])
    summary['roots'] = 1
    summary['E6_exact_zero_checks'] = 2*n
    return rows, {'counts': dict(summary), 'safe_action_cardinality_histogram': dict(histogram)}
