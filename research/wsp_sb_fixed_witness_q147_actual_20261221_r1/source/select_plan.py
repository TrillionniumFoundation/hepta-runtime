"""One predeclared saved-advantage witness and common-positive target selection."""
from saved_bytes_io import need, rational
from witness_math import (LAWS, exact_hex, common_positive_tree, first_group_entry,
                          path_to, target_candidate, better_target, default_witness,
                          forced_witnesses, target_record)
import fixed_value_core as core


def select_once(system, writer, counts, budget):
    selected = None
    for wi in range(177):
        world = system.world(wi)
        rows = system.advantage_doc(wi)['rows']
        actions, groups = world['actions'], world['groups']
        masks = world['doc']['masks']
        laws = {name: core.prepare_law(world['doc']['raw_laws'][name],
                    world['doc']['states'], masks, counts) for name in LAWS}
        tree = common_positive_tree(laws, actions, world['item']['root'], counts)
        for si, row in enumerate(rows):
            gi = groups[si]
            need(row['state'] == si and row['group'] == gi and row['baseline_action'] == actions[si],
                 'saved exact advantage state/group/action identity')
            advantages = {}
            for name in LAWS:
                values = row['advantages'][name]
                need(len(values) == 6, 'saved full action advantage axis')
                advantages[name] = []
                for a, value in enumerate(values):
                    if masks[si][a]:
                        exact = exact_hex(value)
                        advantages[name].append(exact)
                        counts['saved_advantage_values_read'] += 1
                    else:
                        need(value is None, 'illegal action has no saved advantage')
                        advantages[name].append(None)
                need(advantages[name][actions[si]] == 0, 'saved own-baseline zero advantage')
                counts['saved_baseline_zero_checks'] += 1
            safe = [a for a in range(6) if masks[si][a]
                    and all(advantages[name][a] >= 0 for name in LAWS)]
            need(safe == row['safe_actions'] and set(system.groups[gi]['safe']) <= set(safe),
                 'original group intersection lies in every member safe set')
            counts['original_state_unsafe_actions'] += sum(masks[si]) - len(safe)
            group = system.groups[gi]
            for a in group['safe']:
                smallest = min(advantages[name][a] for name in LAWS)
                old = group['minima'][a]
                group['minima'][a] = smallest if old is None else min(old, smallest)
            counts['saved_state_records_read'] += 1
            if tree['depth'][si] < 0 or not first_group_entry(tree, groups, si):
                continue
            for a in group['eligible']:
                if not all(advantages[name][a] > 0 for name in LAWS):
                    continue
                counts['eligible_strict_common_path_targets'] += 1
                proposal = target_candidate(wi, si, a, tree, advantages, gi)
                if better_target(proposal, selected):
                    proposal['path'] = path_to(tree, groups, actions, si)
                    selected = proposal
            if si % 256 == 0:
                budget()
        budget()
    need(counts['saved_state_records_read'] == 76522
         and counts['saved_advantage_values_read'] == 573302
         and counts['saved_baseline_zero_checks'] == 153044
         and counts['original_state_unsafe_actions'] == 179162
         and counts['common_positive_BFS_worlds'] == 177, 'complete fixed selection pass')
    writer.write('TARGET_SELECTION_COMPLETE_BEFORE_FORCING.private.json', {
        'target': None if selected is None else target_record(selected),
        'selection_rule': 'max min(two-law canonical-path probability times saved advantage)',
        'tie_rule': 'ascending original world/state/action indices',
        'path_rule': 'common-positive baseline BFS; ascending child; first discovery',
        'target_selected_using_weight_feasibility': False,
        'fallback_target_or_path_permitted': False})
    witnesses = [default_witness(g['eligible'], g['minima']) for g in system.groups]
    fixed = {} if selected is None else forced_witnesses(selected, system.groups)
    report = {'schema': 'wsp.sb-fixed-witness.unique-plan.v1',
              'rule': 'whole-group exact max-min advantage; smallest-action tie; canonical BFS target',
              'target': None if selected is None else target_record(selected),
              'forced_groups': [[g, a] for g, a in sorted(fixed.items())],
              'target_selected_using_weight_feasibility': False,
              'fallback_target_or_witness_search_permitted': False,
              'new_features_or_parameters': 0}
    writer.write('UNIQUE_PLAN.private.json', report)
    witness_artifact = writer.jsonlines('GROUP_WITNESSES.private.jsonl', (
        {'group': gi, 'common_safe': list(g['safe']), 'fixed_B_eligible': list(g['eligible']),
         'selected': fixed.get(gi, witnesses[gi]), 'forced': gi in fixed,
         'default_witness': witnesses[gi], 'minimum_saved_advantage': {
             str(a): rational(g['minima'][a]) for a in g['safe']}}
        for gi, g in enumerate(system.groups)))
    return selected, witnesses, fixed, witness_artifact

