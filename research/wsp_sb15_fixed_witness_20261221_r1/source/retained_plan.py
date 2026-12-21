"""Read the unique already-exposed S_B plan; do not select a new target or witness."""
import gzip
from archive_inputs import Archive
from saved_bytes_io import need, sha
from witness_math import exact_hex


def load_plan(system, writer, counts, budget):
    archive = Archive(system.p['original_SB_archive'], counts)
    system.plan_archive = archive
    raw = archive.read('run/RESULT.json')
    result = archive.json('run/RESULT.json')
    owner = archive.json('owner/OWNER_RESULT.json')
    need(result['status'] == 'COMPLETE' and result['accepted_fixed_design'] is False
         and owner['passed'] is True and owner['returncode'] == 0
         and owner['worker_result'] == {'bytes': len(raw), 'sha256': sha(raw)},
         'complete original failed branch retained as an input, not rewritten')
    plan = archive.json('run/UNIQUE_PLAN.private.json')
    target = plan['target']
    need((target['world'], target['state'], target['action'], target['group']) == (176, 0, 1, 47270)
         and target['path'] == [] and plan['forced_groups'] == [[47270, 1]]
         and plan['fallback_target_or_witness_search_permitted'] is False
         and plan['target_selected_using_weight_feasibility'] is False,
         'original unique target and empty original root path')
    need(system.items[176]['root'] == 0 and system.state_group[176][0] == 47270,
         'original target world/state/group identity')
    need(plan['new_features_or_parameters'] == 0, 'historical plan remains original Q147')
    rows = result['witness_plan_artifact']
    witnesses = []
    for chunk in rows['chunks']:
        data = archive.read('run/' + chunk['path'])
        need(len(data) == chunk['bytes'] and sha(data) == chunk['sha256'], 'whole saved witness chunk')
        lines = gzip.decompress(data).splitlines()
        need(len(lines) == chunk['records'], 'complete saved witness chunk count')
        import json
        for line in lines:
            row = json.loads(line)
            gi = len(witnesses)
            g = system.groups[gi]
            need(row['group'] == gi and row['common_safe'] == list(g['safe'])
                 and row['fixed_B_eligible'] == list(g['eligible'])
                 and row['selected'] in g['eligible']
                 and row['forced'] is (gi == 47270)
                 and row['selected'] == (1 if gi == 47270 else row['default_witness']),
                 'no changed group witness or forced set')
            witnesses.append(row['selected'])
        budget()
    need(len(witnesses) == rows['records'] == 47496, 'complete original witness vector')
    counts['retained_group_witness_records'] = len(witnesses)
    counts['new_target_selection'] = counts['new_witness_selection'] = counts['new_BFS'] = 0
    expanded = dict(target)
    expanded['root_lower_bound_exact'] = {law: exact_hex(v) for law, v in target['root_lower_bound'].items()}
    need(all(v > 0 for v in expanded['root_lower_bound_exact'].values()), 'original strict two-law lower bounds')
    writer.write('RETAINED_PLAN.private.json', {'original_plan': plan,
        'same_target_path_and_group_witnesses': True, 'new_target_selection': 0,
        'new_witness_selection': 0, 'additional_parameters': 15,
        'old_common_safe_sets_retained_for_every_member': True})
    return expanded, witnesses, {47270: 1}
