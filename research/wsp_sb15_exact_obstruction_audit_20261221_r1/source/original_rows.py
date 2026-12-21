"""Reconstruct only saved physical rows; no feature, head, solver, or DP evaluation."""
from pathlib import Path
import gzip
import json
from saved_bytes_io import need, pinned, sha, finite_words
from saved_B_inputs import SavedB
from retained_plan import load_plan
from q162_linear import iter_rows
from extension_layout import centers
from q147_linear import words


class SavedFeatures:
    def __init__(self, root, original, counts, budget):
        self.raw = {}
        body = (root / 'inputs/ORIGINAL_FEATURE_MANIFEST.private.json').read_bytes()
        pin = original['artifacts_before_result']['FEATURE_WORDS_MANIFEST.private.json']
        need(len(body) == pin['bytes'] and sha(body) == pin['sha256'], 'original feature manifest commitment')
        doc = json.loads(body)
        need(doc['schema'] == 'wsp.sb15.feature-words.v1'
             and doc['feature_source_sha256'] == 'a4eeea72d86a6ac612f81ee6bb9c174b2992f9370153bffcd072cb27e99a8883'
             and doc['normalization_fitted'] is False and doc['world_or_state_ID_in_feature_function'] is False
             and doc['new_represent_or_hidden'] == 0 and set(doc['worlds']) == {str(i) for i in range(177)},
             'all original saved five-feature worlds')
        for wi in range(177):
            pin = doc['worlds'][str(wi)]
            expected = 'features/world_%03d.f64.raw' % wi
            need(pin['path'] == expected and {k: pin[k] for k in ('bytes', 'sha256')} ==
                 original['artifacts_before_result'][expected], 'original result feature member binding')
            raw = (root / 'inputs/features' / Path(expected).name).read_bytes()
            need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'] and len(raw) % 40 == 0,
                 'saved feature exact word extent and identity')
            finite_words(raw, len(raw) // 8)
            self.raw[wi] = raw
            counts['saved_feature_worlds_read'] += 1
            counts['saved_feature_rows_read'] += len(raw) // 40
            budget()
        need(counts['saved_feature_rows_read'] == 76522, 'all saved feature rows; no recomputation')

    def world(self, wi, n):
        raw = self.raw[wi]
        need(len(raw) == 40 * n, 'original world/feature row extent')
        return raw


def bind_original(root, writer, counts, budget):
    original_body = (root / 'inputs/ORIGINAL_RESULT.private.json').read_bytes()
    need(len(original_body) == 83342 and sha(original_body) ==
         'f2ef6904030f7f8f23523d561d261230da5b04a91f6f0b756fed470ff6fa0dd1', 'sole original SB15 result')
    original = json.loads(original_body)
    owner = json.loads((root / 'inputs/ORIGINAL_OWNER.private.json').read_bytes())
    solver_body = (root / 'inputs/ORIGINAL_SOLVER_RESULT.private.json').read_bytes()
    solver = json.loads(solver_body)
    proto_body = (root / 'inputs/ORIGINAL_PROTOCOL.private.json').read_bytes()
    proto = json.loads(proto_body)
    need(sha(proto_body) == '1089647ebb232549fa6c6bfa5b2abdfc7a45f29e2c30b3a6e4783f9f7ed7bf81'
         and original['protocol_sha256'] == sha(proto_body) == owner['protocol_sha256'] == solver['protocol_sha256'],
         'single original protocol identity')
    need(original['status'] == 'COMPLETE' and original['accepted_fixed_design'] is False
         and original['decision'] == 'SOLE_NUMERICAL_SOLVER_DID_NOT_RETURN_ACCEPTABLE_POINT'
         and owner['passed'] is True and owner['returncode'] == 0
         and owner['worker_result'] == {'bytes': len(original_body), 'sha256': sha(original_body)}
         and original['solver_result'] == {'bytes': len(solver_body), 'sha256': sha(solver_body)}
         and solver['status'] == 'COMPLETE' and solver['solver_status'] == 2
         and solver['solver_success'] is False and solver['point'] is None and solver['iterations'] == 390
         and solver['optimizer_calls_attempted'] == solver['optimizer_calls_returned'] == 1,
         'retained sole numerical failure, no point or ray supplied to this audit')
    context = json.loads((root / 'inputs/context/BOUND_CONFIGURATION.private.json').read_bytes())
    keys = ('catalog', 'input_manifest', 'prior_B_result', 'prior_B_owner',
            'prior_B_protocol_sha256', 'feature_source_sha256')
    need(set(context) == set(keys) | {'B_archive', 'original_SB_archive'}, 'only declared original context')
    for key in keys:
        need(context[key] == proto[key], 'context value unchanged: ' + key)
    for key in ('B_archive', 'original_SB_archive'):
        a, b = context[key], proto[key]
        need({k: v for k, v in a.items() if k != 'path'} == {k: v for k, v in b.items() if k != 'path'}
             and Path(a['path']) == root / 'inputs/archives' / Path(b['path']).name,
             'archive routing-only relocation')
    system = SavedB(root / 'inputs/context', context, counts, budget)
    target, witnesses, forced = load_plan(system, writer, counts, budget)
    need((target['world'], target['state'], target['action'], target['group']) == (176, 0, 1, 47270)
         and forced == {47270: 1}, 'no target or witness selection')
    features = SavedFeatures(root, original, counts, budget)
    center_raw = centers(system)
    center = words(center_raw)
    need(len(center_raw) == 1296 and len(center) == 162 and center_raw[-120:] == bytes(120),
         'R3 Q147 and15 positive zero physical center')
    writer.raw_write('CENTER_Q162.f64.raw', center_raw)
    return system, features, witnesses, forced, center, original


def saved_order(root, original, counts, budget):
    body = (root / 'inputs/ORIGINAL_MATRIX_MANIFEST.private.json').read_bytes()
    need(original['matrix_manifest'] == {'bytes': len(body), 'sha256': sha(body)}, 'original matrix manifest identity')
    doc = json.loads(body)
    need(doc['shape'] == [56879, 163] and doc['row_deduplication'] is False
         and doc['original_group_witnesses_and_target_unchanged'] is True,
         'original expanded physical row contract')
    order = doc['row_order']
    need(order['records'] == 179384 and len(order['chunks']) == 30, 'original row order including162 epigraph records')
    observed = 0
    for chunk in order['chunks']:
        need(original['artifacts_before_result'][chunk['path']] == {k: chunk[k] for k in ('bytes', 'sha256')},
             'original row order artifact identity')
        raw = (root / 'inputs/row_order' / Path(chunk['path']).name).read_bytes()
        need(len(raw) == chunk['bytes'] and sha(raw) == chunk['sha256'], 'original row-order chunk bytes')
        plain = gzip.decompress(raw)
        need(len(plain) <= 2 * 1024 * 1024, 'bounded original row-order chunk')
        lines = plain.splitlines()
        need(len(lines) == chunk['records'], 'complete chunk record count')
        for line in lines:
            observed += 1
            counts['original_row_order_records_read'] += 1
            yield json.loads(line)
        budget()
    need(observed == 179384, 'complete original row-order records')


def physical_rows(root, system, witnesses, forced, features, original, counts, budget):
    order = iter(saved_order(root, original, counts, budget))
    n = 0
    for row in iter_rows(system, witnesses, forced, features, budget):
        expected = next(order)
        same = {'world': row.world, 'state': row.state, 'group': row.group,
                'desired': row.desired, 'other': row.other, 'original_strict_tie': row.strict,
                'variable_terms': len(row.terms), 'constant_row_exact_only': not row.terms}
        need(all(expected[k] == v for k, v in same.items())
             and set(expected) == set(same) | {'positive_row_scale_exponent'},
             'same original179222 physical row identities and ordering')
        n += 1
        counts['original_physical_row_identities_checked'] += 1
        yield row
    need(n == 179222, 'complete physical row sequence')
    for j in range(162):
        need(next(order) == {'epigraph_coordinate': j, 'two_rows': True}, 'unchanged original epigraph order')
        counts['original_epigraph_metadata_records_checked'] += 1
    need(next(order, None) is None, 'no hidden trailing original comparisons')
    counts['epigraph_scanned_as_physical_constraints'] = 0
