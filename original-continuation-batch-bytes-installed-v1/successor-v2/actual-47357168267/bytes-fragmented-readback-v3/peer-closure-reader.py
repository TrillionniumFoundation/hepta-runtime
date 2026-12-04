"""Independently inspect complete source/data; never execute the artifact reader."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import time

ROOT = Path(__file__).resolve().parent
ACTUAL = ROOT.parent / 'runtime-r8-bytes-fragmented-readback-v3/source-controls-v1'
PINS = {
    'reader-before.py': 'c9ae8c7ee99a711955112117e50bc08204a61755',
    'tests-before.py': '8e81a02760f08b9dc01d6b8f393c34fa6c6ec899',
    'reader-after.py': 'c64c557d9b2b0f06560884f575caac2de7fb4cb4',
    'tests-after.py': 'f3fdde03d5b5c4dc29a0d5c4319b2510f4a5bbe9',
    'relation.json': '2467a77e0bf7e7278a44a0275553a2f1e0409c88',
    'control-report.json': '8200dd285b0fbde5f6c714eacae19111a228278b',
    'semantic-original.py': '97a5f59671b41b884be28bbabb55b03788fdf726',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def definitions(raw):
    text = raw.decode()
    return {node.name: (node, ast.get_source_segment(text, node))
            for node in ast.parse(text).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def methods(raw):
    cls = definitions(raw)['FragmentControls'][0]
    return {node.name: node for node in cls.body
            if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')}


def main():
    started = time.monotonic_ns()
    inputs = {name: (ROOT/name).read_bytes() for name in PINS}
    for name, expected in PINS.items():
        require(pin(inputs[name])['git_blob'] == expected, 'whole input differs: ' + name)
    relation = json.loads(inputs['relation.json'])
    changes = {}
    for label, count in [('reader', 8), ('tests', 3)]:
        before = inputs[label+'-before.py']
        after = inputs[label+'-after.py']
        row = relation[label]
        require(pin(before) == row['before'] and pin(after) == row['after'], 'relation whole pin')
        require(len(row['edits']) == count, 'exact change count')
        generated = before.decode()
        for edit in row['edits']:
            require(generated.count(edit['before']) == edit['count'], 'unique forward source context')
            generated = generated.replace(edit['before'], edit['after'])
        require(generated.encode() == after, 'whole forward relation')
        restored = after.decode()
        for edit in reversed(row['edits']):
            require(restored.count(edit['after']) == edit['count'], 'unique inverse source context')
            restored = restored.replace(edit['after'], edit['before'])
        require(restored.encode() == before, 'whole inverse relation')
        changes[label] = {'edits': count, 'whole_forward_equal': True, 'whole_inverse_equal': True}

    original = definitions(inputs['semantic-original.py'])
    current = definitions(inputs['reader-after.py'])
    unchanged_names = ['require', 'pin', 'stamp', 'read_source', 'load_helper', 'Budget',
                       'full_hash', 'read_member', 'verify_api', 'report_domain']
    unchanged = {}
    for name in unchanged_names:
        old_text, new_text = original[name][1], current[name][1]
        require(old_text == new_text, 'original semantic definition changed: ' + name)
        unchanged[name] = pin(new_text.encode())
    old_methods, new_methods = methods(inputs['tests-before.py']), methods(inputs['tests-after.py'])
    require(len(old_methods) == 20 and len(new_methods) == 25, 'original and current method domains')
    require(set(old_methods) < set(new_methods), 'old controls removed')
    altered_old = []
    for name, before in old_methods.items():
        after = copy.deepcopy(new_methods[name])
        if ast.dump(before) != ast.dump(after):
            altered_old.append(name)
            expected = ast.parse("report['commands']=mock_transport_commands(self.root)").body[0]
            matches = [i for i, statement in enumerate(after.body)
                       if ast.dump(statement) == ast.dump(expected)]
            require(len(matches) == 1, 'only explicit synthetic command fixture assignment allowed')
            del after.body[matches[0]]
            require(ast.dump(before) == ast.dump(after), 'old test assertion/body changed: ' + name)
    require(altered_old == ['test_final_metadata_encoded_total_and_unknown_namespace_refuse'],
            'unexpected old-method change domain')

    before_raw, after_raw = (ACTUAL/'before.json').read_bytes(), (ACTUAL/'after.json').read_bytes()
    require(before_raw == after_raw, 'all six original source/stat captures differ')
    captured = json.loads(before_raw)
    require(len(captured) == 6, 'complete six-file source domain')
    actual_files = {}
    for name, row in captured.items():
        raw = (ACTUAL/'source'/name).read_bytes()
        require(pin(raw) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}, 'captured source pin')
        require(len(row['stat9']) == 9 and all(type(n) is int for n in row['stat9']), 'nine-field source identity')
        actual_files['source/'+name] = pin(raw)
    for name, source in [('reader-after.py', 'read_fixed_bytes_fragments.py'),
                         ('tests-after.py', 'test_fixed_bytes_fragments.py'),
                         ('relation.json', 'exact-successor.json'),
                         ('semantic-original.py', 'read_fixed_bytes_inventory.py')]:
        require(inputs[name] == (ACTUAL/'source'/source).read_bytes(), 'actual current source differs')
    owner_old = (ROOT/'owner-before.py').read_bytes()
    owner_new = (ACTUAL/'source/run_source_controls.py').read_bytes()
    text = owner_old.decode()
    for before, after in relation['runner_identity_only']:
        require(text.count(before) == 1, 'unique source owner count replacement')
        text = text.replace(before, after)
    require(text.encode() == owner_new, 'source owner whole forward')
    for before, after in reversed(relation['runner_identity_only']):
        require(text.count(after) == 1, 'unique source owner inverse context')
        text = text.replace(after, before)
    require(text.encode() == owner_old, 'source owner whole inverse')

    actual = json.loads(inputs['control-report.json'])
    require(inputs['control-report.json'] == (ACTUAL/'report.json').read_bytes(), 'actual full report pin')
    require(actual['expected_methods'] == actual['actual_success_methods'] == sorted(new_methods),
            'each actual method terminal')
    stderr, stdout = (ACTUAL/'stderr').read_bytes(), (ACTUAL/'stdout').read_bytes()
    require(pin(stderr) == actual['stderr'] and pin(stdout) == actual['stdout'], 'full actual streams')
    actual_ids = re.findall(r'^(test_\w+) \(__main__\.FragmentControls\.\1\) \.\.\. ok$', stderr.decode(), re.M)
    require(actual_ids == sorted(new_methods), 'full stderr test identities')
    require('\nRan 25 tests in 3.975s\n\nOK\n' in stderr.decode(), 'actual full unittest terminal')
    require(actual['status'] == 'PASS' and actual['returncode'] == 0 and not actual['timed_out']
            and actual['error'] is None, 'actual owner terminal')
    require(actual['budget_seconds'] == 60 and actual['cleanup_seconds'] == 3
            and 0 < actual['elapsed_ns'] < 60_000_000_000
            and actual['deadline_monotonic_ns'] == actual['started_monotonic_ns'] + 60_000_000_000,
            'original source owner budget')
    require(actual['all_children_reaped_echild'] and actual['group_absent']
            and actual['native_or_archived_execution'] is False, 'actual cleanup/scope')
    rawstat = (ACTUAL/'child-start.stat').read_text()
    pid = int(rawstat.split(' (', 1)[0]); fields = rawstat.rsplit(') ', 1)[1].split()
    require(pid == actual['pid'] and fields[19] == actual['pid_starttime'], 'actual PID/starttime')
    for name in ['before.json', 'after.json', 'stderr', 'stdout', 'child-start.stat', 'report.json']:
        actual_files[name] = pin((ACTUAL/name).read_bytes())

    reader_text = inputs['reader-after.py'].decode()
    require('LIMIT, CLEANUP = 300, 3' in reader_text
            and 'MAX_LOGICAL, MAX_MEMBER, MAX_RETAINED_ENCODED = 16 << 30, 64 << 20, 128 << 20' in reader_text
            and 'RAW_FRAGMENT = 32 << 20' in reader_text, 'original readback limits')
    report = {
        'schema': 'hepta.runtime.fragment-metadata-independent-review.v2',
        'status': 'SOURCE_GO_METADATA_CONTENT_IDENTITY_FENCE',
        'prior_unpublished_candidate': '7cd1209fe87a78f6b748e9ae4d3442f64b44ea9d',
        'prior_independent_hold_report': 'b046669fd699b515a5e378ec047db5ebc8168fc7',
        'inputs': {name: pin(raw) for name, raw in inputs.items()},
        'whole_relations': changes,
        'ten_original_definitions_full_text_equal': unchanged,
        'twenty_original_method_bodies_restored': True,
        'old_method_only_synthetic_fixture_assignment': altered_old,
        'new_actual_controls': sorted(set(new_methods)-set(old_methods)),
        'actual_full_source_captures': captured,
        'actual_files': actual_files,
        'actual_owner': actual,
        'actual_unittest_seconds': '3.975',
        'source_owner_whole_inverse_three_identity_substitutions': True,
        'review_findings': [
            'The four semantic API return values are bound to a single original command stdout full pin and reread strict JSON.',
            'Exactly five ordered original command argv and successful reaped terminals form the expected metadata map.',
            'The final twelve complete metadata reads must equal pre-existing command, inventory, index or saved-report pins.',
            'The report canonical whole pin is checked against durable_json return before the physical final reread.',
            'Every saved metadata file mutation, API raw/parsed separation, command mismatch and post-save report replacement has an actual refusal control.',
            'The source review does not execute the fixed original artifact reader or confer native, installed or complete-runtime qualification.'
        ],
        'budgets': {'reader_seconds': 300, 'cleanup_seconds': 3, 'raw_fragment_bytes': 32<<20,
                    'encoded_fragment_bytes': 64<<20, 'total_encoded_bytes': 128<<20, 'all_decoded_bytes': 16<<30},
        'workflow_changed_by_this_successor': False,
        'after_commit_or_tree_reviewed_here': False,
        'product_or_native_executed_by_reviewer': False,
        'original_gate_reexecuted_by_reviewer': False,
        'elapsed_ns': time.monotonic_ns()-started,
    }
    target = ROOT/'independent-report.json'
    with target.open('xb') as stream:
        stream.write((json.dumps(report, sort_keys=True, indent=2)+'\n').encode())
    print(json.dumps({'status': report['status'], 'report': pin(target.read_bytes()), 'elapsed_ns': report['elapsed_ns']}))


if __name__ == '__main__':
    main()
