"""Read complete pinned source/evidence only; no recipe, artifact or product execution."""
import ast
import hashlib
import json
from pathlib import Path
import re
import time

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / 'runtime-batch-fixture-continuation-v3'
HANDOFF = 'a1a27c3a3d45f159a00513b2849ea8da7f9f4e00'
HEAD = 'cd2c9c86ac1aaf108a5cc685dde3dba6396ff182'
PARENT = '68c938c834a7d88be8a902d6039ec9de0e5da9ce'
AFTER = 'after/.github/scripts/r8_original_successor/'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}


def functions(raw):
    return {n.name: ast.dump(n) for n in ast.walk(ast.parse(raw)) if isinstance(n, ast.FunctionDef)}


def test_ids(raw, module):
    result = []
    for cls in ast.parse(raw).body:
        if isinstance(cls, ast.ClassDef):
            for node in cls.body:
                if isinstance(node, ast.FunctionDef) and node.name.startswith('test_'):
                    result.append((cls.name, node.name))
    return [name+' ('+module+'.'+cls+'.'+name+')' for cls, name in sorted(result)]


def main():
    started = time.monotonic_ns()
    raw = (SOURCE/'HANDOFF.json').read_bytes()
    require(len(raw) == 1100941 and pin(raw)['git_blob'] == HANDOFF, 'complete untruncated handoff')
    h = json.loads(raw)
    require(h['candidate'] == HEAD and h['sole_parent'] == PARENT, 'exact proposed business successor')
    files = {}
    for row in h['all_files']:
        name = row['path']
        require(name not in files, 'duplicate handoff path')
        body = row['text'].encode()
        require(pin(body) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}, 'full handoff file pin: '+name)
        files[name] = body
    require(len(files) == 44, 'complete source/evidence document domain')
    request_raw = (SOURCE/'REQUEST.json').read_bytes()
    require(pin(request_raw)['git_blob'] == 'e79810d6cda67891b005feaca6ea7ecbc5491b04', 'exact request')
    request = json.loads(request_raw)
    require(request['candidate'] == HEAD and request['base'] == PARENT
            and request['expected_tree'] == h['tree'] == 'be040ae798d02826f8ec5100215cf6f3c1a105a0', 'request/tree identity')
    changed = {r['path']: r for r in request['exact_changed_paths']}
    require(len(changed) == 5, 'four changes plus one new file')
    for path, row in changed.items():
        require(pin(files['after/'+path]) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}, 'complete proposed product source')

    relation = json.loads(files['exact-successor.json'])
    pairs = [('dispatcher', 'before/hia_native_observer_pipeline.py', AFTER+'hia_native_observer_pipeline.py'),
             ('control', 'before/continuation_control.py', AFTER+'continuation_control.py'),
             ('workflow', 'before/candidate-workflow.yml', 'after/.github/workflows/r8-original-batch-bytes-continuation.yml')]
    checked = {}
    for key, a, b in pairs:
        before, after = files[a], files[b]
        value = before.decode()
        for edit in relation[key]:
            require(value.count(edit['before']) == edit['count'], 'full forward unique context: '+key)
            value = value.replace(edit['before'], edit['after'])
        require(value.encode() == after, 'whole forward: '+key)
        for edit in reversed(relation[key]):
            require(value.count(edit['after']) == edit['count'], 'full inverse unique context: '+key)
            value = value.replace(edit['after'], edit['before'])
        require(value.encode() == before, 'whole inverse: '+key)
        checked[key] = {'hunks': len(relation[key]), 'before': pin(before), 'after': pin(after),
                        'whole_forward_equal': True, 'whole_inverse_equal': True}
    require(functions(files['before/continuation_control.py']) == functions(files[AFTER+'continuation_control.py']),
            'all deployment/export functions remain exact original AST')
    old = functions(files['before/hia_native_observer_pipeline.py'])
    new = functions(files[AFTER+'hia_native_observer_pipeline.py'])
    require(set(old) == set(new), 'dispatcher function set changed')
    require({k for k in old if old[k] != new[k]} == {'implementation_identity', 'main'}, 'dispatcher definition change domain')
    workflow = files['after/.github/workflows/r8-original-batch-bytes-continuation.yml']
    require(workflow.count(b'--batch-fixture-profile hepta.runtime.batch-fixture-copy.v1') == 3, 'both new groups and aggregate select profile')
    budgets = lambda data: [line for line in data.splitlines() if b'timeout-minutes:' in line]
    require(budgets(workflow) == budgets(files['before/candidate-workflow.yml']), 'all eight job budgets')
    transport_raw = b'\n'.join(line for line in workflow.splitlines() if b'transport' in line)
    require(request['budgets']['transport_artifacts'] == 23
            and request['budgets']['old_byte_success_reused'] is False, 'original transport/reuse scope')

    before_manifest = json.loads(files['before/deployment-manifest.json'])
    manifest = json.loads(files[AFTER+'deployment-manifest.json'])
    require(set(manifest['observer']) == set(before_manifest['observer']) | {'hia_native_batch_fixture_copy_profile.py'},
            'only the new explicit observer member was added')
    require(len(manifest['observer']) == 9 and len(manifest['runtime_support']) == 7, 'complete sixteen implementation files')
    restored = json.loads(files[AFTER+'deployment-manifest.json'])
    del restored['observer']['hia_native_batch_fixture_copy_profile.py']
    for name in ('continuation_control.py', 'hia_native_observer_pipeline.py'):
        restored['observer'][name] = before_manifest['observer'][name]
    require(restored == before_manifest, 'all other deployment facts/authority/proofs/budgets unchanged')
    for name, expected in {**manifest['observer'], **manifest['runtime_support']}.items():
        require(pin(files['control-source/'+name]) == expected, 'physical complete deployment closure: '+name)

    for sha, name in [('23e3a13246f998d8114e6cecc9f8a2b646b24c9b','hia_native_batch_fixture_copy_profile.py'),
                      ('9d56488424a29119d9a6f32bfa756427c1d4c37b','test_continuation_control.py'),
                      ('a49078ce019c4c4a1809e8ceb4959ec2a3c1bec0','hia_native_original_continuation.py'),
                      ('97e583a46bd14271fc97a2084f957d54b33f04b4','hia_native_installed_continuation.py')]:
        fresh = (ROOT/'reference'/(sha+'.py')).read_bytes()
        require(pin(fresh)['git_blob'] == sha and fresh == files['control-source/'+name], 'whole fixed original/reused source '+name)
    profile = files[AFTER+'hia_native_batch_fixture_copy_profile.py']
    require(profile == files['control-source/hia_native_batch_fixture_copy_profile.py'], 'actual profile equals proposed whole file')
    literals = {n.targets[0].id: ast.literal_eval(n.value) for n in ast.parse(profile).body
                if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id in ('ORIGINAL','SELECTED','EDITS','FUNCTIONS')}
    derived = {}
    for name, expected in literals['ORIGINAL'].items():
        old_raw = (ROOT/'reference'/(expected['git_blob']+'.py')).read_bytes()
        require(pin(old_raw) == expected, 'whole original fixture source')
        text = old_raw.decode()
        for before, after, count in literals['EDITS'][name]:
            require(text.count(before) == count, 'unique selected source edit')
            text = text.replace(before, after)
        new_raw = text.encode()
        require(pin(new_raw) == literals['SELECTED'][name], 'whole selected source pin')
        for before, after, count in reversed(literals['EDITS'][name]):
            require(text.count(after) == count, 'unique selected inverse edit')
            text = text.replace(after, before)
        require(text.encode() == old_raw, 'whole six-source inverse')
        old_defs, new_defs = functions(old_raw), functions(new_raw)
        require(set(old_defs) == set(new_defs), 'selected source definition domain')
        actual_changes = {key for key in old_defs if old_defs[key] != new_defs[key]}
        expected_changes = set(literals['FUNCTIONS'][name]) if name in literals['FUNCTIONS'] else {'snapshot'}
        require(actual_changes == expected_changes, 'only explicit reader/argv or snapshot copy change')
        if name.startswith('tests/'):
            require([ast.dump(n) for n in ast.walk(ast.parse(old_raw)) if isinstance(n, ast.Assert)]
                    == [ast.dump(n) for n in ast.walk(ast.parse(new_raw)) if isinstance(n, ast.Assert)],
                    'all original fixture assertions unchanged')
        derived[name] = {'before': expected, 'after': pin(new_raw), 'changed_definitions': sorted(actual_changes),
                         'whole_inverse_equal': True, 'native_executed': False}

    before = files['actual-source-controls-v1/source-before.json']
    after = files['actual-source-controls-v1/source-after.json']
    require(before == after, 'complete sixty-two source/stat document bytes')
    inventory = json.loads(before)
    require(len(inventory) == 62, 'actual source domain')
    for name, row in inventory.items():
        raw = (ROOT.parent/name).read_bytes()
        require(pin(raw) == {k: row[k] for k in ('bytes','sha256','git_blob')}, 'actual source current complete bytes: '+name)
        require(set(row['stamp']) == {'st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns'}
                and all(type(v) is str and v.isdecimal() for v in row['stamp'].values()), 'all nine exact integer source fields')
    actual = json.loads(files['actual-source-controls-v1/report.json'])
    expected = (test_ids(files['control-source/test_continuation_control.py'], 'test_continuation_control')
                + test_ids(files['control-source/test_successor_controls.py'], '__main__'))
    require(len(expected) == len(set(expected)) == 21 and expected == actual['actual_test_ids'], 'all sixteen old and five actual composition identities')
    stderr, stdout = files['actual-source-controls-v1/controls.stderr'], files['actual-source-controls-v1/controls.stdout']
    require(pin(stderr) == actual['controls.stderr'] and pin(stdout) == actual['controls.stdout'], 'full actual test streams')
    observed = [line[:-7] for line in stderr.decode().splitlines() if line.endswith(' ... ok')]
    require(observed == expected and '\nRan 21 tests in 3.965s\n\nOK\n' in stderr.decode(), 'full original unittest terminals')
    require(actual['status'] == 'PASS_SOURCE_CONTROLS' and actual['returncode'] == 0
            and actual['qualification_seconds'] == 60 and actual['cleanup_seconds'] == 3
            and actual['timed_out'] is False and actual['first_error'] is None and not actual['additional_errors']
            and actual['observed_echild'] and actual['owned_process_group_absent'], 'actual owner outcome and original budget')
    stat = files['actual-source-controls-v1/child-start.stat'].decode()
    require(int(stat.split(' (',1)[0]) == actual['pid']
            and stat.rsplit(') ',1)[1].split()[19] == actual['pid_starttime_ticks'], 'actual retained child identity')
    require(actual['elapsed_ns'] < 60_000_000_000 and actual['native_or_rust_workload_executed'] is False
            and actual['original_batch_gate_executed'] is False, 'source-only outcome')

    report = {
        'schema': 'hepta.runtime.batch-business-successor-independent-review.v3',
        'status': 'SOURCE_GO_SAME_IMPLEMENTATION_ORIGINAL_GATES_PENDING',
        'handoff': pin((SOURCE/'HANDOFF.json').read_bytes()), 'request': pin(request_raw),
        'candidate': HEAD, 'sole_parent': PARENT, 'proposed_tree': h['tree'],
        'full_handoff_files': {name: pin(raw) for name, raw in files.items()},
        'complete_proposed_five_paths': changed,
        'whole_source_relations': checked,
        'six_original_fixture_derivations': derived,
        'all_sixteen_original_deployment_tests_full_source_unchanged': True,
        'all_original_fixture_assertions_and_methods_unchanged_except_snapshot_copy': True,
        'verify_context_and_installed_completed_aggregate_whole_modules_unchanged': True,
        'actual_source_documents_byte_equal': pin(before), 'actual_source_count': len(inventory),
        'actual_owner': actual, 'unittest_seconds': '3.965',
        'review_findings': [
            'The original continuation binds admit_native, admit_shard, export and check_input_pins before the fixture context enters.',
            'The new context selects only batch_diff/batch_edit_params module aliases; its pipeline guard checks groups/shard_binding and stable r/q/p owners without replacing the four continuation aliases.',
            'Actual continuation activation selects batch_write modules and r.batch_write_pipeline, a separate alias domain from the two fixture module aliases.',
            'Normal and exceptional context exit checks ownership and retained source; an existing first exception is preserved and foreign aliases are not silently adopted.',
            'Six fixed original sources derive exact retained successors; only explicit private command/test SHA and source snapshot copy semantics differ. All original assertions remain.',
            'The original export owns every full copied fixture/receipt; batch admission reopens the complete seven-file closure, and final collection checks all eight original groups.',
            'All three original business calls explicitly select the profile. Both batch and bytes rerun at the same proposed source; old bytes success is not an admission exception.',
            'The immutable original verify_context and installed completed_aggregate still require complete producer API/implementation identity and same-run predecessor success.',
            'The five composition controls use mocked API/native proof fixtures and cannot stand for original batch, bytes, aggregate or installed success.'
        ],
        'original_budgets': request['budgets'],
        'candidate_commit_tree_or_ref_fresh_verified_by_this_reader': False,
        'native_rust_original_business_gate_or_workflow_executed_by_reviewer': False,
        'root_must_review_final_commit_tree_and_publication_request': True,
        'elapsed_ns': time.monotonic_ns()-started,
    }
    output = ROOT/'independent-report.json'
    with output.open('xb') as stream:
        stream.write((json.dumps(report,sort_keys=True,indent=2)+'\n').encode())
    print(json.dumps({'status': report['status'], 'report': pin(output.read_bytes()), 'elapsed_ns': report['elapsed_ns']}))


if __name__ == '__main__':
    main()
