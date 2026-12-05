"""Read complete fixed source/finite-owner bytes; never import or run product code."""
from pathlib import Path
import ast
import hashlib
import json

ROOT = Path(__file__).resolve().parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(name):
    return (ROOT / name).read_bytes()


def defs(raw):
    text = raw.decode()
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def main():
    old, new = read('observer-40369def.py'), read('observer-1c6ae4b.py')
    relation = json.loads(read('SOURCE-RELATION-AUTHOR.json'))
    assert pin(old) == relation['original'] and pin(new) == relation['candidate']
    forward = old.decode()
    for row in relation['edits']:
        assert forward.count(row['before']) == 1
        forward = forward.replace(row['before'], row['after'])
    inverse = new.decode()
    for row in reversed(relation['edits']):
        assert inverse.count(row['after']) == 1
        inverse = inverse.replace(row['after'], row['before'])
    assert forward.encode() == new and inverse.encode() == old
    before_defs, after_defs = defs(old), defs(new)
    assert before_defs.keys() == after_defs.keys()
    changed = [name for name in before_defs if before_defs[name] != after_defs[name]]
    assert changed == ['launch'] and len(before_defs) == 34
    raw_result = read('DUAL-END-RESULT.json')
    result = json.loads(raw_result)
    assert pin(raw_result)['blob'] == 'e70169913878d17cef3443f7d8e6bd554e882fc0'
    originals = {key: value.encode() for key, value in json.loads(read('GIT-RAW-ORIGINALS.json')).items()}
    for oid, raw in originals.items():
        assert pin(raw)['blob'] == oid
    intent_raw = originals[result['intent']['blob']]
    assert pin(intent_raw) == result['intent']
    intent = json.loads(intent_raw)
    actual_source = {
        'ORIGINAL-OWNER.py': read('OWNER-ORIGINAL.py'),
        'RUN.py': read('RUN-ORIGINAL.py'),
        'original/tests/hia_current_installed_workspace_toolchain.py': old,
        'v2-source/tests/hia_current_installed_workspace_toolchain.py': new,
        'test_outer_terminal.py': read('test_outer_terminal.py'),
    }
    assert {name: pin(raw) for name, raw in actual_source.items()} == intent['files']
    source_capture_raw = read('SOURCE-BEFORE-AND-AFTER.json')
    source_capture = json.loads(source_capture_raw)
    assert pin(source_capture_raw)['blob'] == '620b38edf6ff725df142638364d57e426c454970'
    assert {name: row['pin'] for name, row in source_capture.items()} == intent['files']
    assert all(len(row['physical']) == 9 and all(type(v) is int for v in row['physical'])
               for row in source_capture.values())
    controls_ast = ast.parse(actual_source['test_outer_terminal.py'])
    methods = [node.name for node in ast.walk(controls_ast)
               if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]
    assert len(methods) == 10
    cases = []
    for index, row in enumerate(result['cases']):
        for entry in row['originals'].values():
            assert pin(originals[entry['pin']['blob']]) == entry['pin']
        request_raw = originals[row['originals']['OWNER.json.request.json']['pin']['blob']]
        request = json.loads(request_raw)
        owner_raw = originals[row['originals']['OWNER.json']['pin']['blob']]
        owner = json.loads(owner_raw)
        returned = row['owner_result']
        assert all(returned[key] == value for key, value in owner.items())
        assert returned['receipt_sha256'] == hashlib.sha256(owner_raw).hexdigest()
        assert request['qualification_seconds'] == 120 and request['cleanup_seconds'] == 3
        assert request['deadline_ns'] - request['started_ns'] == 120_000_000_000
        assert request['implementation_sha256'] == intent['files']['ORIGINAL-OWNER.py']['sha256']
        assert owner['request_sha256'] == hashlib.sha256(request_raw).hexdigest()
        assert owner['parent_pid'] == request['parent_pid']
        assert request['command'][-1].endswith('/' + row['subject'])
        assert request['command'][1:3] == ['-I', '-B']
        assert set(request['env']) == {'PATH', 'LANG', 'LC_ALL', 'PYTHONDONTWRITEBYTECODE'}
        assert owner['returncode'] == (1 if index == 0 else 0)
        assert owner['timed_out'] is False and owner['exit_observed_before_deadline'] is True
        assert owner['subreaper_enabled'] is True and owner['event_overflow'] is False
        cleanup = owner['cleanup']
        assert cleanup['complete'] is True and cleanup['observed_echild'] is True
        assert cleanup['leader_reaped'] is True and cleanup['deadline_exceeded'] is False
        assert cleanup['remaining_direct_children'] == cleanup['errors'] == []
        assert 0 <= cleanup['elapsed_ns'] <= 3_000_000_000
        stderr = originals[row['originals']['stderr']['pin']['blob']]
        assert b'Ran 10 tests in ' in stderr
        assert (stderr.endswith(b'FAILED (failures=10)\n') if index == 0 else stderr.endswith(b'\nOK\n'))
        assert all(originals[row['originals'][name]['pin']['blob']] == b''
                   for name in ('stdout', 'OWNER.json.stdout.log', 'OWNER.json.stderr.log'))
        cases.append({'case': row['case'], 'request': pin(request_raw), 'owner': pin(owner_raw),
                      'stderr': pin(stderr), 'returncode': owner['returncode'],
                      'methods': 10, 'failure_observations': 10 if index == 0 else 0,
                      'original_deadline_ns': request['deadline_ns'],
                      'complete_cleanup': True, 'observed_echild': True,
                      'cleanup_elapsed_ns': cleanup['elapsed_ns']})
    assert len(cases) == 2 and result['all_fixed_sources_unchanged'] is True
    assert result['parent_qualification'] is False and result['fixture_only'] is True
    report = {
        'schema': 'hepta.runtime.workspace-terminal-independent-review.v1',
        'status': 'NO_REMAINING_BLOCKING_SOURCE_FINDING_IN_REVIEWED_SCOPE',
        'current_runtime_unchanged': 'db012d719a941d6777da8c21a32a6efc848fb479',
        'original': pin(old), 'candidate': pin(new),
        'relation': {'edits': relation['edits'], 'whole_forward': True, 'whole_inverse': True,
                     'changed_definitions': changed, 'unchanged_definitions': 33},
        'findings': [
            'Original reader exception could classify missing, unknown or unsealed child evidence as FAILED solely from supervisor cleanup.',
            'Original valid-schema result with missing/null/bool/unregistered status could enter the FAILED fallback.',
            'Candidate requires an exact str terminal enum and leaves every reader-exception branch UNKNOWN; complete PASS and known FAILED paths stay unchanged.'
        ],
        'control_source': pin(actual_source['test_outer_terminal.py']),
        'actual_control_result': pin(raw_result), 'actual_control_cases': cases,
        'reported_source_before_and_after': pin(source_capture_raw),
        'actual_observer_elapsed_ns': result['elapsed_ns'],
        'independent_readback': 'Complete immutable Git bytes, requests, owner receipts, stderr, source pins and exact forward/inverse relation; no test rerun or new owner.',
        'reviewed_contracts': [
            'Original live45, installed compiler/shared-linker and complete parent inputs precede exact captured three-helper profile.',
            'Original 26-command profile uses the remaining original 1800+3 owner interval and is not qualified until terminal source/physical readback.',
            'Runtime source scope and narrow admitted Hepta sys.path entry remain exact; no generic tools namespace or private source-map mutation.'
        ],
        'reviewer_test_reruns': 0, 'product_native_calls': 0, 'mcp_calls': 0,
        'provider_calls': 0, 'business_45_executed_by_reviewer': False,
        'artifact_26_executed_by_reviewer': False, 'parent_qualification': False,
        'scope_limits': ['Neutral fixtures test the original outer try/except/finally; they do not create a real installed parent.',
                         'Source capture physical stamps are original observer evidence; this Git readback does not assert current remote filesystem identity.',
                         'The current R3 run stays bound to its original source, not this proposed successor.']
    }
    raw = (json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()
    with (ROOT / 'INDEPENDENT-REVIEW.json').open('xb') as stream:
        stream.write(raw)
    print(json.dumps({'review': pin(raw), 'cases': cases, 'unchanged_definitions': 33}, sort_keys=True))


if __name__ == '__main__':
    main()
