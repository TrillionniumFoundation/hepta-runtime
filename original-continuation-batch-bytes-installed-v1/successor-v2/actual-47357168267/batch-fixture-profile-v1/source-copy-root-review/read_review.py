#!/usr/bin/env python3
"""Independently read exact source-copy candidates and existing physical records.

This reader never executes a product, fixture, native process, or original suite.
"""
import ast
import hashlib
import json
from pathlib import Path
import time

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'runtime-batch-source-fixture-copy-v1'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(path, expected=None):
    raw = path.read_bytes()
    actual = pin(raw)
    if expected is not None:
        assert actual == {k: expected[k] for k in actual}, str(path)
    return raw


def main():
    started = time.monotonic_ns()
    index_raw = read(SOURCE / 'file-index.json')
    index = json.loads(index_raw)
    assert len({r['path'] for r in index}) == len(index)
    originals = {row['path']: read(SOURCE / row['path'], row) for row in index}
    successor = json.loads(originals['exact-successor.json'])
    assert successor['original_guard_changed'] is False
    assert successor['native_rust_or_original_gate_executed'] is False
    inverse_rows = []
    for row in successor['rows']:
        before = originals['before/' + row['path']]
        after = originals['after/' + row['path']]
        assert pin(before) == row['before'] and pin(after) == row['after']
        forward = before.decode()
        for edit in row['edits']:
            assert forward.count(edit['before']) == 1
            forward = forward.replace(edit['before'], edit['after'], 1)
        assert forward.encode() == after
        inverse = after.decode()
        for edit in reversed(row['edits']):
            assert inverse.count(edit['after']) == 1
            inverse = inverse.replace(edit['after'], edit['before'], 1)
        assert inverse.encode() == before
        old_tree, new_tree = ast.parse(before), ast.parse(after)
        old_defs = {n.name: n for n in old_tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        new_defs = {n.name: n for n in new_tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        assert old_defs.keys() == new_defs.keys()
        for name in old_defs.keys() - {'snapshot'}:
            assert ast.dump(old_defs[name]) == ast.dump(new_defs[name]), name
        assert ast.get_source_segment(before.decode(), old_defs['EvidenceTests']) == ast.get_source_segment(after.decode(), new_defs['EvidenceTests'])
        worker = lambda tree: next(n.value.value for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'WORKER' for t in n.targets))
        assert worker(old_tree) == worker(new_tree)
        snapshot = ast.get_source_segment(after.decode(), new_defs['snapshot'])
        assert "if namespace=='source':shutil.copyfile(old,new)" in snapshot
        assert 'else:os.link(old,new)' in snapshot
        inverse_rows.append({'path': row['path'], 'before': pin(before), 'after': pin(after),
                             'exact_whole_forward_and_inverse': True,
                             'all_other_definitions_unchanged': sorted(old_defs.keys() - {'snapshot'}),
                             'whole_original_worker_and_tests_unchanged': True})
    prefix = 'actual-physical-controls-v1/'
    before_raw, after_raw = originals[prefix+'inputs-before.json'], originals[prefix+'inputs-after.json']
    assert before_raw == after_raw
    physical_sources = json.loads(before_raw)
    assert len(physical_sources) == 12
    for name, expected in physical_sources.items():
        read(Path(name), expected)
        assert len(expected['stat']) == 9
    report = json.loads(originals[prefix+'report.json'])
    assert report['status'] == 'PASS' and report['source_files'] == 12
    assert report['native_or_rust_executed'] is False and report['original_full_suites_executed'] is False
    assert pin(before_raw) == report['inputs_before'] == report['inputs_after']
    runs = []
    for label, expected_rc, count, errors in [('baseline',1,2,2), ('candidate',0,2,0), ('boundaries',0,5,0)]:
        owner = json.loads(originals[prefix+label+'.owner.json'])
        assert owner in report['runs']
        assert owner['exit_code'] == expected_rc == owner['expected_exit_code']
        assert owner['timeout_seconds'] == 60 and owner['cleanup_seconds'] == 3
        assert owner['elapsed_ns'] < 60_000_000_000 and owner['timed_out'] is False
        assert owner['reaped'] and owner['ECHILD'] and owner['process_group_absent']
        ident = owner['owner']
        assert ident['pid'] == ident['process_group'] == ident['session']
        assert int(ident['raw_stat'].rsplit(')',1)[1].split()[19]) == ident['starttime_ticks']
        for stream in ('stdout', 'stderr'):
            assert pin(originals[prefix+label+'.'+stream]) == owner[stream]
        observation_raw = originals[prefix+label+'.observations.json']
        assert pin(observation_raw) == owner['observation_pin']
        observed = json.loads(observation_raw)
        assert (observed['tests'], observed['errors'], observed['failures'], observed['skipped']) == (count,errors,0,0)
        assert observed['native_rust_original_recipe_executed'] is False
        assert observed['historical_job_eight_field_difference_inferred'] is False
        assert observed['full_profile_verify_claimed'] is False
        stderr = originals[prefix+label+'.stderr'].decode()
        assert 'Ran %d tests in ' % count in stderr
        assert ('FAILED (errors=2)' if errors else '\nOK\n') in stderr
        for case in observed['observations']:
            assert case['complete_source_bytes_and_modes_equal'] is True
            fields = case['fields']
            assert len(fields) == 8
            calculated = {name: [f for f,a,b in zip(fields, case['before'][name], case['after'][name]) if a != b]
                          for name in case['before'] if case['before'][name] != case['after'][name]}
            assert calculated == case['actual_changed_fields']
            if label == 'baseline':
                assert len(calculated) == 4 and all(v == ['st_ctime_ns'] for v in calculated.values())
                assert case['guard_status'] == 'REJECT'
            else:
                assert calculated == {} and case['guard_status'] == 'PASS'
        runs.append({'label': label, 'actual_exit_code': expected_rc, 'tests': count, 'errors': errors,
                     'elapsed_ns': owner['elapsed_ns'], 'owner': ident, 'streams_and_observations_complete': True})
    result = {'schema': 'hepta.runtime.batch-source-copy.root-review.v1',
              'status': 'GO_EXACT_SOURCE_FIX_AND_ORIGINAL_VALIDATION',
              'data_only_reader': True, 'product_or_fixture_execution': False,
              'elapsed_ns': time.monotonic_ns()-started,
              'full_original_files_read': len(originals), 'index': pin(index_raw),
              'files': {name: pin(raw) for name,raw in originals.items()},
              'exact_successors': inverse_rows, 'actual_source_files': 12,
              'source_nine_field_before_after_equal': True, 'actual_existing_runs': runs,
              'original_native_batch_gate_passed': False,
              'historical_failed_job_eight_field_cause_proven': False,
              'interpretation': 'The actual private fixture shows source hardlink lifecycle changes ctime and the unchanged original source guard refuses it. Source-only copy preserves original source identity. Historical failure retained no before/after tuple; its precise changed field is not inferred.'}
    encoded = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    with (HERE/'review.json').open('xb') as stream:
        stream.write(encoded)
    print(json.dumps({'report': pin(encoded), 'reader': pin(Path(__file__).read_bytes()),
                      'files': len(originals), 'elapsed_ns': result['elapsed_ns'], 'status': result['status']}))


if __name__ == '__main__':
    main()
