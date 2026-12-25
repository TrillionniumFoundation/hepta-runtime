# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Audit retained evidence only. No Runtime, Torch, VM or model import/execution."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import time


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main(source, capture, output):
    cpu, wall = time.process_time(), time.monotonic()
    source, capture, output = map(Path, (source, capture, output))
    assert not output.exists()
    manifest = json.loads((capture / 'CAPTURE_MANIFEST.json').read_bytes())
    for name, expected in manifest['files'].items():
        path = capture / name
        assert not path.is_symlink() and identity(path.read_bytes()) == expected
    run = capture / 'run'
    result_raw = (run / 'RESULT.json').read_bytes()
    assert identity(result_raw) == {'bytes': 14164, 'sha256':
        'c0845c7d1759e81fde1620760a6143c34a197fed71643a3bf89503265ddc478d'}
    result = json.loads(result_raw)
    assert result['completed'] is True and result['active_operation'] is None
    assert len(result['checks']) == 44 and all(x['passed'] is True for x in result['checks'])
    assert len({x['name'] for x in result['checks']}) == 44
    for item in result['artifacts']:
        assert identity((run / item['file']).read_bytes()) == {k:item[k] for k in ('bytes','sha256')}
    assert len(result['artifacts']) == 26
    freeze_raw = (source / 'SOURCE_FREEZE.json').read_bytes()
    assert identity(freeze_raw) == result['source_freeze']
    assert freeze_raw == (capture / 'SOURCE_FREEZE.json').read_bytes()
    freeze = json.loads(freeze_raw)
    inputs = {}
    for name in ('current', 'original_cap', 'research_cap'):
        path = 'inputs/' + name + '.private.safetensors'
        raw = (source / path).read_bytes()
        assert identity(raw) == freeze['files'][path]
        inputs[name] = raw
    dbpath = run / 'original_service/state.sqlite3'
    db = sqlite3.connect(dbpath.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    db.row_factory = sqlite3.Row
    def retained(ref):
        row = db.execute('SELECT * FROM artifacts WHERE id=?', (ref['id'],)).fetchone()
        assert row is not None and row['sha256'] == ref['sha256'] and row['uri'] == ref['uri']
        # AgentStore content_key binds kind/metadata; physical bytes use sha256.
        path = run / 'original_service/artifacts' / row['sha256']
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == ref['sha256']
        return raw
    artifact_rows = list(db.execute('SELECT * FROM artifacts'))
    for row in artifact_rows:
        retained(dict(row))
    observations = []
    total_owned = 0
    for label in ('original_cap', 'research_cap'):
        op = json.loads((run / (label + '_GENERATION_OPERATION.private.json')).read_bytes())
        assert op['phase'] == 'rejected' and op['body']['quality']['accepted'] is False
        assert op['body']['quality']['new_quality_evaluations'] == 0
        assert op['body']['quality']['production_authority'] is False
        assert op['body']['load_calls_bounds'] == [1, 1]
        load = op['body']['load_receipt']
        assert load['active_full_parameters_unchanged'] is True
        assert load['all_six_targets_disjoint_from_current'] is True
        assert retained(op['body']['native_transform']['native_snapshot']) == inputs[label]
        assert retained(op['body']['quality']['evidence_artifact']) == (source / 'inputs/QUALITY_RESULT.private.json').read_bytes()
        owner = json.loads((run / (label + '_OWNER_OBSERVATION.private.json')).read_bytes())
        assert owner['closed'] is True and owner['state'] == 'closed'
        assert owner['pending_invocations'] == [] and owner['completed_invocations'] == 3
        assert len(owner['leases']) == 3
        for lease in owner['leases']:
            assert lease['state'] == 'released' and lease['release_result']['released'] is True
        calls = list(db.execute('SELECT * FROM hia_owned_lease_calls_v1 WHERE owner=? ORDER BY request_id', (owner['owner'],)))
        assert len(calls) == 3
        details = []
        for call in calls:
            assert call['state'] == 'complete'
            response = json.loads(call['result'])
            operation = call['acquire_request_id'].rsplit('/', 1)[1]
            assert operation in ('forward', 'inverse', 'stale_forward')
            expected = inputs['current'] if operation == 'inverse' else inputs[label]
            assert response['termination_confirmed'] is True and response['status'] == 'returned'
            assert response['values'] == ([13] if operation == 'stale_forward' else [0])
            buffers = response['buffers']; assert len(buffers) == 2
            for b in buffers:
                raw = retained(b['artifact'])
                assert len(raw) == b['byte_length'] and hashlib.sha256(raw).hexdigest() == b['sha256']
            payload = retained(buffers[1]['artifact'])
            assert len(payload) == 9516 and expected[:472] + payload == expected
            details.append({'operation':operation,'return':response['values'][0],
                            'complete_snapshot':identity(expected),'payload':identity(payload)})
            total_owned += 1
        observations.append({'candidate':label,'quality_accepted':False,'fresh_loaded':True,
                             'native_calls':details,'released_leases':3})
    assert total_owned == 6
    assert db.execute('SELECT COUNT(*) FROM leases WHERE active!=0').fetchone()[0] == 0
    assert db.execute('SELECT COUNT(*) FROM hia_owned_leases_v1').fetchone()[0] == 6
    assert db.execute("SELECT COUNT(*) FROM hia_owned_lease_calls_v1 WHERE state!='complete'").fetchone()[0] == 0
    assert db.execute('SELECT COUNT(*) FROM wsp_pocket_six_f32_versions WHERE generation!=0').fetchone()[0] == 0
    db.close()
    measurements = json.loads((run / 'FORMAL_MEASUREMENTS.private.json').read_bytes())
    assert measurements['planned_workload_complete'] is True and measurements['planned_cases'] == 3
    assert measurements['universal_equivalence_or_native_refinement_proved'] is False
    assert measurements['baseline_artifact'] == measurements['candidate_artifact']
    native_count = vm_count = total_ns = 0
    step_vectors = {}
    for side in ('baseline', 'candidate'):
        nr = measurements['native_runs'][side]['normal']
        vr = measurements['reference_runs'][side]
        for r in (nr, vr):
            assert r['started'] is True and r['termination_confirmed'] is True and r['returncode'] == 0
            assert r['report']['complete'] is True and r['report']['completed_cases'] == 3
        assert nr['report']['warmup'] == 0 and nr['report']['repetitions'] == 1
        native_count += nr['report']['measured_calls']; vm_count += vr['report']['completed_cases']
        total_ns += int(nr['report']['total_native_ns'])
        step_vectors[side] = [v['ledger']['steps'] for v in vr['report']['observations']]
        for index, (n, v) in enumerate(zip(nr['report']['observations'], vr['report']['observations'])):
            assert n['status'] == v['status'] == 'returned' and n['mismatch'] is False
            assert n['values'] == v['values'] == ([13] if index == 2 else [0])
            assert n['buffers'] == v['buffers']
            for buf in n['buffers']:
                assert buf['byte_length'] in (9228, 9516)
    assert native_count == vm_count == 6
    assert result['native_function_calls'] == 12 and result['owned_native_calls_completed'] == 6
    assert result['formal_native_calls_bound'] == result['formal_VM_calls_bound'] == [6, 6]
    assert result['remaining_active_leases'] == 0 and result['all_six_real_code_leases_released'] is True
    for field in ('model_forward_attempts','gradient_attempts','model_publications','production_mutations','new_scientific_randomness'):
        assert result[field] == 0
    assert result['original_current_unchanged'] is True
    assert result['real_positive_quality_path_qualified'] is False
    assert result['postpublication_model_recovery_qualified'] is False
    assert sum(x['Core_assembly_returns'] for x in result['host_guard_costs']) == 58
    report = {'schema':'wsp.f32.completed-evidence-audit.v1','completed':True,
        'source_result':identity(result_raw),'source_freeze':identity(freeze_raw),
        'capture_manifest':identity((capture/'CAPTURE_MANIFEST.json').read_bytes()),
        'capture_payload_members_verified':len(manifest['files']),
        'result_artifacts_verified':26,'retained_artifacts_verified':len(artifact_rows),
        'qualification_checks_verified':44,'owned_complete_byte_results':observations,
        'formal_native_calls_verified':native_count,'formal_VM_calls_verified':vm_count,
        'formal_native_FFI_timed_ns':total_ns,'formal_VM_steps':step_vectors,
        'active_leases':0,'published_nonzero_model_generations':0,
        'new_native_VM_Torch_model_calls':[0,0,0,0],
        'database_access':'read-only immutable forensic copy; no execution authority',
        'limits':['finite workload only','trusted source and original receipts','no new scientific quality','no production or installed MCP qualification'],
        'audit_cost':{'host_CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-wall}}
    with output.open('x') as f:
        json.dump(report, f, sort_keys=True, indent=2); f.write('\n')
    print(json.dumps({k:report[k] for k in ('completed','capture_payload_members_verified','retained_artifacts_verified','qualification_checks_verified','formal_native_calls_verified','formal_VM_calls_verified','audit_cost')}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('source'); p.add_argument('capture'); p.add_argument('output')
    a = p.parse_args(); main(a.source,a.capture,a.output)
