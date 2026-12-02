"""Read existing registered-v2 bytes only. No native or numerical model invocation."""
import copy
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import resource
import struct
import sys
import time
import zipfile


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return struct.pack('<d', a) == struct.pack('<d', b)
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b


def head(model):
    n = model['network']
    assert len(n['w2']) == len(n['b2']) == 4
    assert all(len(row) == 48 for row in n['w2'])
    values = [v for row, bias in zip(n['w2'], n['b2']) for v in row + [bias]]
    return values, b''.join(struct.pack('<d', v) for v in values)


def main(base):
    start = time.monotonic()
    base = Path(base)
    out = base / 'independent_readback_once_v1'
    out.mkdir(mode=0o700)
    root = base / 'actual_original_once_v1'
    prepared = base / 'prepared_original_once_v1'
    work = dict(files_read=0, bytes_read=0, gzip_models_decoded=0,
                new_model_calls=0, new_dp_calls=0, new_solver_calls=0)
    report = dict(schema='hepta.registered-v2-independent-readback.v1', status='READING',
                  source_commit='4b5dc4f06b8d7f5eb41d1c294f45f6ab1a67115f',
                  readback_source=pin(Path(__file__).read_bytes()), work=work)
    all_pins = {}

    def read(path, label, cap=33554432):
        assert path.is_file() and not path.is_symlink(), label
        assert path.stat().st_size <= cap, label
        raw = path.read_bytes()
        work['files_read'] += 1
        work['bytes_read'] += len(raw)
        all_pins[label] = pin(raw)
        return raw

    try:
        proto_raw = read(prepared / 'source/PROTOCOL.json', 'source/PROTOCOL.json')
        assert pin(proto_raw)['sha256'] == '1cc13f2774a717c30bdd6d510f77e79d889a51339e564fcc788beccffa711f8c'
        protocol = json.loads(proto_raw)
        for name, expected in protocol['operational_sources'].items():
            assert pin(read(prepared / 'source' / name, 'source/' + name)) == expected
        external = json.loads(read(base / 'actual_external_once_v1/EXTERNAL_WAIT.json', 'external/EXTERNAL_WAIT.json'))
        final = json.loads(read(root / 'FIXED_B_OWNER_FINAL.json', 'owner/FIXED_B_OWNER_FINAL.json'))
        process = json.loads(read(root / 'PROCESS_RESULT.json', 'owner/PROCESS_RESULT.json'))
        assert external['exit_code'] == 0 and external['reaped'] and external['original_study_attempts'] == 1
        assert external['error'] is None and not external['cleanup_claim_from_waiter']
        assert process == final['original_process_result']
        assert process['child_exit_code'] == 0 and process['terminal'] == 'SUCCEEDED'
        assert all(process[k] is True for k in ['child_reaped', 'cleanup_certain', 'process_group_terminated', 'scientific_cost_complete'])
        assert final['owned_chain_qualified'] and final['original_checkpoint_trial_qualified']
        assert not final['quality_verified'] and not final['production_promotion']
        archive = read(root / 'TRIAL_RESULTS.zip', 'owner/TRIAL_RESULTS.zip')
        assert pin(archive) == dict(bytes=774209, sha256='3e46977efec740fb192c74e8c094b601e7445cc274dc5aa9ed76f29f11a16ab8')
        with zipfile.ZipFile(root / 'TRIAL_RESULTS.zip') as z:
            names = z.namelist()
            assert len(names) == len(set(names)) == 65
            assert all(not PurePosixPath(n).is_absolute() and '..' not in PurePosixPath(n).parts for n in names)
            manifest = json.loads(z.read('ARTIFACT_MEMBERS.json'))
            assert set(names) == set(manifest['members']) | {'ARTIFACT_MEMBERS.json'}
            blobs = {}
            for n in names:
                raw = z.read(n)  # full zlib decompression and CRC check
                blobs[n] = raw
                all_pins['archive/' + n] = pin(raw)
                if n != 'ARTIFACT_MEMBERS.json':
                    assert pin(raw) == manifest['members'][n], n
                    assert raw == read(root / n, 'owner/' + n), n
            elf = manifest['excluded_native_elf']
            assert pin(read(root / elf['path'], 'excluded_root_executable')) == {k:elf[k] for k in ['bytes', 'sha256']}
        result = json.loads(blobs['attempt/RESULT.json'])
        completed = json.loads(blobs['attempt/COMPLETED.json'])
        recovered = json.loads(blobs['attempt/RECOVERED.json'])
        assert final['actual_result'] == pin(blobs['attempt/RESULT.json'])
        assert result['all_pass'] and result['phase'] == 'FINISHED'
        assert len(result['gates']) == 31 and all(v is True for v in result['gates'].values())
        assert result['actual_roundtrip_submissions'] == 1
        assert result['protocol_sha256'] == pin(proto_raw)['sha256']
        assert result['runtime_sha256'] == elf['sha256']
        assert result['native_execution'] == completed['native_execution'] == recovered['native_execution']
        for role, expected in result['admitted_v2_prerequisites']['pins'].items():
            assert pin(blobs['attempt/PREREQUISITES/' + role + '.json']) == expected
        c_name = next(n for n in names if n.endswith('/renewal-fixed-b-certificate.json'))
        e_name = next(n for n in names if n.endswith('/renewal-fixed-b-execution.json'))
        cert, execution = json.loads(blobs[c_name]), json.loads(blobs[e_name])
        assert pin(blobs[c_name])['sha256'] == result['native_execution']['certificate_sha256']
        assert pin(blobs[e_name])['sha256'] == result['native_execution']['execution_record_sha256']
        assert cert['graph'] == json.loads(blobs['attempt/PREREQUISITES/graph_identity.json'])
        assert cert['numeric_profile'] == result['native_execution']['numeric_profile']
        assert execution['work']['counts'] == result['native_execution']['work_counts']
        assert execution['attainment'] == cert['attainment'] == result['native_execution']['attainment']
        original = read(prepared / 'inputs/models/fit_53.json.gz', 'original/parent.model.json.gz')
        trial = completed['trial']
        retained = {}
        for kind in ['candidate', 'restoration']:
            r = trial[kind]
            name = str(Path(r['artifact_path']).relative_to(root))
            assert name in blobs and pin(blobs[name]) == dict(bytes=r['complete_bytes'], sha256=r['sha256'])
            retained[kind] = blobs[name]
        assert retained['restoration'] == original
        models = [json.loads(gzip.decompress(x)) for x in [original, retained['candidate']]]
        work['gzip_models_decoded'] = 2
        h0, words0 = head(models[0])
        h1, words1 = head(models[1])
        assert pin(words0)['sha256'] == result['source_identity']['original_head196_f64_le_sha256']
        assert pin(words1)['sha256'] == result['candidate_summary']['candidate_head196_f64_le_sha256']
        assert words0[147*8:] == words1[147*8:]
        assert pin(words1[:147*8])['sha256'] == result['candidate_summary']['candidate_q147_f64_le_sha256']
        changed = sum(words0[i:i+8] != words1[i:i+8] for i in range(0,147*8,8))
        assert changed == result['candidate_summary']['changed_q147_words'] == 147
        projected = [copy.deepcopy(m) for m in models]
        for m in projected:
            del m['network']['w2']
            del m['network']['b2']
        assert same(projected[0], projected[1])
        radius_lhs = 4 * sum((Fraction(y)-Fraction(x))**2 for x,y in zip(h0[:147],h1[:147]))
        radius_rhs = sum(Fraction(x)**2 for x in h0[:147])
        assert radius_lhs <= radius_rhs
        work['independent_exact_radius_words'] = 147
        assert trial['status'] == 'RESTORED' and trial['restoration_verified'] and trial['errors'] == []
        assert completed['numeric_profile'] == recovered['numeric_profile']
        def replies(n):
            return {x['id']:x['result'] for x in map(json.loads,blobs[n].decode().splitlines())}
        first = replies('attempt/client-one/mcp.stdout.jsonl')
        second = replies('attempt/client-two/mcp.stdout.jsonl')
        def body(reply):
            assert len(reply['content']) == 1 and reply['content'][0]['type'] == 'text'
            return reply['content'][0]['text']
        assert first[16] == first[17] and not first[16]['isError']
        assert json.loads(body(first[16])) == recovered
        assert second[18]['isError'] and body(second[18]) == 'Renewal native attempt unavailable or not authorized'
        assert not (root/'attempt/workspace/source.safetensors').exists()
        assert not (root/'attempt/state/rea-model-sessions-v1').exists()
        assert all(x['owner_reaped'] and x['exit_code'] == 0 and x['reader_threads_joined'] for x in result['mcp_shutdowns'])
        original_pins = {
            'ORIGINAL_PROTOCOL.json': (412929,'adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10'),
            'models/fit_53.json.gz': (172562,'b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24'),
            'graphs/fit_53/world_48.json.gz': (11560,'34a32e555b406c9125bd274a969af280a4039744b86a177687c078bb909665a4')}
        for n,(size,sha) in original_pins.items():
            assert pin(read(prepared/'inputs'/n,'original/'+n)) == dict(bytes=size,sha256=sha)
        report.update(status='PASS', archive=pin(archive), archive_members=65,
            manifest_bound_members=64, result=pin(blobs['attempt/RESULT.json']), gates_passed=31,
            source_files_verified=12, prior_files_verified=11, entire_members_crc_size_sha_and_disk_equal=True,
            original_inverse_gzip_byte_equal=True, nonhead_scalar_words_equal=True,
            protected_b49_words_equal=True, changed_q147_words=changed,
            independent_exact_represented_ball=True, original_graph_identity_and_numeric_source_equal=True,
            full_certificate_and_execution_record_equal=True, both_completed_replies_byte_equal=True,
            same_owner_recovery_after_source_deletion=True, foreign_owner_denial=True,
            cold_crash_exercised=False, cross_owner_recovery_granted=False,
            original_native_v1_five_parent_gate='0/5_UNCHANGED', production_promotion=False,
            scientific_quality_remeasured=False, whole_owner_external_cpu_seconds=external['waited_cpu_seconds'],
            whole_owner_external_wall_seconds=external['wall_seconds'],
            numeric_initial_values_scope='Existing represented-graph certificate only; no new DP.',
            initial_values={k:result['candidate_summary'][k] for k in ['native_parent_value','native_attained_value','native_certified_initial_gain']})
    except BaseException as error:
        report.update(status='FAILED_READBACK', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        all_raw=(json.dumps(all_pins,sort_keys=True,indent=2)+'\n').encode()
        (out/'MEMBERS.private.json').write_bytes(all_raw)
        report['members_manifest']=pin(all_raw)
        report['observer_self_cpu_cumulative_seconds']=resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime
        report['observer_wall_seconds_after_imports']=time.monotonic()-start
        raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
        (out/'READBACK.json').write_bytes(raw)
        print(json.dumps({'status':report['status'],'readback':pin(raw),'cost':report['observer_self_cpu_cumulative_seconds']},sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1])
