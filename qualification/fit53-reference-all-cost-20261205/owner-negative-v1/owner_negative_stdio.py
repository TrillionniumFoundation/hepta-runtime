"""One frozen all64 negative candidate through the real all-C native owner.

There is one first request and one identical-request completion revalidation.
The native task publishes and inverses its isolated artifact; this harness never
sends a patch/restore RPC or adopts a model.
"""
from pathlib import Path
import gzip
import json
import os
import shutil
import sys
import time
import traceback

from mcp_transport import Client
from owned_cleanup import cleanup_owned
from owner_checks import (CANDIDATE_SHA, OWNER_SHA, PACKET_SHA, PROFILE, TRAINED_SHA,
                          encoded, implementation, journal_readback, overlay,
                          owner_files, pinned, sha, words)

TOOL = 'weight_policy_semantic_roundtrip'


def main():
    os.umask(0o077)
    assert len(sys.argv) == 3
    task = Path(sys.argv[1])
    plan_raw = pinned(task / 'STDIO_PLAN.json', sys.argv[2], 128*1024)
    plan = json.loads(plan_raw)
    output = task / 'output'
    output.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    transcript, client, raw_inputs = [], None, {}
    report = {'schema': 'hepta.fit53-all-cost-negative-owner.v1', 'status': 'RUNNING',
              'plan_sha256': sha(plan_raw), 'checks': [], 'roundtrips': {},
              'new_worlds_drawn': 0, 'model_refits': 0, 'separate_patch_restore_rpcs': 0,
              'production_eligible': False, 'incumbent_adoption': False,
              'active_model_modified': False, 'general_production_ndu_claimed': False,
              'negative_candidate': CANDIDATE_SHA, 'scope': 'fixed all64 TRAIN reference law'}

    def check(name, value):
        report['checks'].append({'name': name, 'passed': bool(value)})
        assert value, name

    def final_identity():
        assert pinned(task / 'STDIO_PLAN.json', sha(plan_raw), 128*1024) == plan_raw
        for name, pin in plan['execution_sources'].items():
            pinned(task / name, pin['sha256'], pin['bytes'])
        for name, pin in plan['inputs'].items():
            pinned(task / 'inputs' / name, pin['sha256'], pin['bytes'])
        pinned(Path(plan['binary_path']), plan['binary_sha256'], plan['binary_bytes'])
        manifest = json.loads(pinned(Path(plan['source_manifest_path']),
            plan['source_manifest_sha256'], 512*1024))
        assert len(manifest) == 759
        for name, pin in manifest.items():
            pinned(Path(plan['source_root']) / name, pin['sha256'], pin['bytes'])
        assert implementation(Path(plan['source_root'])) == OWNER_SHA == plan['implementation_sha256']
        pinned(Path(plan['build_result_path']), plan['build_result_sha256'], 1024**2)

    try:
        final_identity()
        build = json.loads(Path(plan['build_result_path']).read_bytes())
        check('actual_full_cli_build_pass', build['status'] == 'PASS'
              and build['final_identity_errors'] == [] and build['source_file_count'] == 759
              and build['binary']['sha256'] == plan['binary_sha256'])
        raw_inputs = {name: pinned(task / 'inputs' / name, pin['sha256'], pin['bytes'])
                      for name, pin in plan['inputs'].items()}
        prior = json.loads(raw_inputs['all64.request.json'])
        expected = json.loads(raw_inputs['all64.response.json'])['quality']
        base, candidate, packet = (prior['original_json'].encode(), prior['candidate_json'].encode(),
                                   prior['environment_reference_json'].encode())
        check('sole_frozen_checkpoint_and_reference', (sha(base), sha(candidate), sha(packet))
              == (TRAINED_SHA, CANDIDATE_SHA, PACKET_SHA))
        worlds = prior['worlds']
        check('complete_frozen64_worlds', len(worlds) == 64 and len({x['expected_public_sha256'] for x in worlds}) == 64)
        for world in worlds:
            check('public_' + world['expected_public_sha256'], sha(world['public_json'].encode()) == world['expected_public_sha256'])
        check('reader_negative_fixed', expected['accepted'] is False
              and expected['worlds_checked'] == 64 and expected['comparison_knots_checked'] == 70908
              and expected['evaluation_queries_checked'] == 104513
              and sum(w['all_comparison_knots']['strict_negative'] for w in expected['worlds']) == 229)
        fixture, state = output / 'fixtures', output / 'state'
        fixture.mkdir(mode=0o700); state.mkdir(mode=0o700)
        source = fixture / 'true-trained.safetensors'
        original = overlay(base)
        source.write_bytes(original)
        wrong_source = fixture / 'wrong-baseline-word.safetensors'
        wrong = bytearray(original); wrong[-34592] ^= 1; wrong = bytes(wrong)
        wrong_source.write_bytes(wrong)
        check('frozen_overlay', {'bytes': len(original), 'sha256': sha(original)} == plan['source_overlay'])
        config = output / 'runtime.json'
        config.write_bytes(encoded({'state_dir': str(state), 'controller_workspace_roots': [str(fixture)],
            'hosts': {'disabled_fixture': {'ssh_target': 'never-connect.invalid', 'platform': 'linux',
                'remote_state_dir': str(output / 'never-launch'), 'allow_execute': False, 'allow_pty': False,
                'allow_write': False, 'allow_job_network': False, 'allow_detached_fallback': False}},
            'weight_workers': {}}))
        check('bounded_environment', plan['runtime_env'] == {'RUST_MIN_STACK': '16777216', 'TOKIO_WORKER_THREADS': '2'})
        os.environ.update(plan['runtime_env'])
        client = Client(Path(plan['binary_path']), config, fixture, output, 1, transcript, tool_timeout_seconds=420)
        listing = client.rpc('tools/list', {})['result']
        registered = {t['name']: t for t in listing['tools']}
        check('actual_registration', TOOL in registered and PROFILE in json.dumps(registered[TOOL])
              and 'environment_reference' in registered[TOOL]['inputSchema']['properties'])
        (output / 'TOOL_SCHEMA.json').write_bytes(encoded(registered[TOOL]))
        args = {'operation': 'roundtrip', 'profile': PROFILE, 'expected_implementation_sha256': OWNER_SHA,
                'environment_reference': {'packet_json': packet.decode(), 'expected_packet_sha256': PACKET_SHA},
                'path': str(source), 'expected_sha256': sha(original), 'checkpoint_json': base.decode(),
                'expected_checkpoint_sha256': TRAINED_SHA, 'candidate_checkpoint_json': candidate.decode(),
                'expected_candidate_checkpoint_sha256': CANDIDATE_SHA, 'worlds': worlds,
                'maximum_update_l2_norm': 128.0, 'declared_edit_cost': 0.0, 'minimum_net_gain': 0.0}
        request_raw = encoded(args)
        check('caller_request_frozen', len(request_raw) <= 3*1024**2
              and sha(request_raw) == plan['caller_request_sha256'])
        (output / 'CALLER_REQUEST.json').write_bytes(request_raw)
        previous = None
        for label in ('negative_all64', 'same_request_replay'):
            check(label + '_compensation_window', time.monotonic() - started <= 120)
            check(label + '_disk_reserve', shutil.disk_usage(output).free >= 64*1024**2)
            result = client.call(TOOL, args)
            (output / (label + '.response.json')).write_bytes(encoded(result))
            check(label + '_profile_identity', result['profile'] == PROFILE and result['implementation_sha256'] == OWNER_SHA)
            check(label + '_quality_exact_reader', encoded(result['quality']) == encoded(expected))
            check(label + '_rejected_and_restored', result['accepted'] is False
                  and result['outcome'] == 'rejected_and_restored'
                  and result['restored_original_bytes'] is True and result['current_durable_completion'] is True)
            check(label + '_proof_and_owner_no_error', all(result[k] is None for k in
                  ('quality_error', 'candidate_record_error', 'candidate_revalidation_error',
                   'source_revalidation_error', 'restoration_error')))
            check(label + '_source_unchanged', pinned(source, sha(original), len(original)) == original)
            for kind, wanted in [('candidate', original[:-34592] + words(candidate)), ('restoration', original)]:
                path = Path(result[kind]['artifact_path'])
                check(label + '_' + kind + '_confined', path.is_relative_to(state) and path.resolve() == path)
                check(label + '_' + kind + '_entire_bytes', pinned(path, sha(wanted), len(wanted)) == wanted)
            check(label + '_no_adoption', result['production_eligible'] is False
                  and result['incumbent_adoption'] is False and result['active_model_modified'] is False)
            check(label + '_native_compensation_budget', result['caller_cancellation_releases_owner'] is False
                  and result['proof_cooperative_seconds'] == 30 and result['owner_readback_cooperative_seconds'] == 360)
            journal = journal_readback(result, state, args, output, label, check)
            if previous is None:
                check(label + '_first_evaluation', result['completed_request_revalidated'] is False)
            else:
                check(label + '_complete_revalidation', result['completed_request_revalidated'] is True)
                check(label + '_unchanged_durable_semantics', all(result[k] == previous[k] for k in
                      ('journal_id', 'intent_sha256', 'completion_sha256', 'semantic_sha256', 'first_failure_sha256')))
            report['roundtrips'][label] = {'receipt_sha256': sha(encoded(result)), 'accepted': result['accepted'],
                'restored_original_bytes': result['restored_original_bytes'], 'journal': journal,
                'quality': result['quality'], 'request_sha256_native_canonical': result['request_sha256'],
                'request_sha256_caller_json': sha(request_raw)}
            previous = result
        before = owner_files(state)
        controls = [('wrong_reference_self_rebound', dict(args, environment_reference={
            'packet_json': packet.decode() + ' ', 'expected_packet_sha256': sha(packet + b' ')})),
            ('wrong_full_baseline_word', dict(args, path=str(wrong_source), expected_sha256=sha(wrong))),
            ('wrong_implementation_identity', dict(args, expected_implementation_sha256='0'*64))]
        for label, bad in controls:
            check(label + '_window', time.monotonic() - started <= 120)
            refusal = client.call(TOOL, bad, expect_error=True)
            (output / (label + '.json')).write_bytes(encoded(refusal))
            check(label + '_no_two_owner_store_change', owner_files(state) == before)
        check('no_separate_patch_or_restore_calls', all(item.get('request', {}).get('params', {}).get('name')
              not in ('weight_artifact_patch', 'weight_artifact_restore') for item in transcript))
        client.close()
        check('normal_owned_cli_eof', client.process.returncode == 0)
        final_identity()
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        if client is not None:
            report['cleanup'] = cleanup_owned(client)
        final = {'verified': False, 'artifact_compensation_claimed': False}
        try:
            final_identity(); final['verified'] = True
        except BaseException as error:
            final['error'] = repr(error)
            if report['status'] == 'PASS':
                report.update(status='FAIL', error='final identity: ' + repr(error), traceback=traceback.format_exc())
        report['final_source_input_binary_readback'] = final
        raw = encoded(transcript)
        (output / 'RPC_TRANSCRIPT.json.gz').write_bytes(gzip.compress(raw, mtime=0))
        report['rpc_count'] = sum('request' in item for item in transcript)
        report['transcript_sha256'] = sha(raw)
        report['wall_seconds'] = time.monotonic() - started
        (output / 'RESULT.json').write_bytes(encoded(report))
        print(json.dumps({k: report.get(k) for k in ('status', 'error', 'rpc_count', 'wall_seconds')}))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
