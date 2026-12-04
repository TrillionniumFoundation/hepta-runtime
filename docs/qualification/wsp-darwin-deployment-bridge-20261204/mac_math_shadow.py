#!/usr/bin/env python3
"""Actual Mac stdio qualification with the parser resource gate preserved.

The original full shadow failed before native artifact publication because a
768 MiB RLIMIT_AS cannot be established. This followup executes the five pure
math tools, then verifies that parser-dependent requests still refuse before
publishing candidates. It does not qualify a usable Mac editing loop.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import time

EXPECTED_HELPER = 'd59a87a02afe1fe74ce3b7a896d5a1a5a9383917de3a0cf8e2119dd617b448cc'
EXPECTED_BINARY = 'f30503b5f21a2bd4cf3518e6f8376271731b8ffe896b2ab65b3ca7081ea5e156'
EXPECTED_MANIFEST = 'f6efc1d687e942cb5ffed3643361cd3d266c6b4e913304013a238f2d6f88e62c'
MATH_TOOLS = {'weight_linear_ridge_plan', 'weight_bellman_plan',
              'weight_continuation_certificate', 'weight_semantic_replay',
              'weight_semantic_certificate'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def cleanup_owned(client):
    """Reap only this retained Popen child; never replace a primary failure."""
    record = {'pid': None, 'eof_exit': False, 'sigterm': False, 'sigkill': False,
              'returncode': None, 'reaped': False, 'errors': []}
    process = getattr(client, 'process', None)
    if process is not None:
        record['pid'] = process.pid
        try:
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            if process.poll() is None:
                try:
                    process.wait(timeout=10)
                    record['eof_exit'] = True
                except subprocess.TimeoutExpired:
                    process.terminate()
                    record['sigterm'] = True
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        record['sigkill'] = True
                        process.wait(timeout=5)
            record['returncode'] = process.returncode
            record['reaped'] = process.poll() is not None
        except Exception as error:
            record['errors'].append(f'{type(error).__name__}: {error}')
        for stream in [process.stdin, process.stdout, process.stderr]:
            if stream is not None:
                try:
                    stream.close()
                except Exception as error:
                    record['errors'].append(f'{type(error).__name__}: {error}')
    for name in ['selector', 'errors']:
        handle = getattr(client, name, None)
        if handle is not None:
            try:
                handle.close()
            except Exception as error:
                record['errors'].append(f'{type(error).__name__}: {error}')
    return record


def run(args):
    os.umask(0o077)
    root = args.root.resolve(strict=True)
    helper = root / 'shadow_mcp.py'
    binary = root / 'bin/hepta-runtime'
    source = root / 'source'
    assert sha(helper.read_bytes()) == EXPECTED_HELPER
    assert sha(binary.read_bytes()) == EXPECTED_BINARY
    manifest_raw = (root / 'SOURCE_MANIFEST.json').read_bytes()
    assert sha(manifest_raw) == EXPECTED_MANIFEST
    expected = json.loads(manifest_raw)['compiler_inputs']

    def verify_source():
        actual = {str(p.relative_to(source)) for p in source.rglob('*') if p.is_file()}
        assert actual == set(expected)
        for path, wanted in expected.items():
            p = source / path
            assert not p.is_symlink() and sha(p.read_bytes()) == wanted, path
        assert sha(binary.read_bytes()) == EXPECTED_BINARY

    verify_source()
    spec = importlib.util.spec_from_file_location('pinned_shadow_helper', helper)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    output = root / args.output_name
    output.mkdir(mode=0o700, exist_ok=False)
    fixtures, state = output / 'fixtures', output / 'state'
    fixtures.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    policy = output / 'runtime.json'
    policy_value = {
        'state_dir': str(state), 'controller_workspace_roots': [str(fixtures)],
        'hosts': {'disabled_fixture': {'ssh_target': 'never-connect.invalid',
            'platform': 'linux', 'remote_state_dir': str(output / 'never-launch'),
            'allow_execute': False, 'allow_pty': False, 'allow_write': False,
            'allow_job_network': False, 'allow_detached_fallback': False}},
        'weight_workers': {},
    }
    policy.write_bytes(base.encoded(policy_value))
    policy.chmod(0o600)
    header = base.encoded({
        'weight': {'dtype': 'F32', 'shape': [1, 2], 'data_offsets': [0, 8]},
        'bias': {'dtype': 'F32', 'shape': [1], 'data_offsets': [8, 12]},
    })
    header += b' ' * (-len(header) % 8)
    original = struct.pack('<Q', len(header)) + header + struct.pack('<3f', 0., 0., 0.)
    model = fixtures / 'synthetic-parent.safetensors'
    model.write_bytes(original)
    original_sha = sha(original)
    transcript, checks, clients = [], [], []
    report = {
        'schema': 'hepta.mac-math-shadow-qualification.v1', 'status': 'running',
        'binary_sha256': EXPECTED_BINARY, 'source_manifest_sha256': EXPECTED_MANIFEST,
        'helper_sha256': EXPECTED_HELPER, 'driver_sha256': sha(Path(__file__).read_bytes()),
        'policy_sha256': sha(policy.read_bytes()), 'fixture_sha256': original_sha,
        'checks': checks, 'live_controller_modified': False,
        'legacy_retirement_ported': False, 'memory_cap_relaxed': False,
        'production_eligible': False, 'task_quality_measured': False,
        'all_eight_tool_edit_loop_qualified': False,
    }

    def check(name, condition, **detail):
        if not condition:
            raise AssertionError(name)
        checks.append({'name': name, 'passed': True, **detail})

    def parser_refusal(tool, arguments):
        response = client.call(tool, arguments, expect_error=True)
        texts = [item.get('text', '') for item in response.get('result', {}).get('content', [])]
        joined = '\n'.join(texts)
        check(tool + '_fails_at_original_resource_gate',
              'cannot establish model parser resource limits' in joined
              and 'Invalid argument (os error 22)' in joined)

    started = time.monotonic()
    try:
        client = base.Client.__new__(base.Client)
        clients.append(client)
        base.Client.__init__(client, binary, policy, fixtures, output, 1, transcript)
        report['server_info'] = client.server.get('serverInfo')
        names = {t['name'] for t in client.rpc('tools/list', {})['result']['tools']}
        report['tool_count'] = len(names)
        check('eight_native_tools_advertised', base.NATIVE_TOOLS <= names)
        check('worker_and_shell_not_exposed', 'weight_open' not in names and 'shell' not in names)
        plan = client.call('weight_linear_ridge_plan', {
            'features': [[1., 1.]], 'targets': [[2.]], 'sample_weights': [[1.]],
            'base_weights': [[0., 0.]], 'lambda': 1e-16})
        check('ridge_qr_is_actual_mcp_result', plan['augmented_qr_fallback_outputs'] == 1
              and plan['weights_f32'] == [[1., 1.]] and plan['gradient_steps'] == 0)
        terminal = lambda value: {'kind': 'terminal', 'value': value}
        branch = lambda p, s, r, f: {'probability': p, 'successor': s, 'reward': r, 'fee': f}
        continuation = lambda branches: {'kind': 'continue', 'branches': branches}
        bellman = client.call('weight_bellman_plan', {'states': [
            {'actions': [terminal(2.), None, None, None, None, None]},
            {'actions': [terminal(0.), None, None, None, None, terminal(4.)]},
            {'actions': [terminal(0.), continuation([branch(.25, 0, 0., .5),
                 branch(.75, 1, 0., .5)]), None, None, None, None]},
            {'actions': [terminal(3.), None, terminal(3.),
                 continuation([branch(1., 2, 1., .25)]), None, None]},
        ]})
        check('finite_dag_values_and_action_ties',
              [s['value'] for s in bellman['states']] == [2., 4., 3., 3.75]
              and [s['action'] for s in bellman['states']] == [0, 5, 1, 3]
              and not bellman['environment_law_verified'])
        request, envelope, joined = base.semantic_fixture(source)
        replay = client.call('weight_semantic_replay', envelope)
        check('actual_semantic_core_reexecutes', replay['rows'][0]['target_action'] == 2
              and len(replay['rows'][0]['hidden']) == 49 and replay['hidden_program_reexecuted'])
        proof = client.call('weight_semantic_certificate', joined)
        check('joined_exact_separation_witness',
              proof['certificate']['proof']['verdict'] == 'F64_NECESSARY_SYSTEM_INFEASIBLE'
              and proof['witness_semantics_reexecuted_and_joined'] and not proof['production_eligible'])
        direct = client.call('weight_continuation_certificate', {
            'semantics': 'binary64_rne_gradual_separate_products_sum49_v1',
            'checkpoint_json': request['checkpoint_json'],
            'expected_checkpoint_sha256': request['expected_checkpoint_sha256'],
            'expected_witness_sha256': proof['certificate']['witness_sha256'],
            'source': proof['certificate']['source'], 'rows': proof['generated_witness_rows'],
        })
        check('direct_exact_checker_agrees', direct['proof'] == proof['certificate']['proof'])
        forged = copy.deepcopy(envelope)
        forged['expected_core_source_sha256'] = '0' * 64
        client.call('weight_semantic_replay', forged, expect_error=True)
        check('forged_semantic_source_refused', True)
        check('all_five_pure_math_tools_executed', MATH_TOOLS <= client.successful_tools)
        report['successful_math_tools'] = sorted(MATH_TOOLS)
        report['math_status'] = 'passed'
        inputs = [[1., 0.], [0., 1.], [1., 1.]]
        parser_refusal('weight_linear_forward', {
            'source': {'kind': 'path', 'path': str(model), 'expected_sha256': original_sha,
                       'tensor_name': 'weight'}, 'inputs': inputs, 'bias': None})
        patch = {'path': str(model), 'expected_sha256': original_sha,
                 'tensor_name': 'weight', 'edits': plan['f32_element_edits']}
        parser_refusal('weight_artifact_patch', patch)
        parser_refusal('weight_guarded_linear_patch', {
            'patch': patch, 'inputs': inputs, 'bias': None,
            'objective': {'kind': 'squared_error', 'targets': [[1.], [1.], [2.]]},
            'minimum_gain': 0., 'constraints': [], 'max_update_l2_norm': 1.5})
        parser_refusal('weight_cohort_patch', {
            'request_id': sha(b'mac-parser-gate-cohort-v1'), 'path': str(model),
            'expected_sha256': original_sha,
            'identity': {key: sha(base.encoded({'fixture': original_sha, 'binding': key})) for key in
                         ['code_sha256', 'tensor_map_sha256', 'data_manifest_sha256',
                          'objective_sha256', 'dependency_manifest_sha256']},
            'members': [{'tensor_name': name, 'maximum_update_l2_norm': 1.,
                         'edits': [{'index': 0, 'expected_hex': base.f32(0.),
                                    'replacement_hex': base.f32(1.)}]} for name in ['weight', 'bias']],
            'maximum_update_l2_norm': 1.5, 'training': {'policy': 'inference_only'}})
        check('source_parent_byte_exact', model.read_bytes() == original)
        artifacts = list(state.rglob('model.safetensors'))
        check('no_candidate_published_past_resource_refusal', not artifacts)
        verify_source()
        report.update(status='passed_with_explicit_editing_blocker', source_unchanged=True,
                      binary_unchanged=True, rpc_count=len(transcript),
                      blocker='Darwin model worker cannot establish original 768 MiB RLIMIT_AS')
    except Exception as error:
        report.update(status='failed', error=f'{type(error).__name__}: {error}')
    finally:
        report['cleanup'] = [cleanup_owned(client) for client in clients]
        report['all_owned_children_reaped'] = all(r['reaped'] for r in report['cleanup'])
        report['graceful_eof_shutdown'] = all(r['eof_exit'] and r['returncode'] == 0 for r in report['cleanup'])
        report['elapsed_seconds'] = time.monotonic() - started
        raw = json.dumps(transcript, indent=2, allow_nan=False).encode() + b'\n'
        (output / 'rpc-transcript.json').write_bytes(raw)
        report['transcript_sha256'] = sha(raw)
        report['checks_passed'] = len(checks)
        (output / 'result.json').write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    print(json.dumps(report, sort_keys=True))
    return 0 if report['status'] != 'failed' and report['all_owned_children_reaped'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output-name', default='mcp-math-run-001')
    raise SystemExit(run(parser.parse_args()))
