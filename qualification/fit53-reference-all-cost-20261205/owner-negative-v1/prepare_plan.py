"""Seal the already reviewed negative owner task against a completed CLI build."""
from pathlib import Path
import ast
import gzip
import hashlib
import io
import json
import tarfile

from owner_checks import (CANDIDATE_SHA, OWNER_SHA, PACKET_SHA, PROFILE,
                          TRAINED_SHA, encoded, overlay)

HERE = Path(__file__).resolve().parent
TASK = '/home/qian-qi/work/wsp-fit53-all-cost-negative-owner-20261205-v1'
BUILD = '/home/qian-qi/work/wsp-fit53-all-cost-owner-20261205-v1'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    build_raw = (HERE.parent / 'owner-rog-v1/build-qualification-v2/RESULT.json').read_bytes()
    assert pin(build_raw) == {'bytes': 42289, 'sha256': 'd0daaf2bf288f83baf567e70b5b76aaf07b72d4f372aa540641a7c20b429f668'}
    build = json.loads(build_raw)
    assert build['status'] == 'PASS' and not build['final_identity_errors']
    assert build['source_file_count'] == 759 and build['owner_implementation_sha256'] == OWNER_SHA
    assert [c.get('verified_pass_count') for c in build['commands'] if c['label'].startswith('nextest')] == [88, 2]
    inputs = HERE / 'inputs'
    inputs.mkdir(mode=0o700, exist_ok=False)
    pins = {}
    for name, size, digest in [
        ('all64.request.json', 1313711, '8886559bf79368141f1e082d0e1a331e6adf3c8fa62fabdbe0c09fd4503a78e1'),
        ('all64.response.json', 548067, '20e5eeadab30b5ec214ea2c3ea7acc9050081932bb6bf8446b6532a4f3b4aa13')]:
        raw = (HERE.parent / 'evidence-actual-v2' / name).read_bytes()
        assert pin(raw) == {'bytes': size, 'sha256': digest}
        with (inputs / name).open('xb') as stream:
            stream.write(raw)
        pins[name] = pin(raw)
    request = json.loads((inputs / 'all64.request.json').read_bytes())
    expected = json.loads((inputs / 'all64.response.json').read_bytes())['quality']
    base, candidate, packet = [request[k].encode() for k in
                               ('original_json', 'candidate_json', 'environment_reference_json')]
    assert [pin(v)['sha256'] for v in (base, candidate, packet)] == [TRAINED_SHA, CANDIDATE_SHA, PACKET_SHA]
    assert len(request['worlds']) == 64 and expected['accepted'] is False
    original = overlay(base)
    args = {'operation': 'roundtrip', 'profile': PROFILE, 'expected_implementation_sha256': OWNER_SHA,
            'environment_reference': {'packet_json': packet.decode(), 'expected_packet_sha256': PACKET_SHA},
            'path': TASK + '/output/fixtures/true-trained.safetensors',
            'expected_sha256': pin(original)['sha256'], 'checkpoint_json': base.decode(),
            'expected_checkpoint_sha256': TRAINED_SHA, 'candidate_checkpoint_json': candidate.decode(),
            'expected_candidate_checkpoint_sha256': CANDIDATE_SHA, 'worlds': request['worlds'],
            'maximum_update_l2_norm': 128.0, 'declared_edit_cost': 0.0, 'minimum_net_gain': 0.0}
    caller = encoded(args)
    assert len(caller) <= 3*1024**2
    names = ['PLAN_DRAFT.md', 'prepare_plan.py', 'owner_negative_stdio.py', 'owner_checks.py',
             'mcp_transport.py', 'owned_cleanup.py']
    sources = {name: pin((HERE / name).read_bytes()) for name in names}
    for name in names:
        if name.endswith('.py'):
            ast.parse((HERE / name).read_bytes())
    assert sources['owner_negative_stdio.py']['sha256'] == '740fc3afda980bb58dfeb1c2f716d51a56e5de2fe4c96d62186c79f3427bdc0d'
    assert sources['owner_checks.py']['sha256'] == '3ae94c73ba182b96db12566bd958da0e5551046063d9b461c8c9956ac632f0ab'
    plan = {
        'schema': 'hepta.fit53-all-cost-negative-owner-plan.v1', 'host': 'rog', 'remote': TASK,
        'binary_path': build['binary']['path'], 'binary_sha256': build['binary']['sha256'],
        'binary_bytes': build['binary']['bytes'], 'source_root': BUILD + '/source',
        'source_manifest_path': BUILD + '/SOURCE_MANIFEST.json',
        'source_manifest_sha256': build['source_manifest_sha256'],
        'build_result_path': BUILD + '/build-qualification-v2/RESULT.json',
        'build_result_sha256': pin(build_raw)['sha256'], 'implementation_sha256': OWNER_SHA,
        'execution_sources': sources, 'inputs': pins, 'source_overlay': pin(original),
        'caller_request_sha256': pin(caller)['sha256'], 'caller_request_bytes': len(caller),
        'runtime_env': {'RUST_MIN_STACK': '16777216', 'TOKIO_WORKER_THREADS': '2'},
        'cpu_quota_percent': 100, 'memory_max_bytes': 2*1024**3, 'nice': 19,
        'outer_timeout_seconds': 660, 'latest_effect_start_elapsed_seconds': 120,
        'per_rpc_maximum_seconds': 420, 'native_math_deadline_seconds': 30,
        'owner_readback_cooperative_seconds': 360, 'pre_effect_disk_reserve_bytes': 64*1024**2,
        'ordinals': list(range(64)), 'planned_transaction_calls': 2, 'planned_refusal_controls': 3,
        'expected_native_states': 29215, 'expected_comparison_knots': 70908,
        'expected_evaluation_queries': 104513, 'expected_negative_knots': 229,
        'new_model_fits': 0, 'new_draws': 0, 'candidate_reselection': False,
        'production_deployment': False, 'live_service_changes': False,
    }
    raw = encoded(plan)
    with (HERE / 'STDIO_PLAN.json').open('xb') as stream:
        stream.write(raw)
    members = [HERE / n for n in names] + [HERE / 'STDIO_PLAN.json'] + sorted(inputs.iterdir())
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w') as tar:
        for path in members:
            data = path.read_bytes()
            info = tarfile.TarInfo(str(path.relative_to(HERE)))
            info.size, info.mode, info.mtime = len(data), 0o600, 0
            tar.addfile(info, io.BytesIO(data))
    staged = gzip.compress(archive.getvalue(), mtime=0)
    with (HERE / 'STAGE.tar.gz').open('xb') as stream:
        stream.write(staged)
    receipt = {'plan': pin(raw), 'stage': pin(staged), 'remote': TASK,
               'caller_request_bytes': len(caller), 'caller_request_sha256': pin(caller)['sha256'],
               'files': [str(p.relative_to(HERE)) for p in members]}
    (HERE / 'STAGE.json').write_bytes(encoded(receipt))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
