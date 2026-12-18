"""One precommitted real-checkpoint software qualification; no scientific holdout."""
from pathlib import Path
import argparse
import copy
import datetime
import hashlib
import json
import os
import sys
import time
import traceback


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}


def verify_files(root, protocol):
    for name, pin in protocol['files'].items():
        path = root / name
        if Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink():
            raise ValueError('CONFINED_REGULAR_ROLE')
        raw = path.read_bytes()
        if len(raw) != pin['bytes'] or sha(raw) != pin['sha256']:
            raise ValueError('PROTOCOL_FILE_CHANGED:' + name)


class FixedTape:
    def __init__(self):
        self.position = 0

    def draw(self, bits):
        if bits != 128 or self.position >= 128:
            raise ValueError('FIXED_TAPE_BUDGET')
        value = self.position
        self.position += 1
        return value


def qualify(root, protocol, output, protocol_sha):
    from weight_runtime.fit53_campaign import CohortCampaign
    from weight_runtime import fit53_complete_episode as provider
    start = time.monotonic()
    provider.initialize()
    if any(provider.COUNTERS.values()):
        raise ValueError('NO_EPISODES_BEFORE_COMMIT')
    owner = Path(protocol['native_owner']['path'])
    owner_sha = protocol['native_owner']['sha256']
    if sha(owner.read_bytes()) != owner_sha:
        raise ValueError('OWNER_INSTALLATION_PIN')
    kernels = Path(protocol['kernel_root'])
    for name, expected in protocol['kernel_files'].items():
        if sha((kernels / name).read_bytes()) != expected:
            raise ValueError('KERNEL_INSTALLATION_PIN')
    parent = root / 'inputs/parent_f32.safetensors'
    child = root / 'inputs/v2_f32.safetensors'
    baseline, expected_candidate = parent.read_bytes(), child.read_bytes()
    changes = json.loads((root / 'inputs/PATCH_WORDS.private.json').read_bytes())['v2']
    if (sha(baseline) != changes['expected_sha256']
            or sha(expected_candidate) != changes['candidate_sha256']
            or changes['changed_words'] != 244):
        raise ValueError('PREDECLARED_COMPLETE_SNAPSHOT_PINS')
    config = write(output / 'runtime-config.json', {
        'state_dir': str(output / 'owner-state'),
        'controller_workspace_roots': [str(root / 'inputs')],
        'hosts': {'fixture': {'ssh_target': 'unused-never-contacted',
            'remote_state_dir': str(output / 'unused-host-state'),
            'allow_execute': False, 'allow_write': False}}})
    fixture = write(output / 'fixture.json', provider.FIXTURE)
    gate = root / 'source/gate-install'
    closure = {str(root / name): sha((root / name).read_bytes())
               for name in provider.closure_relative_files()}
    profile = {
        'schema': 'hepta.weight.cohort-campaign-handoff.v1.profile',
        'provider': 'fit53_t6_full_f32_original_actor_v1',
        'evaluation_mode': 'fit53_public_fixed_seed_software_qualification',
        'owner': {'binary': str(owner), 'binary_sha256': owner_sha,
            'config': config['path'], 'config_sha256': config['sha256'],
            'hia_patch': {'schema': 'hepta.weight.hia-f32-owner-installation.v1',
                'profile': str(kernels / 'f32_patch_batch.profile.json'),
                'profile_sha256': protocol['kernel_files']['f32_patch_batch.profile.json'],
                'artifact': str(kernels / 'f32_patch_batch.so'),
                'artifact_sha256': protocol['kernel_files']['f32_patch_batch.so']}},
        'gate': {'reference': str(gate / 'paired_ndu.py'),
            'reference_sha256': sha((gate / 'paired_ndu.py').read_bytes()),
            'artifact': str(gate / 'ndu_gate.so'),
            'artifact_sha256': sha((gate / 'ndu_gate.so').read_bytes()),
            'qualification': str(gate / 'qualification.json'),
            'qualification_sha256': sha((gate / 'qualification.json').read_bytes())},
        'baseline': {'path': str(parent), 'sha256': sha(baseline)},
        'objective': provider.OBJECTIVE, 'fixture': fixture,
        'provider_source_sha256': sha(Path(provider.__file__).read_bytes()),
        'tensor_map_sha256': provider.digest(provider.TENSOR_MAP),
        'evaluator_closure': closure,
        'spec': {'mode': 'fresh_simulator_episodes', 'objective': provider.OBJECTIVE,
            'episodes': 128, 'utility_min': '-2', 'utility_max': '1', 'minimum_gain': '0',
            'quantization_scale': 1000, 'family_alpha_bits': 4, 'max_candidates': 1,
            'soft_wall_seconds': 90}}
    profile_ref = write(output / 'profile.json', profile)
    calls = []
    adapter = CohortCampaign(profile_ref['path'], profile_ref['sha256'], transcript=calls)
    identity = {'code_sha256': profile['provider_source_sha256'],
        'tensor_map_sha256': profile['tensor_map_sha256'],
        'data_manifest_sha256': fixture['sha256'],
        'objective_sha256': sha(canonical(profile['objective'])),
        'dependency_manifest_sha256': profile_ref['sha256']}
    radius = json.loads((root / 'PATCH_RADIUS_FROZEN.json').read_bytes())
    per_tensor = {row['tensor_name']: row['radius'] for row in radius['radii']}
    members = copy.deepcopy(changes['members'])
    for member in members:
        member['maximum_update_l2_norm'] = per_tensor[member['tensor_name']]
    request = {'op': 'patch', 'params': {
        'request_id': sha(canonical({'schema': 'fit53-t6-hia-244words.v1',
                                    'qualification_protocol': protocol_sha})),
        'path': str(parent), 'expected_sha256': sha(baseline), 'identity': identity,
        'members': members, 'maximum_update_l2_norm': radius['global_radius'],
        'training': {'policy': 'inference_only'}}}
    write(output / 'PATCH_REQUEST.json', request)
    native_calls = []

    def observe(result, function, arguments):
        native_calls.append({'arguments': list(arguments), 'result': int(result)})
        if len(native_calls) > 1:
            raise ValueError('NATIVE_GATE_CALL_BUDGET')
        return result

    adapter.native_gate.function.errcheck = observe
    campaign_root = output / 'campaign'
    adapter.create(campaign_root)
    if provider.COUNTERS['checkpoint_parses'] != 1 or provider.COUNTERS['episodes']:
        raise ValueError('FULL_BASELINE_VALIDATED_BEFORE_CANDIDATE')
    tape = FixedTape()
    module, original_randbits = adapter.gate_module, adapter.gate_module.secrets.randbits
    try:
        patch = adapter.owner_call(request)
        write(output / 'PATCH_RECEIPT.json', patch)
        if (patch['hia_patch']['ffi_return_word'] != 0
                or Path(patch['artifact_path']).read_bytes() != expected_candidate):
            raise ValueError('NATIVE_COMPLETE_TARGET_BYTES')
        # The original Campaign is retained. Fixed exposed seeds explicitly
        # waive its freshness assumption for software qualification only.
        module.secrets.randbits = tape.draw
        result = adapter.run(campaign_root, 'fit53-fixed-t6-v1', patch['artifact_id'])
        write(output / 'CAMPAIGN_HANDOFF_RESULT.json', result)
    finally:
        module.secrets.randbits = original_randbits
        write(output / 'OWNER_CALLS.json', calls)
        write(output / 'NATIVE_GATE_CALLS.json', native_calls)
        write(output / 'EPISODE_TRACES.private.json', provider.TRACES)
        write(output / 'PROVIDER_COUNTERS.json', provider.COUNTERS)
    provider.verify_inputs()
    provider.verify_numeric()
    verify_files(root, protocol)
    receipt = json.loads((campaign_root / 'slots/0001/receipt.json').read_bytes())
    if receipt['status'] != 'completed' or receipt['episodes_completed'] != 128:
        raise ValueError('ORIGINAL_CAMPAIGN_INCOMPLETE:' + str(receipt.get('error')))
    if (result['native_gate_passed'] is not False
            or result['statistical_admission_passed'] is not False
            or result['conditional_statistical_gate_passed'] is not False
            or result['production_eligible'] is not False
            or result['new_alpha_ledger_created'] is not False):
        raise ValueError('EXPECTED_QUALIFICATION_REJECTION')
    if (result['restoration']['full_readback_verified'] is not True
            or result['restoration']['sha256'] != sha(baseline)):
        raise ValueError('COMPLETE_NATIVE_RESTORATION')
    if len(native_calls) != 1 or native_calls[0]['result'] != 0 or len(calls) != 5:
        raise ValueError('QUALIFICATION_NATIVE_COUNTS')
    if (tape.position != 128 or provider.COUNTERS['pairs'] != 128
            or provider.COUNTERS['latent_tapes'] != 128
            or provider.COUNTERS['episodes'] != 256
            or provider.COUNTERS['checkpoint_parses'] != 257
            or provider.COUNTERS['forwards'] > 1792):
        raise ValueError('COMPLETE_REAL_EPISODE_COUNTS')
    if sorted(p.name for p in (campaign_root / 'slots').iterdir()) != ['0001']:
        raise ValueError('ONE_ORIGINAL_CAMPAIGN_SLOT')
    restores = [json.loads(row['stdout'])['result'] for row in calls
                if row['request']['op'] == 'restore']
    if (len(restores) != 1 or restores[0]['hia_patch']['ffi_return_word'] != 0
            or restores[0]['hia_patch']['identity'] != patch['hia_patch']['identity']
            or Path(restores[0]['artifact_path']).read_bytes() != baseline
            or parent.read_bytes() != baseline):
        raise ValueError('SAME_KERNEL_EXACT_NATIVE_REVERSE')
    return {'schema': 'hepta.fit53.full-model-hia-campaign-qualification.v1',
        'passed': True, 'protocol_sha256': protocol_sha, 'owner_sha256': owner_sha,
        'model_tensors_consumed': 4, 'model_words_consumed': 4324,
        'changed_tensors': 3, 'changed_words': 244, 'model_bytes': len(baseline),
        'baseline_sha256': sha(baseline), 'candidate_sha256': sha(expected_candidate),
        'native_apply_exact': True, 'native_restore_exact': True,
        'same_native_patch_kernel_for_reverse': True,
        'owner_calls': len(calls), 'native_gate_calls': native_calls,
        'original_campaign_slots': 1, 'provider_counters': provider.COUNTERS,
        'context_load_cost': provider.CONTEXT_COST,
        'paired_observed_mean_gain': receipt['observed_mean_gain'],
        'paired_quantized_mean_gain': receipt['quantized_mean_gain'],
        'native_gate_rejection_is_proof_of_candidate_harm': False,
        'statistical_admission_passed': False, 'new_scientific_entropy': 0,
        'production_changed': False, 'full_dev_gates_run': False,
        'frozen_inputs_and_sources_unchanged': True,
        'scope': 'Real complete fit53 F32 storage, original FP64 Actor and true latent T6 terminal labels on one already exposed public world and fixed seeds; software qualification, not new model-quality or market evidence',
        'known_precision_limitation': 'v2 F32 does not inherit the FP64-reference all-state value guarantee',
        'wall_seconds': time.monotonic() - start}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', required=True)
    parser.add_argument('--protocol-sha256', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    os.sched_setaffinity(0, {47})
    root = Path(args.root).resolve(strict=True)
    raw = (root / 'PROTOCOL_FROZEN.json').read_bytes()
    if sha(raw) != args.protocol_sha256:
        raise ValueError('PROTOCOL_PIN')
    protocol = json.loads(raw)
    if str(root) != protocol['fixed_remote_root']:
        raise ValueError('ONE_FIXED_REMOTE_INSTALLATION')
    verify_files(root, protocol)
    write(root / 'RUN_CLAIM.json', {'protocol_sha256': args.protocol_sha256,
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'automatic_replay_allowed': False})
    output = root / 'output'
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        result = qualify(root, protocol, output, args.protocol_sha256)
    except BaseException as error:
        result = {'schema': 'hepta.fit53.full-model-hia-campaign-qualification.v1',
            'passed': False, 'error': str(error), 'traceback': traceback.format_exc(),
            'protocol_sha256': args.protocol_sha256, 'production_changed': False,
            'automatic_replay_allowed': False}
    write(output / 'QUALIFICATION_RESULT.json', result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
