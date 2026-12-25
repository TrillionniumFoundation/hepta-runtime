# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze one isolated integration attempt; read metadata only, no native call."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import zipfile

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT.parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    return json.loads(path.read_bytes())


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def main():
    old = read(RUNTIME / 'root_lottery_v1/OWNER_PROTOCOL.json')
    implementation_files = dict(old['implementation']['files'])
    added = ['trajectory_owner_v1/transition_contract.py',
             'trajectory_owner_v1/scalar_bridge.py', 'trajectory_owner_v1/trajectory_owner.py',
             'root_lottery_v1/bootstrap.py']
    for name in added:
        implementation_files[name] = pin((RUNTIME / name).read_bytes())
    for name, expected in implementation_files.items():
        if pin((RUNTIME / name).read_bytes()) != expected:
            raise ValueError('complete owner implementation dependency changed: ' + name)
    canonical = json.dumps(implementation_files, sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False, allow_nan=False).encode()
    implementation = {'files': implementation_files, 'sha256': hashlib.sha256(canonical).hexdigest()}
    qualifications = dict(old['qualifications'])
    qpath = Path('/tmp/wsp-trajectory-code-20261225-7b12-v4/code/RESULT.json')
    qpin = pin(qpath.read_bytes())
    if qpin != {'bytes': 3300, 'sha256': 'd7e98dece088126384e741419cc91c8d05d0d81be3d64a303858b815a28f0798'}:
        raise ValueError('complete successful original scalar qualification is required')
    qualifications['trajectory'] = {'path': str(qpath), 'pin': qpin}
    for name, expected in qualifications.items():
        path = Path(expected['path'])
        if pin(path.read_bytes()) != expected['pin']:
            raise ValueError('retained qualification identity changed: ' + name)
        q = read(path)
        if (q.get('completed') is not True or q.get('lease_released') is not True or
                q.get('parameter_owner_authority') is not False or
                not Path(q['state_root']).is_dir() or not Path(q['artifact_root']).is_dir()):
            raise ValueError('original complete native code owner is unavailable: ' + name)
    bundle = RUNTIME / 'root_lottery_v1/bundle'
    manifest = read(bundle / 'MANIFEST.json')
    if pin((bundle / 'MANIFEST.json').read_bytes())['sha256'] != old['bundle_manifest_sha256']:
        raise ValueError('original complete bundle manifest changed')
    for name, expected in manifest['files'].items():
        if pin((bundle / name).read_bytes()) != expected:
            raise ValueError('complete original bundle content changed: ' + name)
    program = read(bundle / 'PROGRAM.private.json')
    nodes = program['nodes']
    policy = (bundle / 'global.policy').read_bytes()
    if len(nodes) != 396 or len(policy) != 396:
        raise ValueError('original graph/policy domain changed')
    fixtures = {}
    for action in (1, 2, 3):
        node = next(i for i, value in enumerate(policy) if value == action)
        item = nodes[node]
        children = [x['child'] for x in item['branches'][str(action)]]
        spec = {'node': node, 'tick': item['tick'], 'action': action, 'first_legal_child': children[0]}
        if action == 1:
            spec['wrong_child'] = next(i for i, candidate in enumerate(nodes)
                if candidate['tick'] == item['tick'] + 1 and i not in children)
        fixtures[str(action)] = spec
    identity = read(RUNTIME / 'COMPILER_62649_OWNER_IDENTITY.json')
    compiler = RUNTIME / 'compiler_62649'
    compiler_files = {}
    for name, expected in identity['files'].items():
        actual = pin((compiler / name).read_bytes())
        if actual != {k: expected[k] for k in ('bytes', 'sha256')}:
            raise ValueError('original compiler closure changed')
        compiler_files[name] = actual
    if len(compiler_files) != 513 or any(compiler.rglob('*.pyc')) or any(ROOT.rglob('*.pyc')):
        raise ValueError('unbound compiler or bytecode inventory')
    protocol = {'schema': 'hepta-trajectory-owner-integration-protocol-v1',
        'request_prefix': 'wsp25-7b12-native-trajectory-owner-v1',
        'output_root': '/tmp/wsp-trajectory-owner-transactions-20261225-7b12-v1',
        'bundle_manifest_sha256': old['bundle_manifest_sha256'],
        'qualifications': qualifications, 'implementation': implementation, 'fixtures': fixtures,
        'primary_k': old['primary_k'], 'rollback_k': 0,
        'quality_budget_reference': 'E6', 'transaction_parent': 'support-safe k=0',
        'selection_J_objective': 'learned_exact; secondary J is worse than support-safe',
        'native_calls_upper': 45, 'successful_native_calls_range': [33, 45],
        'original_parameter_patch_quality_selector_calls': 13,
        'trajectory_calls_range': [20, 32],
        'count_formula': '13 + 18 + 2*L; L is one original root-drawn legal trace length in [1,7]',
        'root_OS_random_draws': 3, 'administrative_UUIDs': 1,
        'fixture_policy_selection_is_random_claim': False,
        'payoff_or_observation_random_samples': 0,
        'stages': {'owner': {'CPU_soft_hard_seconds': [90, 100], 'stage_wall_seconds': 180,
                             'outer_wall_seconds': 190}},
        'context_total_wall_ms': 60000, 'native_child_wall_ms': 10000,
        'native_child_memory_bytes': 536870912,
        'source_step_upper': 245, 'source_blocks': 16, 'loops': 0,
        'existing_scalar_VM_step_cap_unchanged': 1000000,
        'existing_foreign_buffer_cap_unchanged': 65536,
        'code_qualification_reexecuted': False,
        'code_qualification': pin((RUNTIME / 'trajectory_code_v4/CODE_QUALIFICATION_PUBLIC.json').read_bytes()),
        'accepted_parameters_already_known_development_scope_only': True,
        'production_adoption': False, 'installed_MCP_calls': 0,
        'new_Actor_DP_gradient_world_calls': [0, 0, 0, 0], 'SMT_calls': 0,
        'native_role': 'HIA decides state/one-use-ticket transitions and next node; existing code leases execute these scalar calls.',
        'host_role': 'Full graph/policy/model/source identity, physical owner locking, entropy custody, SQLite publication and durable I/O remain host responsibilities.',
        'transport': 'Existing qualified HIAAgentService acquire_slot/invoke_lease/release_slot embedding. Not an installed MCP tool, controller capability or full Rust Runtime release.',
        'unknown': 'Incomplete original scalar requests are observe-only; no reissue and no lease release without confirmed child termination.',
        'recovery': 'Actual content corruption in new isolated parameter owner; fence failed generation and restore complete approved safe-k0 parent under larger generation and epoch.',
        'finite_fault_scope': ['host identity refusals', 'native stale cursor/invalid terminal and continuation observations',
            'lost native reply before owner commit', 'lost owner committed reply',
            'complete graph replacement after native', 'original owner/native intent without dispatch',
            'competing local file-lock connection', 'copied physical DB rejection',
            'actual published parameter corruption, fenced parent recovery and lost recovery reply'],
        'durability': 'Source and original stage intent retained externally before the one dispatch. Faults affect only a fresh complete bundle clone and new isolated owner.',
        'cost_scope': 'Stage and waited descendants separately measured. Pure native CPU is unavailable; no microsecond-kernel/whole-pipeline speedup claim.'}
    put(ROOT / 'OWNER_PROTOCOL.json', protocol)
    names = ['prepare_owner.py', 'owner_workflow.py', 'owner_preflight.py', 'owner_stage.py',
             'scalar_bridge.py', 'trajectory_owner.py', 'transition_contract.py',
             'transition.hia', 'CONTRACT.zh.md', 'OWNER_QUALIFICATION.zh.md', 'OWNER_PROTOCOL.json']
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_bytes(), filename=name)
    deps = sorted(set(implementation_files) | {'terminal_closed_native_v1/common.py',
        'root_lottery_v1/OWNER_PROTOCOL.json', 'trajectory_code_v4/CODE_QUALIFICATION_PUBLIC.json',
        'trajectory_code_v4/QUALIFIED_LIBRARY_RECEIPT.json'})
    linker = Path(shutil.which('ld')).resolve(strict=True)
    freeze = {'schema': 'hepta-trajectory-owner-source-freeze-v1',
        'files': {name: pin((ROOT / name).read_bytes()) for name in names},
        'dependencies': {name: pin((RUNTIME / name).read_bytes()) for name in deps},
        'compiler_files': compiler_files, 'compiler_source': identity['provenance'],
        'python_executable': pin(Path(sys.executable).resolve().read_bytes()),
        'linker': str(linker), 'linker_executable': pin(linker.read_bytes()),
        'production_adapter_in_this_phase': True, 'code_matrix_replayed': False}
    put(ROOT / 'OWNER_SOURCE_FREEZE.json', freeze)
    state = ROOT / 'state_owner'; state.mkdir(mode=0o700)
    intent = {'schema': 'hepta-trajectory-owner-stage-intent-v1',
        'request_id': protocol['request_prefix'] + ':owner',
        'protocol': pin((ROOT / 'OWNER_PROTOCOL.json').read_bytes()),
        'source_freeze': pin((ROOT / 'OWNER_SOURCE_FREEZE.json').read_bytes()),
        'native_calls_range': [0, 45], 'root_entropy_draws_range': [0, 3],
        'administrative_UUIDs_range': [0, 1], 'HIA_dispatch_performed': False,
        'automatic_retries': 0}
    put(state / 'INTENT.json', intent)
    archive = ROOT / 'WSP_20261225_trajectory_owner_source.private.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name in names + ['OWNER_SOURCE_FREEZE.json', 'state_owner/INTENT.json']:
                z.writestr(name, (ROOT / name).read_bytes())
            for name in deps:
                z.writestr('reused/' + name, (RUNTIME / name).read_bytes())
            for name, q in qualifications.items():
                z.writestr('qualifications/' + name + '.json', Path(q['path']).read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    receipt = {'archive': {'path': str(archive), **pin(archive.read_bytes())},
        'intent': pin((state / 'INTENT.json').read_bytes()),
        'source_freeze': pin((ROOT / 'OWNER_SOURCE_FREEZE.json').read_bytes()),
        'protocol': pin((ROOT / 'OWNER_PROTOCOL.json').read_bytes()),
        'HIA_dispatch_performed': False, 'new_model_DP_native_calls': [0, 0, 0]}
    put(ROOT / 'OWNER_PREPARATION.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
