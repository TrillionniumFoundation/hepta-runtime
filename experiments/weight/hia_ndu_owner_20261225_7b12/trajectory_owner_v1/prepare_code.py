# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze the code-only phase before any HIA import, emit or native execution."""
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


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return pin(raw)


def main():
    preparation = json.loads((ROOT / 'INPUT_PREPARATION.json').read_bytes())
    for name, expected in preparation['files'].items():
        if pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('prepared source or workload changed')
    identity = json.loads((RUNTIME / 'COMPILER_62649_OWNER_IDENTITY.json').read_bytes())
    compiler = RUNTIME / 'compiler_62649'
    compiler_files = {}
    for name, expected in identity['files'].items():
        actual = pin((compiler / name).read_bytes())
        if actual != {k: expected[k] for k in ('bytes', 'sha256')}:
            raise ValueError('original compiler closure changed')
        compiler_files[name] = actual
    if len(compiler_files) != 513 or any(compiler.rglob('*.pyc')):
        raise ValueError('original compiler inventory changed')
    original = json.loads((RUNTIME / 'root_lottery_v1/execution/selector0001/RESULT.json').read_bytes())
    protocol = {'schema': 'hepta-trajectory-code-protocol-v1',
        'phase_scope': 'code_only; owner adapter is frozen separately after code qualification',
        'request_prefix': 'wsp25-7b12-trajectory-reducer-v1',
        'target_slot': 'wsp-root-lottery-20261225-7b12/trajectory-v1',
        'output_root': '/tmp/wsp-trajectory-owner-20261225-7b12-v1',
        'code_cases': preparation['cases'], 'future_lease_cases': preparation['future_lease_cases'],
        'planned_native_calls': 2 * preparation['cases'] + preparation['future_lease_cases'],
        'planned_reference_VM_calls': 2 * preparation['cases'],
        'source_step_upper': preparation['source_operations_and_terminators'],
        'source_blocks': preparation['blocks'], 'loops': 0, 'heap_allocations': 0,
        'source': preparation['files']['transition.hia'],
        'workload': preparation['files']['WORKLOAD.private.json'],
        'original_graph': preparation['program'],
        'installation': original['installation'],
        'existing_scalar_VM_step_cap': 1000000, 'VM_step_cap_changed': False,
        'foreign_buffers_used': False, 'existing_foreign_buffer_cap_unchanged': 65536,
        'native_child_wall_ms': 10000, 'native_child_memory_bytes': 536870912,
        'context_total_wall_ms': 180000, 'live_MCP_calls': 0,
        'SMT_calls': 0, 'new_Actor_DP_gradient_world_calls': [0] * 4,
        'production_or_parameter_adoption_authority': False,
        'stages': {'code': {'CPU_soft_hard_seconds': [90, 100], 'stage_wall_seconds': 180,
                            'outer_wall_seconds': 190}},
        'cost_scope': 'Single CPU affinity inherited by stage and descendants. Per-process CPU limits are not an aggregate CPU ledger; actual self and waited descendants are reported separately. A native-call count is not a process count.',
        'unknown': 'Keep original request and lease; no automatic retry or release without confirmed termination.',
        'durability': 'Complete source and original stage INTENT must be externally retained before unique dispatch.',
        'scope': 'Existing pinned Linux HIA worker/code leases in an isolated executor. Not current live MCP controller capability or full Rust Runtime qualification.'}
    put(ROOT / 'PROTOCOL.json', protocol)
    names = ['prepare_code.py', 'code_stage.py', 'code_workflow.py', 'preflight.py',
             'generate_inputs.py', 'negative_cases.py', 'generate_transition.py',
             'transition_contract.py', 'transition.hia', 'WORKLOAD.private.json',
             'CASE_TAGS.private.json', 'INPUT_PREPARATION.json', 'CONTRACT.zh.md', 'PROTOCOL.json']
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_bytes(), filename=name)
    deps = ['native/hia_builder.py', 'owner/service_worker.py', 'owner/wsp_parameter_owner.py',
            'factored_batch_recovery_v1/durable.py', 'terminal_closed_native_v1/common.py',
            'COMPILER_62649_OWNER_IDENTITY.json']
    linker = Path(shutil.which('ld')).resolve(strict=True)
    freeze = {'schema': 'hepta-trajectory-code-source-freeze-v1',
        'files': {n: pin((ROOT / n).read_bytes()) for n in names},
        'dependencies': {n: pin((RUNTIME / n).read_bytes()) for n in deps},
        'compiler_files': compiler_files, 'compiler_source': identity['provenance'],
        'python_executable': pin(Path(sys.executable).resolve().read_bytes()),
        'linker': str(linker), 'linker_executable': pin(linker.read_bytes()),
        'owner_adapter_not_in_this_execution_phase': True}
    put(ROOT / 'SOURCE_FREEZE.json', freeze)
    state = ROOT / 'state_code'
    state.mkdir(mode=0o700)
    intent = {'schema': 'hepta-trajectory-code-stage-intent-v1',
        'request_id': protocol['request_prefix'] + ':code',
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'native_calls_range': [0, protocol['planned_native_calls']],
        'reference_VM_calls_range': [0, protocol['planned_reference_VM_calls']],
        'HIA_dispatch_performed': False, 'automatic_retries': 0}
    put(state / 'INTENT.json', intent)
    archive = ROOT / 'WSP_20261225_trajectory_code_source.private.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name in names + ['SOURCE_FREEZE.json', 'state_code/INTENT.json']:
                z.writestr(name, (ROOT / name).read_bytes())
            for name in deps:
                z.writestr('reused/' + name, (RUNTIME / name).read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    receipt = {'archive': {'path': str(archive), **pin(archive.read_bytes())},
        'intent': pin((state / 'INTENT.json').read_bytes()),
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()), 'HIA_dispatch_performed': False}
    put(ROOT / 'CODE_PREPARATION.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
