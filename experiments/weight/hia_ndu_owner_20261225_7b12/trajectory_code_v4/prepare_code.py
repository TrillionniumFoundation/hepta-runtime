# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze exact contiguous input partitions; no compiler or native execution."""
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
OLD = RUNTIME / 'trajectory_owner_v1'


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
            raise ValueError('original complete source or workload changed')
        if (ROOT / name).read_bytes() != (OLD / name).read_bytes():
            raise ValueError('revision must preserve the exact original bytes')
    workload = json.loads((ROOT / 'WORKLOAD.private.json').read_bytes())
    if len(workload['cases']) != 3773 or preparation['future_lease_cases'] != 16:
        raise ValueError('original fixed case inventory changed')
    parts = []
    for index, start in enumerate(range(0, len(workload['cases']), 512)):
        stop = min(start + 512, len(workload['cases']))
        name = 'PART_%02d.private.json' % index
        expected = put(ROOT / name, {**workload, 'cases': workload['cases'][start:stop]})
        parts.append({'index': index, 'start': start, 'stop': stop, 'file': name, 'pin': expected})
    put(ROOT / 'PARTITIONS.json', {'schema': 'hepta-trajectory-workload-partitions-v4',
        'original_full_workload': preparation['files']['WORKLOAD.private.json'],
        'case_count': len(workload['cases']), 'partition_cap': 512,
        'parts': parts, 'rule': 'fixed contiguous slices, original order; no cases omitted or repeated',
        'new_reference_or_native_calls': 0})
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
    old_execution = json.loads((OLD / 'state_code/EXECUTION.json').read_bytes())
    if old_execution['completed'] is not False or old_execution['native_calls_confirmed'] != 0:
        raise ValueError('original rejected phase must be retained under its original identity')
    protocol = {'schema': 'hepta-trajectory-code-protocol-v4',
        'phase_scope': 'code-only partition revision; owner adapter is separately frozen after qualification',
        'request_prefix': 'wsp25-7b12-trajectory-reducer-code-v4',
        'target_slot': 'wsp-root-lottery-20261225-7b12/trajectory-v4',
        'output_root': '/tmp/wsp-trajectory-code-20261225-7b12-v4',
        'code_cases': preparation['cases'], 'future_lease_cases': preparation['future_lease_cases'],
        'planned_native_calls': 2 * preparation['cases'] + preparation['future_lease_cases'],
        'planned_reference_VM_calls': 2 * preparation['cases'],
        'partitions': 8, 'existing_case_cap_per_context': 512, 'case_cap_changed': False,
        'planned_emit_requests': 16, 'all_shared_ELF_bytes_must_match': True,
        'source_step_upper': preparation['source_operations_and_terminators'],
        'source_blocks': preparation['blocks'], 'loops': 0, 'heap_allocations': 0,
        'source': preparation['files']['transition.hia'],
        'workload': preparation['files']['WORKLOAD.private.json'],
        'partitions_identity': pin((ROOT / 'PARTITIONS.json').read_bytes()),
        'original_graph': preparation['program'], 'installation': original['installation'],
        'existing_scalar_VM_step_cap': 1000000, 'VM_step_cap_changed': False,
        'foreign_buffers_used': False, 'existing_foreign_buffer_cap_unchanged': 65536,
        'native_child_wall_ms': 10000, 'native_child_memory_bytes': 536870912,
        'context_total_wall_ms': 60000, 'live_MCP_calls': 0, 'SMT_calls': 0,
        'new_Actor_DP_gradient_world_calls': [0] * 4,
        'production_or_parameter_adoption_authority': False,
        'stages': {'code': {'CPU_soft_hard_seconds': [90, 100], 'stage_wall_seconds': 180,
                            'outer_wall_seconds': 190}},
        'transport': {'executable_or_mutable_tools': 'unchanged one-request HIA worker, source-pinned envelopes',
            'hia_read_only': 'existing HIAAgentService.call in this process against the same isolated store; original ToolClient schema/journal and Session cursor+whole-SHA checks',
            'future_invocation': 'existing acquire_slot/invoke_lease/release_slot, original last-part code version after all identical-ELF partitions pass'},
        'cost_scope': 'Single CPU affinity inherited by stage and descendants. Each context is capped by remaining aggregate stage wall. Per-process CPU limits are not an aggregate CPU ledger; actual self and waited descendants are reported separately. A native-call count is not a process count.',
        'unknown': 'Keep original request and lease; no automatic retry or release without confirmed termination.',
        'durability': 'Complete source and original stage INTENT must be externally retained before unique dispatch.',
        'scope': 'Existing pinned Linux HIA worker/code leases in an isolated executor. Not current live MCP controller capability or full Rust Runtime qualification.',
        'original_v1': {'source_freeze': pin((OLD / 'SOURCE_FREEZE.json').read_bytes()),
            'protocol': pin((OLD / 'PROTOCOL.json').read_bytes()),
            'execution': pin((OLD / 'state_code/EXECUTION.json').read_bytes()),
            'failure_package_receipt': pin((OLD / 'REJECTION_PACKAGE.json').read_bytes()),
            'library_receipt': pin((OLD / 'REJECTION_LIBRARY_RECEIPT.json').read_bytes()),
            'native_calls': 0, 'stage_and_descendants_CPU_seconds': old_execution['waited_stage_and_descendants_CPU_seconds'],
            'launcher_postdispatch_CPU_seconds': old_execution['launcher_CPU_seconds'],
            'wall_seconds': old_execution['wall_seconds'],
            'reason': 'Original hia_context rejected 3773 cases because the existing scalar workload cap is 512. No program import, emit, VM, native or model call was reached.'}}
    previous = RUNTIME / 'trajectory_code_v2'
    previous_audit = json.loads((previous / 'TERMINAL_AUDIT.json').read_bytes())
    if (previous_audit['native_function_calls'] != 0 or
            previous_audit['completed_case_observations'] != 0 or
            previous_audit['reference_VM_calls_range'] != [0, 512]):
        raise ValueError('previous terminal audit differs from this new revision domain')
    protocol['previous_code_v2'] = {
        'terminal_audit': pin((previous / 'TERMINAL_AUDIT.json').read_bytes()),
        'source_freeze': pin((previous / 'SOURCE_FREEZE.json').read_bytes()),
        'execution': pin((previous / 'state_code/EXECUTION.json').read_bytes()),
        'failure_library_receipt': pin((previous / 'FAILURE_LIBRARY_RECEIPT.json').read_bytes()),
        'emit_requests_completed': 2, 'native_calls': 0, 'reference_VM_calls_range': [0, 512],
        'cost': previous_audit['cost'], 'original_request_reissued': False}
    protocol['nested_CPU_contract'] = {
        'reference_child_CPU_upper_seconds': 60,
        'native_child_CPU_upper_seconds': 10,
        'inherited_stage_CPU_hard_seconds': 100,
        'limit_relation_checked_before_dispatch': True,
        'aggregate_stage_wall_limit_increased': False,
        'adoption_context': 'last complete partition; all 16 ELFs must match before adoption',
        'reason': 'Existing reference runner sets CPU=ceil(remaining context wall). 60 <= inherited hard100; no runtime/compiler change.'}
    v3 = RUNTIME / 'trajectory_code_v3'
    v3_protocol = json.loads((v3 / 'PROTOCOL.json').read_bytes())
    v3_audit = json.loads((v3 / 'PREFIX_AUDIT.json').read_bytes())
    v3_package = json.loads((v3 / 'PREFIX_PACKAGE.json').read_bytes())
    v3_library = json.loads((v3 / 'PREFIX_LIBRARY_RECEIPT.json').read_bytes())['structuredContent']
    if (v3_audit['prefix_range'] != [0, 2560] or v3_audit['remaining_range'] != [2560, 3773]
            or v3_library['status'] != 'succeeded' or v3_library['file_size_bytes'] != v3_package['archive']['bytes']):
        raise ValueError('exact retained closed prefix and external custody required')
    output_files = {name.removeprefix('execution/'): value
        for name, value in v3_package['members'].items() if name.startswith('execution/')}
    prior_source_names = ['PROTOCOL.json', 'SOURCE_FREEZE.json', 'PREFIX_AUDIT.json',
                          'PREFIX_PACKAGE.json', 'PREFIX_LIBRARY_RECEIPT.json', 'state_code/EXECUTION.json']
    source_files = {name: pin((v3 / name).read_bytes()) for name in prior_source_names}
    old_out = Path(v3_protocol['output_root'])
    for name, expected in output_files.items():
        if pin((old_out / name).read_bytes()) != expected:
            raise ValueError('original complete prefix has changed')
    prefix_contract = {'schema': 'hepta-trajectory-retained-prefix-v4',
        'prior_output_root': str(old_out), 'prior_source_root': str(v3),
        'output_files': output_files, 'source_files': source_files,
        'external_library_file_id': v3_library['library_file_id'],
        'external_archive': {k: v3_package['archive'][k] for k in ('bytes', 'sha256')},
        'reuse_cases': [0, 2560], 'new_cases': [2560, 3773],
        'prior_native_function_calls': 5120, 'prior_VM_function_calls': 5120,
        'prior_emit_requests': 10, 'replay_prior_calls': False}
    put(ROOT / 'PREFIX_INPUTS.json', prefix_contract)
    protocol.update(phase_scope='new remaining cases only, with original complete prefix evidence',
        planned_native_calls=2 * 1213 + preparation['future_lease_cases'],
        planned_reference_VM_calls=2 * 1213, planned_emit_requests=6,
        new_case_range=[2560, 3773], reused_case_range=[0, 2560],
        new_partitions=3, reused_partitions=5,
        planned_matrix_native_calls_total=2 * preparation['cases'],
        planned_matrix_VM_calls_total=2 * preparation['cases'],
        planned_qualification_native_calls_total=2 * preparation['cases'] + preparation['future_lease_cases'],
        planned_matrix_emit_requests_total=16,
        retained_prefix=pin((ROOT / 'PREFIX_INPUTS.json').read_bytes()),
        prior_v3_cost=v3_audit['cost'],
        prior_rejected_sixth_context=v3_audit['sixth_context_rejection'],
        stage_CPU_and_wall_limits_increased=False)
    put(ROOT / 'PROTOCOL.json', protocol)
    names = ['prepare_code.py', 'code_stage.py', 'code_workflow.py', 'preflight.py',
             'generate_inputs.py', 'negative_cases.py', 'generate_transition.py',
             'transition_contract.py', 'transition.hia', 'WORKLOAD.private.json',
             'CASE_TAGS.private.json', 'INPUT_PREPARATION.json', 'CONTRACT.zh.md',
             'PARTITIONS.json', 'PROTOCOL.json', 'BUDGET_HIERARCHY.zh.md',
             'prefix_evidence.py', 'PREFIX_INPUTS.json'] + [p['file'] for p in parts]
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_bytes(), filename=name)
    deps = ['native/hia_builder.py', 'owner/service_worker.py', 'owner/wsp_parameter_owner.py',
            'factored_batch_recovery_v1/durable.py', 'terminal_closed_native_v1/common.py',
            'COMPILER_62649_OWNER_IDENTITY.json', 'trajectory_owner_v1/SOURCE_FREEZE.json',
            'trajectory_owner_v1/PROTOCOL.json', 'trajectory_owner_v1/state_code/EXECUTION.json',
            'trajectory_owner_v1/REJECTION_PACKAGE.json', 'trajectory_owner_v1/REJECTION_LIBRARY_RECEIPT.json',
            'trajectory_code_v2/TERMINAL_AUDIT.json', 'trajectory_code_v2/SOURCE_FREEZE.json',
            'trajectory_code_v2/state_code/EXECUTION.json', 'trajectory_code_v2/FAILURE_LIBRARY_RECEIPT.json',
            'trajectory_code_v3/PROTOCOL.json', 'trajectory_code_v3/SOURCE_FREEZE.json',
            'trajectory_code_v3/PREFIX_AUDIT.json', 'trajectory_code_v3/PREFIX_PACKAGE.json',
            'trajectory_code_v3/PREFIX_LIBRARY_RECEIPT.json', 'trajectory_code_v3/state_code/EXECUTION.json']
    linker = Path(shutil.which('ld')).resolve(strict=True)
    freeze = {'schema': 'hepta-trajectory-code-source-freeze-v4',
        'files': {n: pin((ROOT / n).read_bytes()) for n in names},
        'dependencies': {n: pin((RUNTIME / n).read_bytes()) for n in deps},
        'compiler_files': compiler_files, 'compiler_source': identity['provenance'],
        'python_executable': pin(Path(sys.executable).resolve().read_bytes()),
        'linker': str(linker), 'linker_executable': pin(linker.read_bytes()),
        'owner_adapter_not_in_this_execution_phase': True}
    put(ROOT / 'SOURCE_FREEZE.json', freeze)
    state = ROOT / 'state_code'; state.mkdir(mode=0o700)
    intent = {'schema': 'hepta-trajectory-code-stage-intent-v4',
        'request_id': protocol['request_prefix'] + ':code',
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'native_calls_range': [0, protocol['planned_native_calls']],
        'reference_VM_calls_range': [0, protocol['planned_reference_VM_calls']],
        'emit_requests_range': [0, protocol['planned_emit_requests']],
        'HIA_dispatch_performed': False, 'automatic_retries': 0}
    put(state / 'INTENT.json', intent)
    archive = ROOT / 'WSP_20261225_trajectory_code_v4_source.private.zip'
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
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'HIA_dispatch_performed': False, 'partition_reference_calls': 0}
    put(ROOT / 'CODE_PREPARATION.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
