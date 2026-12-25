"""Read and bind completed receipts; no compiler, native call, solver or model execution."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import zipfile
import os

from common import ROOT, check_sources, output_root, pin, put, read_json


def main():
    freeze = check_sources(require_solver=True)
    protocol = read_json(ROOT / 'PROTOCOL.json')
    work = output_root(protocol)
    software = ROOT.parent / 'terminal_closed_solver_recovery_v1'
    loaded = read_json(software / 'LOADED_IDENTITY_RESULT.json')
    if loaded['solver_checks'] != 0 or not loaded['completed']:
        raise ValueError('loaded dependency identity not complete')
    rows, states, executions, proofs = [], {}, {}, {}
    status_count = Counter()
    expected_proofs = {'positive': 'unknown', 'invalid_return': 'refuted', 'omitted_last_cell_clip': 'unknown'}
    for label in protocol['stage_order']:
        result = read_json(work / label / 'RESULT.json')
        execution = read_json(ROOT / 'state' / label / 'EXECUTION.json')
        if (result != read_json(work / label / 'SUMMARY.json') or not result['attempt_completed'] or
                result['active_bounds'] or not execution['stage_completion_observed'] or
                execution['result'] != pin((work / label / 'RESULT.json').read_bytes())):
            raise ValueError('stage completion/integrity mismatch: ' + label)
        states[label], executions[label] = result, execution
        rows.append({'stage': label, 'result': pin((work / label / 'RESULT.json').read_bytes()),
            'attempt_completed': result['attempt_completed'], 'qualified': result['qualified'],
            'stage_self_CPU_seconds': result['self_CPU_seconds'],
            'stage_waited_descendant_CPU_seconds': result['child_lifecycle_CPU_seconds'],
            'stage_wall_seconds': result['wall_seconds'],
            'launcher_postdispatch_CPU_seconds': execution['launcher_CPU_seconds'],
            'launcher_waited_stage_and_descendant_CPU_seconds': execution['waited_stage_and_descendant_CPU_seconds'],
            'launcher_wait_wall_seconds': execution['wall_seconds']})
        if label.startswith('proof_'):
            key = label.removeprefix('proof_')
            doc = read_json(work / label / 'PROOF_REPORT.json')
            value = doc['validation']
            if value['solver'] != loaded['identity'] or value['status'] != expected_proofs[key]:
                raise ValueError('actual solver or observed status changed')
            subject = protocol['proof_subjects'][key]
            if (value['subject']['core_sha256'] != pin((ROOT / subject['Core']).read_bytes())['sha256'] or
                    value['subject']['object_sha256'] != pin((work / 'build/program.o').read_bytes())['sha256'] or
                    value['subject']['final_image_sha256'] != pin((work / 'build/program.so').read_bytes())['sha256']):
                raise ValueError('proof subject identity mismatch')
            if len(value['obligations']) != 5 or [x['result'] for x in value['obligations'][:4]] != ['sat', 'unsat', 'unsat', 'unsat']:
                raise ValueError('original five-obligation inventory changed')
            for obligation in value['obligations']:
                raw = (work / label / 'queries' / obligation['query_file']).read_bytes()
                if pin(raw)['sha256'] != obligation['query_sha256']:
                    raise ValueError('retained original query hash mismatch')
                status_count[obligation['result']] += 1
            proofs[key] = {'status': value['status'], 'complete': value['complete'],
                'subject': value['subject'], 'model_counts': value['model_counts'],
                'original_report': pin((work / label / 'PROOF_REPORT.json').read_bytes()),
                'obligations': value['obligations'], 'counterexample': doc['counterexample']}
    native = read_json(work / 'native/NATIVE_REPORT.json')
    workload = read_json(ROOT / 'WORKLOAD.json')
    observations = native['report']['observations']
    if (native['status'] != 'returned' or not native['termination_confirmed'] or
            len(observations) != 2601 or native['report']['measured_calls'] != 2601):
        raise ValueError('native result coverage mismatch')
    for case, value in zip(workload['cases'], observations):
        if value['values'] != case['expected']['values'] or value['mismatch'] or value['status'] != 'returned':
            raise ValueError('archived actual native comparison changed')
    if status_count != Counter({'sat': 4, 'unsat': 9, 'unknown': 2}):
        raise ValueError('actual 15-check accounting mismatch')
    cost = {'schema': 'hepta-closed59-cost-ledger-v1', 'stages': rows,
        'observed_waited_stage_CPU_subtotal_seconds': sum(x['launcher_waited_stage_and_descendant_CPU_seconds'] for x in rows),
        'observed_launcher_postdispatch_CPU_subtotal_seconds': sum(x['launcher_postdispatch_CPU_seconds'] for x in rows),
        'observed_stage_wait_wall_sum_seconds': sum(x['launcher_wait_wall_seconds'] for x in rows),
        'native_plus_ctypes_ns': states['native']['native_plus_ctypes_ns'], 'pure_kernel_CPU_seconds': None,
        'full_end_to_end_CPU_seconds': None,
        'unmeasured': ['launcher preflight/source hashing before wait window', 'client/tool/transport CPU',
                       'archive construction and Library retention CPU'],
        'avoid_double_counting': 'Waited-stage CPU includes all waited descendants; do not add the stage decomposition again.',
        'software_costs_are_separate': True}
    aggregate = {'schema': 'hepta-closed59-observed-qualification-v1',
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'compiler_commit': protocol['compiler']['commit'], 'compiler_files_verified': len(freeze['compiler_files']),
        'Core': pin((ROOT / 'CORE.json').read_bytes()), 'actual_Core_ops': 59,
        'ELF': pin((work / 'build/program.so').read_bytes()),
        'object': pin((work / 'build/program.o').read_bytes()),
        'machine_text': pin((work / 'build/program.text').read_bytes()),
        'new_explicit_emits': 1, 'new_shared_compile_entrypoints': 1,
        'native_batches': 1, 'native_calls': 2601, 'native_matched_calls': 2601,
        'native_original_Q16_cases': 2599, 'native_fixed_negative_witnesses': 2,
        'native_action_counts': states['native']['action_counts'],
        'complete_native_report': pin((work / 'native/NATIVE_REPORT.json').read_bytes()),
        'proof_entrypoints': 3, 'solver_checks': 15, 'solver_result_counts': dict(status_count),
        'proofs': proofs, 'positive_full_refinement_proved': False,
        'finite_negative_witnesses_distinguished': ['invalid_return', 'omitted_last_cell_clip'],
        'formal_negative_claim_refuted': ['invalid_return'],
        'UNKNOWN_claims_preserved_without_retry': ['positive', 'omitted_last_cell_clip'],
        'new_model_DP_gradient_world_calls': [0, 0, 0, 0],
        'old_49_op_proof_reused': False, 'live_MCP_or_production_admission': False,
        'scope': 'Exact new 59-op image has finite native qualification; original all-input refinement remains open.',
        'future_runtime_limits_changed': False}
    put(ROOT / 'AGGREGATE.json', aggregate)
    put(ROOT / 'COST_LEDGER.json', cost)
    public = ROOT / 'publication'
    public.mkdir(mode=0o700)
    copied = ['common.py', 'stage.py', 'run_once.py', 'prepare.py', 'finish.py', 'CONTRACT.zh.md',
              'CORE.json', 'NEGATIVE_invalid_return.json', 'NEGATIVE_omitted_last_cell_clip.json',
              'WORKLOAD.json', 'MACHINE_PLAN.json', 'PREPARATION.json', 'ROOT_READONLY_REVIEW.json',
              'MATH_READONLY_REVIEW.json', 'AGGREGATE.json', 'COST_LEDGER.json', 'RESULTS.zh.md']
    for name in copied:
        put(public / name, (ROOT / name).read_bytes())
    projection = dict(protocol)
    projection.pop('output_root')
    projection.update(projection_of=pin((ROOT / 'PROTOCOL.json').read_bytes()),
                      omitted_fields=['output_root'], original_unchanged=True)
    put(public / 'PROTOCOL_PUBLIC.json', projection)
    put(public / 'SOURCE_IDENTITY_PUBLIC.json', {'original_source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'files': freeze['files'], 'compiler': protocol['compiler'], 'compiler_files': freeze['compiler_files'],
        'solver_files': freeze['solver_files'], 'solver_version': freeze['solver_version'],
        'python_executable': freeze['python_executable'], 'linker_executable': freeze['linker_executable'],
        'internal_paths_omitted': True})
    put(public / 'LOADED_SOLVER_IDENTITY.json', (software / 'LOADED_IDENTITY_RESULT.json').read_bytes())
    put(public / 'DEPENDENCY_TRANSFER.json', (software / 'TRANSFER_RESULT.json').read_bytes())
    # Generated numeric code is public; scan its actual bytes before encoding.
    sensitive = [b'/' + b'workspace/', b'/' + b'home/', b'Bearer' + b' ', b'X-Amz-' + b'Signature', b'sig' + b'=']
    for source_name, public_name in [('program.o', 'MACHINE_OBJECT.hex'), ('program.so', 'FINAL_ELF.hex'),
                                     ('program.text', 'MACHINE_TEXT.hex')]:
        raw = (work / 'build' / source_name).read_bytes()
        if any(token in raw for token in sensitive):
            raise ValueError('generated code includes an internal path or token')
        put(public / public_name, (raw.hex() + '\n').encode())
    for label in protocol['stage_order']:
        folder = public / label
        folder.mkdir(mode=0o700)
        put(folder / 'RESULT.json', (work / label / 'RESULT.json').read_bytes())
        if label.startswith('proof_'):
            put(folder / 'PROOF_REPORT.json', (work / label / 'PROOF_REPORT.json').read_bytes())
            (folder / 'queries').mkdir(mode=0o700)
            for p in sorted((work / label / 'queries').iterdir()):
                put(folder / 'queries' / p.name, p.read_bytes())
    # Split sentinel literals so this public scanner does not match itself.
    forbidden = sensitive
    manifest = {'schema': 'hepta-closed59-publication-v1', 'files': [], 'private_raw_data_included': False,
                'native_cases_are_synthetic': True, 'whole_refinement_proved': False}
    prefix = 'experiments/weight/hia_ndu_owner_20261225_7b12/terminal_closed_native_v1/'
    for p in sorted(public.rglob('*')):
        if not p.is_file():
            continue
        raw = p.read_bytes()
        if any(token in raw for token in forbidden):
            raise ValueError('public privacy scan rejected: ' + p.name)
        name = str(p.relative_to(public))
        manifest['files'].append({'path': prefix + name, 'source': str(p), **pin(raw),
            'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()})
    safe_manifest = {**manifest, 'files': [{key: value for key, value in row.items() if key != 'source'} for row in manifest['files']]}
    put(public / 'PUBLIC_MANIFEST.json', safe_manifest)
    raw = (public / 'PUBLIC_MANIFEST.json').read_bytes()
    manifest['files'].append({'path': prefix + 'PUBLIC_MANIFEST.json', 'source': str(public / 'PUBLIC_MANIFEST.json'),
        **pin(raw), 'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()})
    manifest['public_files'] = len(manifest['files'])
    manifest['public_bytes'] = sum(row['bytes'] for row in manifest['files'])
    put(ROOT.parent / 'TERMINAL_CLOSED59_PUBLISH_MANIFEST.json', manifest)
    print(json.dumps({'public_files': manifest['public_files'], 'public_bytes': manifest['public_bytes'],
        'aggregate': pin((ROOT / 'AGGREGATE.json').read_bytes()), 'proof_statuses': expected_proofs,
        'native_calls': 2601, 'solver_checks': 15}, sort_keys=True))


if __name__ == '__main__':
    main()
