"""Freeze the new exact-dyadic ABI and immutable one-shot execution inputs."""
from pathlib import Path
import ast
import copy
import datetime
import hashlib
import json
import os
import platform
import sys

ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT.parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, root=None):
    raw = path.read_bytes()
    return {'path': str(path.relative_to(root)) if root is not None else str(path),
            'bytes': len(raw), 'sha256': sha(raw)}


def main():
    old_root = WORKSPACE / 'native_f32_box/repo/experiments/weight/hia_f32_box_project_20261221_v1'
    old_raw = (old_root / 'PROTOCOL_FROZEN.json').read_bytes()
    receipt = json.loads((WORKSPACE / 'native_f32_box/native_execution_v1/LAUNCH_RESULT.json').read_text())
    if sha(old_raw) != receipt['protocol_sha256'] or receipt['passed'] is not True:
        raise ValueError('original qualified native protocol')
    old = json.loads(old_raw)
    inputs = ROOT / 'prepared_inputs_v1'
    manifest = json.loads((inputs / 'MANIFEST.json').read_text())
    compiler_root = WORKSPACE / 'native_f32_box/compiler'
    compiler = json.loads((ROOT / 'COMPILER_FROZEN_MANIFEST.json').read_text())
    for item in compiler['files']:
        if pin(compiler_root / item['path'], compiler_root) != item:
            raise ValueError('qualified compiler changed: ' + item['path'])
    source = [pin(p, ROOT / 'source') for p in sorted((ROOT / 'source').iterdir()) if p.is_file()]
    names = ['qualify_box.py', 'launch_once.py', 'io_support.py', 'prepare_inputs_once.py',
             'terminal_validation.py', 'qualify_terminal_controls.py',
             'TERMINAL_CONTROL_PROTOCOL.json', 'TERMINAL_CONTROL_TOOL_RECEIPT.json',
             'freeze_protocol_once.py', 'MATH_AND_ABI_ZH.md', 'SOURCE_ORIGIN.json',
             'COMPILER_FROZEN_MANIFEST.json', 'COMPILER_RESTORATION.json',
             'LAUNCHER_ADAPTATION.json', 'HOST_PREPARATION_EXECUTION_V1.json',
             'SYMBOLIC_EMISSION_V2_RECEIPT.json',
             'SYMBOLIC_EMISSION_V3_RECEIPT.json', 'SYMBOLIC_EMISSION_V4_RECEIPT.json',
             'REVIEW_REMEDIATION.json',
             'preparation_revisions/generate_box_before_isolated_import_fix.py']
    names += [str(path.relative_to(ROOT)) for path in sorted((ROOT / 'terminal_control_execution_v1').glob('*.json'))]
    drivers = [pin(ROOT / name, ROOT) for name in names]
    for path in list((ROOT / 'source').glob('*.py')) + list(ROOT.glob('*.py')):
        ast.parse(path.read_bytes())
    host_paths = {name: Path(value['path']) for name, value in old['host_files'].items()}
    host_paths['python'] = Path(sys.executable).resolve()
    host_paths['original_parameters'] = WORKSPACE / 'neuron_audit/e6_shared_solver/inputs/SHARED_PARAMETERS.f64le'
    host_paths['original_contract_archive'] = WORKSPACE / 'neuron_audit/e6_shared_solver/inputs/SHARED_EXACT_CONTRACT.zip'
    host = {name: pin(path) for name, path in host_paths.items()}
    if 8 not in os.sched_getaffinity(0):
        raise ValueError('previously qualified CPU8 unavailable')
    p = {
        'schema': 'hepta.f64-dyadic128-f32box.native-execution-protocol.v2',
        'execution_key': 'wsp-f64-dyadic128-f32box-native-functional-20261221-4f65-v1',
        'preparation_root': str(ROOT), 'execution_root': str(ROOT / 'native_execution_v1'),
        'compiler_root': str(compiler_root), 'input_root': str(inputs),
        'original_planner_commit': '258afbf8f6df0c2b2a073989154e1eec468e7f82',
        'native_export': 'hia_f64_dyadic128_f32_box_project_v2',
        'generated_source': pin(ROOT / 'source/f64_dyadic128_f32_box_project.hepta', ROOT / 'source'),
        'source_files': source, 'driver_files': drivers, 'compiler_files': compiler['files'],
        'compiler_implementation_sha256': compiler['expected_implementation_sha256'],
        'input_files': [pin(x, inputs) for x in sorted(inputs.iterdir()) if x.is_file()],
        'input_manifest': pin(inputs / 'MANIFEST.json', inputs), 'host_files': host,
        'cpu': 8, 'target_call_cap': 44, 'resource_limits': copy.deepcopy(old['resource_limits']),
        'budget': {
            'symbolic_generation_attempts_already': 4, 'symbolic_generation_completed': 2,
            'symbolic_program_constructions_completed': 3,
            'first_import_failure_before_generation_retained': True,
            'create_only_destination_refusal_retained': True,
            'host_input_preparation_calls_already': 1, 'reference_coordinates_already': 1360,
            'empty_box_references_already': 7, 'host_full196_geometry_checks': 0,
            'assembly_calls': 1, 'top_level_emission_calls': 1, 'wrapper_reemissions': 1,
            'compile_wrapper_calls': 1, 'shared_links': 1, 'linker_version_calls': 1,
            'target_ELF_loads': 1, 'target_entry_calls': 44, 'valid_calls': 4,
            'structural_rejection_calls': 33, 'numeric_empty_box_calls': 7,
            'native_valid_coordinate_outputs': 1360, 'fenv_reads': 132, 'fenv_restores': 44,
            'model_calls': 0, 'head_calls': 0, 'Actor_calls': 0, 'DP_calls': 0, 'NDU_calls': 0,
            'training_updates': 0, 'new_checkpoint_candidates': 0, 'candidate_search_calls': 0,
        },
        'scope': {
            'exact_F64_centers': True, 'exact_unsigned_dyadic128_radii': True,
            'native_R4_qualification': False, 'full196_geometry_remains_separate': True,
            'original147_parameter_queries_only': True, 'new_checkpoint_created': False,
            'NDU_quality_admission': False, 'production_admission': False,
            'old_v1_source_and_receipts_unchanged': True,
            'blind_inputs_read': False, 'real_head_or_body_forward': False,
        },
        'acceptance': {
            'valid_calls': 'Full output equality excluding only bounded search counter word29',
            'structural_rejection_output': 'Complete sentinel unchanged',
            'empty_box_rejection_output': 'Status8; zero completion magic; v2 header and binding; scratch/partial rows not admitted',
            'input_binding_canaries': 'Unchanged',
            'fenv': 'MXCSR and x87 control words unchanged; full snapshots retained',
            'original147': 'Original parent and R3 query words plus original exact radius; no checkpoint or model',
            'finite_query_range': 'Finite F64 value restricted to finite F32 value range',
            'dyadic128_range': '0<=N<2^128,0<=q<=1074,canonical reduced form',
            'worker_terminal': 'Strict schema, finite observed CPU, complete paired counters and normal reap required; malformed/missing data retains raw pin and unknown work',
        },
        'terminal_control_qualification': {
            'protocol': pin(ROOT / 'TERMINAL_CONTROL_PROTOCOL.json', ROOT),
            'result': pin(ROOT / 'terminal_control_execution_v1/RESULT.json', ROOT),
            'synthetic_file_cases': 38, 'missing_and_symlink_cases': 2,
            'parent_admission_guard_cases': 9,
            'assembler_native_model_calls': 0,
        },
        'route': {
            'venue': 'local executor; retained qualified compiler closure',
            'purpose': 'bounded CPU-only native functional qualification',
            'cloud_preference': 'earlier Colab/Kaggle preflight yielded no ready venue; no training/GPU work here',
            'desktop_resources_used': False,
        },
        'host_observation': {
            'platform': platform.platform(), 'python_version': sys.version,
            'affinity_available': sorted(os.sched_getaffinity(0)),
            'free_bytes': os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize,
            'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        },
        'failure_policy': {
            'stop_first_failure': True, 'automatic_retry': False,
            'unknown_terminal': 'read-only reconcile the same execution directory',
            'preserve': 'intents, raw outputs, compiler/linker receipts, counters, usage, failure and protocol',
        },
        'state_at_freeze': 'awaiting independent review; zero assembly/native/model calls',
    }
    if manifest['case_count'] != 44 or manifest['reference_coordinate_evaluations'] != 1360:
        raise ValueError('frozen input scope')
    raw = (json.dumps(p, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    if len(raw) > 131072:
        raise ValueError('protocol exceeds retained launcher bound')
    with (ROOT / 'PROTOCOL_FROZEN.json').open('xb') as f:
        f.write(raw)
    request = {
        'schema': 'hepta.f64-dyadic128-f32box.native-request-template.v2',
        'execution_key': p['execution_key'], 'protocol_sha256': sha(raw),
        'argv': [host['timeout']['path'], '--signal=KILL', '55s', host['python']['path'], '-I', '-S',
                 str(ROOT / 'launch_once.py'), str(ROOT / 'PROTOCOL_FROZEN.json'), sha(raw),
                 p['execution_root']],
        'independent_review': 'An exact final PASS file pin is required before launch',
    }
    with (ROOT / 'REQUEST_TEMPLATE.json').open('x') as f:
        json.dump(request, f, sort_keys=True, indent=2); f.write('\n')
    print(json.dumps({'protocol_sha256': sha(raw), 'protocol_bytes': len(raw),
        'source_files': len(source), 'driver_files': len(drivers),
        'compiler_files': len(compiler['files']), 'input_files': len(p['input_files']),
        'native_calls': 0, 'state': 'awaiting independent review'}))


if __name__ == '__main__':
    main()
