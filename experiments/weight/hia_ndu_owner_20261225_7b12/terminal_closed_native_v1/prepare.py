"""Freeze existing observed values and new stage source; execute no compiler or gate."""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import zipfile

sys.dont_write_bytecode = True
from common import ROOT, pin, put, raw_json, read_json, sync_dir


def main():
    origin = ROOT.parents[1] / 'math' / 'terminal_closed_box_v1'
    compiler = ROOT.parent / 'compiler_62649'
    inputs = ROOT / 'inputs'
    inputs.mkdir(mode=0o700)
    (ROOT / 'state').mkdir(mode=0o700)
    expected = {
        'CORE_65536.json': '260fe01d681a7b2c7fc3082575c4519e0784df347e0d1ff5cfaf62d92cf3c4f1',
        'NEGATIVE_invalid_return.json': 'deaad1c54996fb46e4fe661d583c29955ca29749bb4e44dd8ecb693a094a57b2',
        'NEGATIVE_omitted_last_cell_clip.json': '6ff4059705eb85561aa7aad4214f201ac87eded2a25a375a1e9af9a0d6f5b626',
        'FIXTURES.json': '5b44b25ce83a7f225fb0e8abfcf60901906e13c24e9f46ba68020686b1516f6a',
        'run/DETAILS.jsonl': 'b4a382945ef5b3027bf630406ed2f629a420233a81cb9cdb8da667d60f4ea110',
        'run/RESULT.json': '0b928ed7bcd21ed99f9fc61a1f2471a9f66f775b00f660adf64974a0059fcf12',
        'ROOT_SOURCE_REVIEW.json': '011102dee47b95d630f6863f6fcd8b8fd4752b5ed3cbe3d6a3615c0d2cf816b5',
        'PROTOCOL.json': 'ac8488cbe90152d754c40ff1b85edb91309b2101ec7f3c8e990b63da62326a24',
        'SOURCE_FREEZE.json': 'e9f63ff718fc4ab553743c7b6e8bf483c490b87c5a6d85a32589121bb6f5882a',
    }
    copied = {}
    for name, digest in expected.items():
        raw = (origin / name).read_bytes()
        if pin(raw)['sha256'] != digest:
            raise ValueError('original fixed observation changed: ' + name)
        destination = ('CORE.json' if name == 'CORE_65536.json' else name if name.startswith('NEGATIVE_')
                       else 'inputs/' + name.replace('/', '_'))
        put(ROOT / destination, raw)
        copied[destination] = pin(raw)
    rows = [json.loads(line) for line in (origin / 'run/DETAILS.jsonl').read_bytes().splitlines()]
    fixtures = read_json(origin / 'FIXTURES.json')
    result = read_json(origin / 'run/RESULT.json')
    if (len(rows) != 5680 or len(fixtures) != 5680 or not result['completed'] or
            result['details_sha256'] != expected['run/DETAILS.jsonl']):
        raise ValueError('previous complete synthetic observation missing')
    cases, provenance = [], []
    for index, (row, fixture) in enumerate(zip(rows, fixtures)):
        if row['i'] != index or row['case'] != fixture[:4] or row['family'] != fixture[4]:
            raise ValueError('original row/fixture order changed')
        if fixture[0] != 65536:
            continue
        cases.append({'function': 'gate', 'arguments': fixture[1:4],
                      'expected': {'status': 'returned', 'values': [row['action']]}})
        provenance.append({'static_row': index, 'family': row['family']})
    if len(cases) != 2599:
        raise ValueError('original Q16 subset changed')
    controls = []
    for row in result['negative_controls']:
        if not row['detected']:
            raise ValueError('previous negative witness not observed')
        controls.append({'name': row['name'], 'workload_index': len(cases),
                         'correct_value': row['expected'], 'mutant_value': row['mutant'], 'arguments': row['input']})
        cases.append({'function': 'gate', 'arguments': row['input'],
                      'expected': {'status': 'returned', 'values': [row['expected']]}})
        provenance.append({'negative_witness': row['name']})
    workload = {'schema': 'hepta-closed59-frozen-native-workload-v1', 'cases': cases,
                'provenance': provenance, 'warmup': 0, 'repetitions': 1,
                'expected_values_are_archived_observations': True,
                'new_reference_evaluations_in_preparation': 0, 'negative_control_witnesses': controls}
    put(ROOT / 'WORKLOAD.json', json.dumps(workload, sort_keys=True, separators=(',', ':')).encode())
    core = read_json(ROOT / 'CORE.json')
    if len(core['functions'][0]['blocks'][0]['ops']) != 59:
        raise ValueError('new Core operation inventory changed')
    plan = {'schema': 'hepta.hia.agent.machine-plan.v3',
        'core_sha256': expected['CORE_65536.json'], 'block_order': {'gate': ['entry']},
        'function_order': ['gate'], 'function_alignment': 1, 'value_registers': {},
        'scratch_registers': {'r10': 'r10', 'r11': 'r11'},
        'instruction_selection': {'alu_immediate': 'imm32', 'move_immediate': 'movabs', 'scalar_select': 'cmov_scalar'}}
    put(ROOT / 'MACHINE_PLAN.json', plan)
    identity = read_json(ROOT.parent / 'COMPILER_62649_OWNER_IDENTITY.json')
    compiler_pins = {}
    for name, original in identity['files'].items():
        actual = pin((compiler / name).read_bytes())
        if actual != {key: original[key] for key in ['bytes', 'sha256']}:
            raise ValueError('original compiler is not byte-identical: ' + name)
        compiler_pins[name] = actual
    if len(compiler_pins) != 513 or any(compiler.rglob('*.pyc')):
        raise ValueError('compiler closure/bytecode qualification changed')
    solver = read_json(ROOT.parents[1] / 'math' / 'terminal_lemma_v2' / 'SOURCE_FREEZE.json')['solver_files']
    proof_caps = {'CPU_soft_hard_seconds': [18, 20], 'stage_wall_seconds': 22,
                  'outer_wall_seconds': 27, 'address_space_bytes': 2 * 1024 ** 3,
                  'verifier_total_timeout_ms': 15000, 'max_solver_checks': 5}
    stages = {
        'build': {'CPU_soft_hard_seconds': [30, 35], 'stage_wall_seconds': 40,
                  'outer_wall_seconds': 45, 'address_space_bytes': 1024 ** 3,
                  'compile_shared_deadline_seconds': 30, 'max_linker_processes': 2},
        'native': {'CPU_soft_hard_seconds': [10, 12], 'stage_wall_seconds': 20,
                   'outer_wall_seconds': 25, 'address_space_bytes': 1024 ** 3,
                   'native_child_wall_ms': 10000, 'native_child_CPU_hard_seconds': 10,
                   'native_child_address_space_bytes': 256 * 1024 ** 2},
        'proof_positive': dict(proof_caps), 'proof_invalid_return': dict(proof_caps),
        'proof_omitted_last_cell_clip': dict(proof_caps),
    }
    protocol = {
        'schema': 'hepta-closed59-native-protocol-v1', 'request_id': 'wsp25-7b12-terminal-closed59-native-v1',
        'state': 'frozen_before_any_compilation_native_or_SMT',
        'compiler': identity['provenance'], 'actual_Core_ops': 59, 'unchanged_Core_op_cap': 64,
        'source_Core': pin((ROOT / 'CORE.json').read_bytes()),
        'source_static_qualification': copied['inputs/run_RESULT.json'],
        'root_source_review': copied['inputs/ROOT_SOURCE_REVIEW.json'],
        'machine_plan': pin((ROOT / 'MACHINE_PLAN.json').read_bytes()),
        'selection': 'exact existing cmov_scalar v3 plan; no compiler source change',
        'output_root': '/tmp/wsp-terminal-closed59-native-20261225-7b12-v1',
        'stages': stages, 'stage_order': list(stages), 'automatic_retries': 0,
        'planned': {'new_explicit_emits': 1, 'new_shared_compile_entrypoints': 1,
                    'new_native_batches': 1, 'new_native_calls': 2601,
                    'archived_Q16_cases': 2599, 'archived_fixed_negative_witnesses': 2,
                    'new_proof_entrypoints': 3, 'maximum_new_solver_checks': 15},
        'native_workload': pin((ROOT / 'WORKLOAD.json').read_bytes()),
        'native_warmup': 0, 'native_repetitions': 1,
        'proof_subjects': {
            'positive': {'Core': 'CORE.json', 'expected': 'smt_validated_all_five'},
            'invalid_return': {'Core': 'NEGATIVE_invalid_return.json', 'expected': 'refuted_final_obligation'},
            'omitted_last_cell_clip': {'Core': 'NEGATIVE_omitted_last_cell_clip.json', 'expected': 'refuted_final_obligation'}},
        'proof_contract': {'same_positive_object_and_ELF_for_all_three_claims': True,
            'profile_version': 1, 'new_59_op_program_does_not_inherit_old_49_op_proof': True,
            'unchanged_original_five_obligations': True, 'original_3_ABI_assumptions_only': True,
            'final_refinement_strategy': None, 'timeout_total_per_claim_ms': 15000,
            'UNKNOWN': 'preserve partial report/queries and do not retry, transform or increase timeout',
            'missing_solver': 'reject before stage dispatch; compile/native may proceed independently'},
        'cost_accounting': {'explicit_and_internal_compiler_rederivation_are_distinguished': True,
            'native_timing': 'ctypes plus native call; pure kernel CPU unavailable',
            'five_stage_outer_wall_sum_seconds': 151,
            'five_stage_CPU_hard_sum_seconds': 107,
            'external_native_child_CPU_hard_seconds': 10,
            'two_linker_processes_inherit_build_CPU_hard_seconds_each': 35,
            'launcher_CPU_soft_hard_seconds_each': [5, 40],
            'conservative_process_CPU_hard_sum_including_five_launchers_seconds': 387,
            'observed_ledger': 'stage self plus waited descendants; launcher waited total is inclusive and must not be added again',
            'unknown_cost_on_lost_report': None, 'software_acquisition_cost_is_separate': True},
        'durability': 'Each source+INTENT bundle must have confirmed Library retention before unique DISPATCH. Each stage result is retained before next stage.',
        'source_environment': 'Fail closed if any HEPTA_HIA_ selection is present; do not unset or bypass it. No unbound compiler/solver pyc.',
        'result_scope': 'Offline finite scalar execution and independently attempted exact-image refinement; no live MCP, production owner, quality or speedup claim.',
        'new_model_DP_gradient_world_calls': [0, 0, 0, 0], 'original_sources_and_results_changed': False,
    }
    put(ROOT / 'PROTOCOL.json', protocol)
    names = ['common.py', 'stage.py', 'run_once.py', 'prepare.py', 'CONTRACT.zh.md', 'PROTOCOL.json',
             'WORKLOAD.json', 'MACHINE_PLAN.json'] + list(copied)
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_text(), filename=name)
    linker = Path(shutil.which('ld')).resolve(strict=True)
    freeze = {'schema': 'hepta-closed59-native-source-freeze-v1',
        'files': {name: pin((ROOT / name).read_bytes()) for name in sorted(names)},
        'compiler_root': str(compiler), 'compiler_files': compiler_pins,
        'compiler_identity': pin((ROOT.parent / 'COMPILER_62649_OWNER_IDENTITY.json').read_bytes()),
        'solver_root': '/tmp/wsp-terminal-closed59-solver-20261225-7b12/deps',
        'solver_version': '4.15.4', 'solver_files': solver,
        'python_executable': pin(Path(sys.executable).resolve().read_bytes()),
        'linker': str(linker), 'linker_executable': pin(linker.read_bytes()),
        'new_compiler_native_solver_calls_already_executed': [0, 0, 0]}
    put(ROOT / 'SOURCE_FREEZE.json', freeze)
    archive = ROOT / 'WSP_20261225_closed59_native_source.private.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name in sorted(names + ['SOURCE_FREEZE.json']):
                z.writestr(name, (ROOT / name).read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    sync_dir(ROOT)
    receipt = {'schema': 'hepta-closed59-native-preparation-v1',
        'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
        'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
        'source_archive': pin(archive.read_bytes()), 'new_compiler_native_solver_calls': [0, 0, 0],
        'native_cases_prepared': len(cases), 'compiler_files_verified': len(compiler_pins),
        'archived_families': dict(Counter(x['family'] for x in provenance if 'family' in x)),
        'root_review_required_before_execution': True}
    put(ROOT / 'PREPARATION.json', receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
