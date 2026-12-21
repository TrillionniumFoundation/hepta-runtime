"""Freeze then exercise synthetic RESULT parsing; never import a native worker."""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import os
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from terminal_validation_v2 import (COUNTER_LIMITS, COMPLETE_FIELDS, SOURCE_COUNTS, SCHEMA,
    EXECUTION_KEY, FENV_SCOPE, ARITHMETIC_SCOPE, read_worker_terminal, terminal_admissible)

SHA = '1'*64


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def pin(path):
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def complete():
    return {**COUNTER_LIMITS, 'schema': SCHEMA, 'execution_key': EXECUTION_KEY, 'protocol_sha256': SHA,
        'passed': True, 'failure': None, 'own_CPU_seconds': .25, 'completed_child_CPU_seconds': .5,
        'own_maxrss_KiB': 1, 'child_maxrss_KiB': 1, 'wall_seconds': 1,
        'NDU_quality_admission': False, 'production_admission': False, 'automatic_retry': False,
        'completed_utc': '2026-12-21T12:00:00+00:00', 'kernel_sha256': '2'*64, 'kernel_bytes': 100,
        'native_cases_passed': 105, 'complete_head_batches': 43, 'native_Q49_scores': 1083,
        'argmax_outputs': 361, 'safe_membership_outputs': 361, 'synthetic_inputs_only': True,
        'checkpoint_or_quality_qualification': False, 'fenv_scope': FENV_SCOPE,
        'source_defined_machine_emissions': 2, 'shared_links': 1, 'linker_identity_queries': 1,
        'source_defined_valid_arithmetic_counts': deepcopy(SOURCE_COUNTS),
        'arithmetic_count_scope': ARITHMETIC_SCOPE, 'exact_real_not_floating_Actor_equivalence': True}


def definitions():
    cases = []

    def add(name, obj, schema=False, completed=False, expected_sha=SHA):
        cases.append({'name': name, 'raw': json.dumps(obj, sort_keys=True, allow_nan=True),
            'expected_schema_valid': schema, 'expected_complete': completed, 'expected_protocol_sha256': expected_sha})

    base = complete()
    add('complete', base, True, True)
    partial = {key: deepcopy(value) for key, value in base.items() if key not in COMPLETE_FIELDS}
    partial.update({key: 0 for key in COUNTER_LIMITS})
    partial.update(passed=False, failure={'error': 'synthetic failure', 'traceback': 'synthetic trace'})
    add('partial_valid', partial, True, False)
    partial_intent = deepcopy(partial)
    partial_intent.update(target_call_intents=1, valid_target_calls=1, target_calls_returned=0)
    add('partial_unmatched_intent', partial_intent, True, False)
    for name, obj in [('array', []), ('null', None), ('boolean', True), ('integer', 1), ('string', 'x'), ('empty', {})]:
        add(name, obj)
    for name, raw in [('truncated', '{"passed":'), ('duplicate', '{"passed":true,"passed":true}')]:
        cases.append({'name': name, 'raw': raw, 'expected_schema_valid': False, 'expected_complete': False, 'expected_protocol_sha256': SHA})
    mutations = {
        'passed_integer': ('passed', 1), 'passed_with_failure': ('failure', {'error': 'x', 'traceback': 'y'}),
        'CPU_negative': ('own_CPU_seconds', -1), 'CPU_boolean': ('own_CPU_seconds', False),
        'CPU_nan': ('own_CPU_seconds', float('nan')), 'CPU_infinite': ('own_CPU_seconds', float('inf')),
        'CPU_huge': ('own_CPU_seconds', 10**400), 'RSS_boolean': ('own_maxrss_KiB', True),
        'RSS_negative': ('child_maxrss_KiB', -1), 'naive_timestamp': ('completed_utc', '2026-12-21T12:00:00'),
        'wrong_schema': ('schema', 'other'), 'wrong_key': ('execution_key', 'other'),
        'wrong_protocol_format': ('protocol_sha256', 'Z'*64),
        'kernel_bytes_boolean': ('kernel_bytes', True), 'kernel_bytes_zero': ('kernel_bytes', 0),
        'kernel_bytes_over': ('kernel_bytes', (2 << 20)+1), 'kernel_SHA_bad': ('kernel_sha256', 'abc'),
        'native_cases_wrong': ('native_cases_passed', 103), 'score_count_Q147_only': ('native_Q49_scores', 361),
        'safe_count_boolean': ('safe_membership_outputs', True), 'batches_wrong': ('complete_head_batches', 41),
        'counter_boolean': ('assembly_calls', True), 'counter_negative': ('emission_calls', -1),
        'counter_over': ('target_call_intents', 106), 'return_unmatched': ('target_calls_returned', 103),
        'category_wrong': ('invalid_target_calls', 61), 'unexpected_reference': ('reference_head_evaluations', 1),
        'unexpected_model': ('model_calls', 1), 'production_claim': ('production_admission', True),
        'quality_claim': ('NDU_quality_admission', True), 'retry_claim': ('automatic_retry', True),
        'actual_inputs_claim': ('synthetic_inputs_only', False),
        'floating_Actor_equivalence': ('exact_real_not_floating_Actor_equivalence', False),
        'universal_fenv_claim': ('fenv_scope', 'universal FENV proof'),
        'decode_count_overclaim': ('arithmetic_count_scope', 'all loads instrumented'),
    }
    for name, (key, value) in mutations.items():
        obj = deepcopy(base); obj[key] = value; add(name, obj)
    obj = deepcopy(base); del obj['kernel_bytes']; add('missing_field', obj)
    obj = deepcopy(base); obj['extra'] = 1; add('unexpected_field', obj)
    obj = deepcopy(base); obj['source_defined_valid_arithmetic_counts']['Q49_forms'] = True; add('source_count_boolean', obj)
    obj = deepcopy(base); obj['source_defined_valid_arithmetic_counts']['Q_mantissa_decompositions_for_products'] = 6321; add('unique_word_count_not_decode_count', obj)
    add('wrong_executed_protocol_binding', base, expected_sha='3'*64)
    cases.append({'name': 'missing_file', 'raw': None, 'expected_schema_valid': False,
                  'expected_complete': False, 'expected_protocol_sha256': SHA})
    parents = [
        ('normal', 0, 1, 1, True, None), ('nonzero_exit', 7, 1, 1, False, None),
        ('signal_exit', -6, 1, 1, False, None), ('boolean_exit', False, 1, 1, False, None),
        ('unreaped', None, 1, 1, False, None), ('CPU_missing', 0, None, 1, False, None),
        ('CPU_over', 0, 30.00001, 1, False, None), ('wall_missing', 0, 1, None, False, None),
        ('wall_over', 0, 1, 45.00001, False, None), ('exact_limits', 0, 30, 45, True, None),
        ('terminal_incomplete', 0, 1, 1, False, 'incomplete'), ('parse_error', 0, 1, 1, False, 'parse_error')]
    return cases, parents


def freeze():
    start_cpu, start_wall = time.process_time(), time.monotonic()
    cases, parents = definitions()
    table = save(ROOT/'TERMINAL_CONTROL_CASES_V2.json', {'cases': cases, 'parents': parents})
    protocol = {'execution_key': 'wsp4f65-exact-q147-head-terminal-controls-20261221-v2',
        'input': table, 'source_pins': [pin(ROOT/name) for name in
            ('qualify_terminal_controls_v2.py', 'terminal_validation_v2.py', 'io_support.py')],
        'expected_cases': len(cases), 'expected_parent_checks': len(parents),
        'new_native_or_math_or_model_calls': 0}
    result = save(ROOT/'TERMINAL_CONTROL_PROTOCOL_V2.json', protocol)
    save(ROOT/'TERMINAL_CONTROL_FREEZE_RECEIPT_V2.json', {'protocol': result,
        'CPU_seconds': time.process_time()-start_cpu, 'wall_seconds': time.monotonic()-start_wall})
    print(json.dumps(result))


def run():
    cpu, wall = time.process_time(), time.monotonic()
    raw = (ROOT/'TERMINAL_CONTROL_PROTOCOL_V2.json').read_bytes(); protocol = json.loads(raw)
    for expected in [protocol['input'], *protocol['source_pins']]:
        if pin(Path(expected['path'])) != expected:
            raise RuntimeError('frozen control pin')
    output = ROOT/'terminal_control_v2'; output.mkdir()
    save(output/'CLAIM.json', {'key': protocol['execution_key'], 'protocol_sha256': hashlib.sha256(raw).hexdigest(), 'retry': 0})
    table = json.loads((ROOT/'TERMINAL_CONTROL_CASES_V2.json').read_bytes())
    observations = []; terminal_complete = None
    for case in table['cases']:
        path = output/(case['name']+'.json')
        if case['raw'] is not None:
            with path.open('xb') as stream:
                stream.write(case['raw'].encode()); stream.flush(); os.fsync(stream.fileno())
        actual = read_worker_terminal(path, case['expected_protocol_sha256'])
        if actual['schema_valid'] != case['expected_schema_valid'] or actual['complete'] != case['expected_complete']:
            raise AssertionError(case['name'])
        if not actual['schema_valid'] and (actual['worker_counters'] is not None or actual['work_accounting'] != 'unknown_worker_terminal'):
            raise AssertionError('malformed terminal cannot imply zero work')
        observations.append({'name': case['name'], 'terminal': actual})
        if case['name'] == 'complete':
            terminal_complete = actual
    parent_observations = []
    for name, code, observed_cpu, group_wall, expected, mutation in table['parents']:
        term = deepcopy(terminal_complete)
        if mutation == 'incomplete': term['complete'] = False
        if mutation == 'parse_error': term['result_parse_error'] = 'synthetic error'
        admitted = terminal_admissible(term, code, observed_cpu, group_wall)
        if admitted != expected: raise AssertionError(name)
        parent_observations.append({'name': name, 'admitted': admitted, 'expected': expected})
    if len(observations) != protocol['expected_cases'] or len(parent_observations) != protocol['expected_parent_checks']:
        raise AssertionError('complete fixed control counts')
    result = {'passed': True, 'case_checks': len(observations), 'parent_checks': len(parent_observations),
        'observations': observations, 'parents': parent_observations, 'CPU_seconds': time.process_time()-cpu,
        'wall_seconds': time.monotonic()-wall, 'new_native_or_math_or_model_calls': 0}
    save(output/'RESULT.json', result)
    print(json.dumps({key: result[key] for key in ('passed', 'case_checks', 'parent_checks', 'CPU_seconds', 'wall_seconds', 'new_native_or_math_or_model_calls')}))


if __name__ == '__main__':
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or sys.argv[1:] not in (['--freeze'], ['--run']):
        raise RuntimeError('one isolated explicit control mode')
    freeze() if sys.argv[1] == '--freeze' else run()
