"""Synthetic receipt/parser tests only; never launches or imports the worker."""
import copy
import datetime
import json
import os
from pathlib import Path
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from io_support import canonical, need, parse, pin_read, sha, write_new
from terminal_validation import (COUNTER_LIMITS, SOURCE_COUNTS, SCHEMA, FENV_SCOPE,
                                 read_worker_terminal, terminal_admissible)


def complete_fixture():
    return {**COUNTER_LIMITS, 'schema': SCHEMA, 'passed': True, 'failure': None,
        'own_CPU_seconds': 1.0, 'completed_child_CPU_seconds': 0.1,
        'own_maxrss_KiB': 1024, 'child_maxrss_KiB': 512, 'wall_seconds': 2.0,
        'NDU_quality_admission': False, 'production_admission': False,
        'automatic_retry': False, 'completed_utc': '2026-12-21T00:00:00+00:00',
        'kernel_sha256': '107fb9f351f9858162cc3024171357cc6322ced4006c85711c12e81a15595851', 'kernel_bytes': 50936, 'native_cases_passed': 2,
        'native_coordinate_outputs': 392, 'complete_norm_outputs': 2,
        'within_radius4_outputs': 2, 'outside_radius4_outputs': 0,
        'existing_actual_artifacts_only': True, 'checkpoint_or_quality_qualification': False,
        'fenv_scope': FENV_SCOPE, 'source_defined_machine_emissions': 0,
        'shared_links': 0, 'linker_identity_queries': 0,
        'source_defined_full196_arithmetic_counts': dict(SOURCE_COUNTS)}


def file_cases():
    good = complete_fixture()
    partial = {key: 0 for key in COUNTER_LIMITS}
    partial.update({key: good[key] for key in ('schema', 'own_CPU_seconds', 'completed_child_CPU_seconds',
        'own_maxrss_KiB', 'child_maxrss_KiB', 'wall_seconds', 'NDU_quality_admission',
        'production_admission', 'automatic_retry', 'completed_utc')})
    partial.update(passed=False, failure={'error': 'synthetic failure', 'traceback': 'synthetic preserved trace'})
    cases = [('complete', good, True, True), ('partial-failure', partial, True, False)]
    for name, value in [('null', None), ('array', []), ('string', 'x'), ('boolean', True), ('integer', 0), ('empty-object', {})]:
        cases.append((name, value, False, False))
    changes = [
        ('passed-integer', 'passed', 1), ('passed-with-failure', 'failure', {'error': 'x', 'traceback': 'x'}),
        ('wrong-schema', 'schema', 'other'), ('cpu-boolean', 'own_CPU_seconds', True),
        ('cpu-negative', 'own_CPU_seconds', -1), ('cpu-nan', 'own_CPU_seconds', float('nan')),
        ('cpu-infinite', 'own_CPU_seconds', float('inf')), ('cpu-huge', 'own_CPU_seconds', 10 ** 400),
        ('rss-boolean', 'own_maxrss_KiB', True), ('counter-boolean', 'assembly_calls', True),
        ('counter-negative', 'assembly_calls', -1), ('counter-over', 'assembly_calls', 2),
        ('unmatched-return', 'target_calls_returned', 1), ('wrong-category', 'valid_target_calls', 1),
        ('unmatched-binding', 'host_binding_returns', 1), ('unexpected-reference', 'reference_norm_evaluations', 1),
        ('unexpected-model', 'model_calls', 1), ('wrong-native-count', 'native_cases_passed', 1),
        ('Q147-only-coordinate-count', 'native_coordinate_outputs', 294),
        ('no-complete-norms', 'complete_norm_outputs', 0), ('wrong-within-count', 'within_radius4_outputs', 1),
        ('wrong-outside-count', 'outside_radius4_outputs', 1), ('synthetic-input-claim', 'existing_actual_artifacts_only', False),
        ('production-claim', 'production_admission', True), ('quality-claim', 'checkpoint_or_quality_qualification', True),
        ('kernel-size-boolean', 'kernel_bytes', True), ('kernel-SHA-invalid', 'kernel_sha256', 'z' * 64),
        ('kernel-SHA-other-valid', 'kernel_sha256', '0' * 64),
        ('kernel-size-other-valid', 'kernel_bytes', 50935),
        ('unexpected-JSON-reparse', 'actual_model_JSON_parses', 1),
        ('unexpected-head-extraction', 'head_extractions', 1),
        ('unexpected-lift-repeat', 'existing_F32_lift_word_checks', 1),
        ('source-count-boolean', 'source_defined_full196_arithmetic_counts', {**SOURCE_COUNTS, 'coordinates': True}),
        ('naive-timestamp', 'completed_utc', '2026-12-21T00:00:00'), ('overclaimed-fenv', 'fenv_scope', 'all IEEE environments proven'),
    ]
    for name, key, value in changes:
        record = copy.deepcopy(good); record[key] = value; cases.append((name, record, False, False))
    missing = copy.deepcopy(good); del missing['target_calls_returned']
    extra = copy.deepcopy(good); extra['undeclared'] = 1
    no_failure = copy.deepcopy(partial); no_failure['failure'] = None
    reversed_pair = copy.deepcopy(partial); reversed_pair['host_binding_returns'] = 1
    cases.extend([('missing-field', missing, False, False), ('unexpected-field', extra, False, False),
                  ('partial-without-failure', no_failure, False, False), ('return-before-intent', reversed_pair, False, False)])
    return cases


def main():
    raw = (ROOT / 'TERMINAL_CONTROL_PROTOCOL.json').read_bytes(); contract = parse(raw)
    for item in contract['source_pins']:
        pin_read(ROOT, item)
    run = ROOT / 'terminal_control_execution_v1'; run.mkdir(mode=0o700, exist_ok=False)
    write_new(run / 'CLAIM.json', canonical({'key': contract['execution_key'], 'protocol_sha256': sha(raw),
        'synthetic_receipts_only': True, 'automatic_retry': False}) + b'\n')
    start, cpu = time.monotonic(), time.process_time()
    results = []; parent_cases = []
    report = {'schema': 'hepta.full196-r4.artifact-interop-terminal-controls.v1', 'passed': False,
        'protocol_sha256': sha(raw), 'synthetic_receipts_only': True,
        'native_calls': 0, 'compiler_calls': 0, 'norm_reference_calls': 0, 'model_calls': 0}
    try:
        cases = file_cases()
        need([item[0] for item in cases] == contract['json_case_names'], 'fixed control case names')
        for name, value, schema_valid, complete in cases:
            path = run / (name + '.json')
            # Deliberate nonfinite JSON tokens exercise the terminal reader.
            blob = json.dumps(value, sort_keys=True, allow_nan=True).encode() + b'\n'
            write_new(path, blob)
            terminal = read_worker_terminal(path)
            need(terminal['schema_valid'] is schema_valid and terminal['complete'] is complete, 'correct synthetic terminal decision:' + name)
            need(terminal['raw_pin']['sha256'] == sha(blob), 'raw terminal bytes retained')
            if not schema_valid:
                need(terminal['worker_counters'] is None and terminal['work_accounting'] == 'unknown_worker_terminal'
                     and terminal['result_parse_error'], 'malformed receipt must preserve unknown work')
            results.append({'name': name, 'schema_valid': schema_valid, 'complete': complete,
                            'raw_sha256': sha(blob), 'error': terminal['result_parse_error']})
        for name, blob in [('truncated', b'{"passed":'), ('duplicate-key', b'{"passed":true,"passed":false}')]:
            path = run / (name + '.json'); write_new(path, blob)
            terminal = read_worker_terminal(path)
            need(not terminal['schema_valid'] and terminal['result_parse_error']
                 and terminal['raw_pin']['sha256'] == sha(blob) and terminal['worker_counters'] is None, 'malformed raw preservation')
            results.append({'name': name, 'schema_valid': False, 'complete': False, 'raw_sha256': sha(blob), 'error': terminal['result_parse_error']})
        for name in ('absent', 'symlink'):
            path = run / (name + '.json')
            if name == 'symlink':
                path.symlink_to('complete.json')
            terminal = read_worker_terminal(path)
            need(not terminal['schema_valid'] and terminal['raw_pin'] is None
                 and terminal['result_parse_error'] and terminal['worker_counters'] is None, 'unreadable output is unknown')
            results.append({'name': name, 'schema_valid': False, 'complete': False, 'raw_sha256': None, 'error': terminal['result_parse_error']})
        normal = read_worker_terminal(run / 'complete.json')
        trials = [('normal', 0, 1.1, 2.0, True), ('nonzero-exit', 1, 1.1, 2.0, False),
                  ('missing-reap', None, 1.1, 2.0, False), ('boolean-exit', False, 1.1, 2.0, False),
                  ('CPU-over-budget', 0, 30.1, 2.0, False), ('CPU-nan', 0, float('nan'), 2.0, False),
                  ('CPU-negative', 0, -1, 2.0, False), ('CPU-missing', 0, None, 2.0, False),
                  ('wall-over-budget', 0, 1.1, 45.1, False), ('wall-missing', 0, 1.1, None, False),
                  ('worker-CPU-over-budget', 0, 1.1, 2.0, False)]
        for name, returncode, observed_cpu, wall, expected in trials:
            terminal = copy.deepcopy(normal)
            if name == 'worker-CPU-over-budget':
                terminal['worker_CPU_seconds'] = 30.1
            accepted = terminal_admissible(terminal, returncode, observed_cpu, wall)
            need(accepted is expected, 'parent refusal: ' + name)
            parent_cases.append({'name': name, 'admitted': accepted})
        need(len(results) == contract['terminal_case_count'] and len(parent_cases) == 11, 'fixed total control scope')
        report.update(passed=True, terminal_cases=results, parent_admission_cases=parent_cases,
                      checks=len(results) + len(parent_cases), source_pins_unchanged=True)
        for item in contract['source_pins']:
            pin_read(ROOT, item)
    except BaseException as error:
        report['failure'] = {'error': repr(error), 'traceback': traceback.format_exc(),
                             'completed_terminal_cases': results, 'completed_parent_cases': parent_cases}
    finally:
        report.update(own_CPU_seconds=time.process_time() - cpu, wall_seconds=time.monotonic() - start,
                      completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      final_receipt_write_cost_not_included=True)
        write_new(run / 'RESULT.json', canonical(report) + b'\n')
        print(json.dumps({'passed': report['passed'], 'checks': report.get('checks'),
                          'own_CPU_seconds': report['own_CPU_seconds'], 'failure': report.get('failure')}))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
