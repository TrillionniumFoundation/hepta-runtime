"""One bounded synthetic file/schema check; no compiler, ELF, model or worker fork."""

from pathlib import Path
import copy
import hashlib
import json
import os
import resource
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT))
from io_support import canonical, need, parse, pin_read, sha, stable_read, write_new
from terminal_validation import (
    BASE_FIELDS, COUNTER_LIMITS, FENV_SCOPE, SCHEMA, read_worker_terminal, terminal_admissible,
)


def complete_payload():
    return {
        **COUNTER_LIMITS, 'schema': SCHEMA, 'passed': True, 'failure': None,
        'own_CPU_seconds': .1, 'completed_child_CPU_seconds': .2,
        'own_maxrss_KiB': 100, 'child_maxrss_KiB': 50, 'wall_seconds': .4,
        'NDU_quality_admission': False, 'production_admission': False,
        'automatic_retry': False, 'completed_utc': '2026-12-21T09:00:00+00:00',
        'kernel_sha256': '0'*64, 'kernel_bytes': 50000, 'native_cases_passed': 44,
        'native_coordinate_outputs': 1360, 'native_search_steps': 120000,
        'original147_parameter_outputs': [
            {'name': 'original147-parent-query', 'stored_words_sha256': '1'*64},
            {'name': 'original147-R3-query', 'stored_words_sha256': '2'*64}],
        'original_exact_center_and_radius_used': True, 'checkpoint_or_quality_qualification': False,
        'fenv_scope': FENV_SCOPE, 'source_defined_machine_emissions': 2,
        'shared_links': 1, 'linker_identity_queries': 1,
    }


def all_cases():
    valid = complete_payload()
    cases = [('complete', canonical(valid), True, True)]
    changes = [
        ('cpu_boolean', 'own_CPU_seconds', True),
        ('cpu_negative', 'own_CPU_seconds', -.1),
        ('cpu_nan', 'own_CPU_seconds', float('nan')),
        ('cpu_infinite', 'completed_child_CPU_seconds', float('inf')),
        ('cpu_string', 'own_CPU_seconds', '.1'),
        ('cpu_huge_integer', 'own_CPU_seconds', 10**1000),
        ('wall_negative', 'wall_seconds', -1),
        ('wall_boolean', 'wall_seconds', False),
        ('counter_boolean', 'target_calls_returned', True),
        ('counter_negative', 'fegetenv_call_intents', -1),
        ('unmatched_return', 'target_call_intents', 43),
        ('unmatched_intent', 'target_calls_returned', 43),
        ('incomplete_fenv', 'fegetenv_calls_returned', 131),
        ('incomplete_restore', 'fesetenv_calls_returned', 43),
        ('wrong_category', 'empty_target_calls', 6),
        ('wrong_schema', 'schema', 'old-or-foreign-schema'),
        ('contradictory_failure', 'failure', {'error': 'x', 'traceback': 'y'}),
        ('passed_integer', 'passed', 1),
        ('unexpected_model', 'model_calls', 1),
        ('unexpected_field', 'foreign_result', 'not-in-this-schema'),
        ('production_claim', 'production_admission', True),
        ('kernel_size_boolean', 'kernel_bytes', True),
        ('wrong_kernel_sha', 'kernel_sha256', 'AB'*32),
        ('missing_outputs', 'original147_parameter_outputs', []),
        ('wrong_coordinate_count', 'native_coordinate_outputs', 1359),
        ('unbounded_search_steps', 'native_search_steps', 96*1368+1),
        ('wrong_fenv_scope', 'fenv_scope', 'all-fenv-proven'),
        ('naive_timestamp', 'completed_utc', '2026-12-21T09:00:00'),
    ]
    for name, key, value in changes:
        changed = copy.deepcopy(valid); changed[key] = value
        cases.append((name, json.dumps(changed, sort_keys=True).encode(), False, False))
    missing = copy.deepcopy(valid); del missing['own_CPU_seconds']
    cases.append(('missing_cpu', canonical(missing), False, False))
    for name, raw in [('truncated', b'{"schema":'), ('array', b'[]'), ('null', b'null'),
                      ('string', b'"not-an-object"'), ('empty', b''),
                      ('duplicate_key', b'{"schema":"a","schema":"b"}')]:
        cases.append((name, raw, False, False))
    partial = {k: v for k, v in valid.items() if k in BASE_FIELDS}
    partial.update({k: 0 for k in COUNTER_LIMITS})
    partial.update(passed=False, failure={'error': 'synthetic pre-assembly refusal', 'traceback': 'synthetic'})
    cases.append(('valid_partial_failure', canonical(partial), True, False))
    partial_no_reason = copy.deepcopy(partial); partial_no_reason['failure'] = None
    cases.append(('partial_without_failure', canonical(partial_no_reason), False, False))
    return cases


def main(protocol_path, protocol_sha):
    started = time.monotonic(); cpu = time.process_time()
    raw = stable_read(protocol_path, 65536)
    need(sha(raw) == protocol_sha, 'frozen control protocol')
    protocol = parse(raw)
    for item in protocol['sources']:
        pin_read(ROOT, item)
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = Path(protocol['output'])
    out.mkdir(mode=0o700, exist_ok=False)
    write_new(out/'CLAIM.json', canonical({'key': protocol['key'], 'protocol_sha256': protocol_sha,
                                        'synthetic_only': True})+b'\n')
    records = []; failure = None
    try:
        cases = all_cases()
        need([x[0] for x in cases] == protocol['file_case_names'], 'precommitted synthetic file cases')
        for name, raw_case, schema_ok, complete in cases:
            path = out/(name+'.json')
            write_new(path, raw_case)
            terminal = read_worker_terminal(path)
            admitted = terminal_admissible(terminal, 0, .35, .5)
            need(terminal['schema_valid'] == schema_ok and terminal['complete'] == complete,
                 'expected schema result: ' + name)
            need(admitted == complete, 'expected admission result: ' + name)
            if not schema_ok:
                need(terminal['worker_counters'] is None and terminal['worker_CPU_seconds'] is None
                     and terminal['result_parse_error'] is not None, 'malformed work remains unknown')
            need(terminal['raw_pin']['sha256'] == hashlib.sha256(raw_case).hexdigest(), 'raw failure bytes retained')
            records.append({'case': name, 'schema_valid': schema_ok, 'complete': complete,
                            'admitted': admitted, 'raw_sha256': terminal['raw_pin']['sha256'],
                            'parse_error': terminal['result_parse_error'],
                            'work_accounting': terminal['work_accounting']})
        missing = read_worker_terminal(out/'missing.json')
        need(not missing['schema_valid'] and missing['raw_pin'] is None
             and missing['worker_counters'] is None and missing['result_parse_error'] is not None,
             'missing terminal remains unknown')
        (out/'linked.json').symlink_to(out/'complete.json')
        linked = read_worker_terminal(out/'linked.json')
        need(not linked['schema_valid'] and linked['worker_counters'] is None,
             'symlink terminal refused')
        (out/'linked.json').unlink()
        # These evaluate the actual parent admission helper, with no child process.
        terminal = read_worker_terminal(out/'complete.json')
        guards = [(1, .35, .5), (None, .35, .5), (0, None, .5), (0, 31, .5),
                  (0, .35, None), (0, .35, 46), (0, True, .5), (0, .35, float('nan')),
                  (False, .35, .5)]
        for returncode, observed_cpu, wall in guards:
            need(not terminal_admissible(terminal, returncode, observed_cpu, wall),
                 'normal reap and both resource observations are required')
        for item in protocol['sources']:
            pin_read(ROOT, item)
    except BaseException as error:
        failure = repr(error)
        raise
    finally:
        result = {'schema': 'hepta.native-dyadic128.synthetic-terminal-controls.v1',
                  'protocol_sha256': protocol_sha, 'passed': failure is None,
                  'failure': failure, 'file_results': records,
                  'missing_and_symlink_cases_completed': 2 if failure is None else None,
                  'parent_admission_guard_cases_completed': 9 if failure is None else None,
                  'synthesized_native_count_fields_are_not_executions': True,
                  'actual_native_calls': 0, 'actual_assembler_calls': 0,
                  'actual_model_calls': 0, 'actual_worker_forks': 0,
                  'CPU_seconds': time.process_time()-cpu,
                  'wall_seconds': time.monotonic()-started}
        write_new(out/'RESULT.json', canonical(result)+b'\n')
        print(json.dumps({k: v for k, v in result.items() if k != 'file_results'}, sort_keys=True))


if __name__ == '__main__':
    need(len(sys.argv) == 3, 'control protocol path and SHA')
    main(*sys.argv[1:])
