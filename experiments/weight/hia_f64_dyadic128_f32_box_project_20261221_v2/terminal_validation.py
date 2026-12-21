"""Strict terminal accounting for the fixed 44-call native functional gate."""

import datetime
import math

from io_support import need, parse, sha, stable_read


COUNTER_LIMITS = {
    'assembly_calls': 1, 'emission_calls': 1, 'compile_wrapper_calls': 1,
    'target_ELF_load_intents': 1, 'target_ELF_loads_returned': 1,
    'target_call_intents': 44, 'target_calls_returned': 44,
    'valid_target_calls': 4, 'invalid_target_calls': 40, 'empty_target_calls': 7,
    'fegetenv_call_intents': 132, 'fegetenv_calls_returned': 132,
    'fesetenv_call_intents': 44, 'fesetenv_calls_returned': 44,
    'process_global_handle_acquisitions': 1,
    'reference_projection_evaluations': 0, 'fixture_constructor_calls': 0,
    'model_calls': 0, 'training_steps': 0, 'Actor_calls': 0, 'DP_calls': 0,
    'NDU_calls': 0, 'checkpoint_candidates': 0, 'weight_edits': 0,
    'candidate_search_calls': 0,
}
BASE_FIELDS = set(COUNTER_LIMITS) | {
    'schema', 'passed', 'failure', 'own_CPU_seconds', 'completed_child_CPU_seconds',
    'own_maxrss_KiB', 'child_maxrss_KiB', 'wall_seconds', 'NDU_quality_admission',
    'production_admission', 'automatic_retry', 'completed_utc',
}
COMPLETE_FIELDS = {
    'kernel_sha256', 'kernel_bytes', 'native_cases_passed', 'native_coordinate_outputs',
    'native_search_steps', 'original147_parameter_outputs',
    'original_exact_center_and_radius_used', 'checkpoint_or_quality_qualification',
    'fenv_scope', 'source_defined_machine_emissions', 'shared_links', 'linker_identity_queries',
}
PAIR_FIELDS = [
    ('target_ELF_load_intents', 'target_ELF_loads_returned'),
    ('target_call_intents', 'target_calls_returned'),
    ('fegetenv_call_intents', 'fegetenv_calls_returned'),
    ('fesetenv_call_intents', 'fesetenv_calls_returned'),
]
SCHEMA = 'hepta.f64-dyadic128-f32box.native-qualification.v2'
FENV_SCOPE = 'observed MXCSR and x87 control word equality only; full snapshots retained'


def nonnegative_integer(value):
    return type(value) is int and value >= 0


def finite_nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def sha_word(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def validate_worker(worker):
    need(type(worker) is dict, 'worker RESULT must be an object')
    need(worker.get('schema') == SCHEMA, 'worker result schema')
    need(type(worker.get('passed')) is bool, 'worker passed is boolean')
    passed = worker['passed']
    expected = BASE_FIELDS | (COMPLETE_FIELDS if passed else set())
    need(set(worker) == expected, 'complete known worker result fields')
    failure = worker['failure']
    if passed:
        need(failure is None, 'passed worker cannot carry a failure')
    else:
        need(type(failure) is dict and set(failure) == {'error', 'traceback'}
             and all(isinstance(failure[k], str) and failure[k] for k in failure),
             'failed worker must retain its exception')
    for name in ('own_CPU_seconds', 'completed_child_CPU_seconds', 'wall_seconds'):
        need(finite_nonnegative(worker[name]), 'finite nonnegative ' + name)
    need(math.isfinite(worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds']),
         'finite completed worker CPU sum')
    for name in ('own_maxrss_KiB', 'child_maxrss_KiB'):
        need(nonnegative_integer(worker[name]), 'nonnegative integer ' + name)
    for name in ('NDU_quality_admission', 'production_admission', 'automatic_retry'):
        need(worker[name] is False, 'no undeclared admission or retry')
    stamp = worker['completed_utc']
    need(isinstance(stamp, str), 'worker completion timestamp string')
    parsed = datetime.datetime.fromisoformat(stamp)
    need(parsed.tzinfo is not None and parsed.utcoffset() == datetime.timedelta(0),
         'worker timestamp is timezone-aware UTC')
    for name, cap in COUNTER_LIMITS.items():
        need(nonnegative_integer(worker[name]) and worker[name] <= cap,
             'bounded nonnegative integer ' + name)
    for intent, returned in PAIR_FIELDS:
        need(worker[returned] <= worker[intent], 'return cannot precede intent: ' + returned)
    need(worker['valid_target_calls'] + worker['invalid_target_calls'] == worker['target_call_intents'],
         'case categories cover target intents')
    need(worker['empty_target_calls'] <= worker['invalid_target_calls'], 'empty calls are a subset of invalid calls')
    if passed:
        need(all(worker[k] == cap for k, cap in COUNTER_LIMITS.items()),
             'passed worker requires complete fixed counts and paired returns')
        exact = {'native_cases_passed': 44, 'native_coordinate_outputs': 1360,
                 'source_defined_machine_emissions': 2, 'shared_links': 1,
                 'linker_identity_queries': 1}
        for name, value in exact.items():
            need(type(worker[name]) is int and worker[name] == value, 'fixed completed ' + name)
        # The frozen inputs have 1,360 valid plus eight attempted empty-case coordinates.
        need(nonnegative_integer(worker['native_search_steps'])
             and 0 < worker['native_search_steps'] <= 96 * 1368, 'bounded total native search steps')
        need(nonnegative_integer(worker['kernel_bytes']) and 0 < worker['kernel_bytes'] <= 2 << 20,
             'bounded native kernel size')
        need(sha_word(worker['kernel_sha256']), 'native kernel SHA identity')
        need(worker['original_exact_center_and_radius_used'] is True
             and worker['checkpoint_or_quality_qualification'] is False,
             'parameter-only functional scope')
        need(worker['fenv_scope'] == FENV_SCOPE, 'observed floating environment scope')
        entries = worker['original147_parameter_outputs']
        need(type(entries) is list and len(entries) == 2, 'two original147 output identities')
        for entry, name in zip(entries, ('original147-parent-query', 'original147-R3-query')):
            need(type(entry) is dict and set(entry) == {'name', 'stored_words_sha256'}
                 and entry['name'] == name and sha_word(entry['stored_words_sha256']),
                 'original147 output name and SHA')
    return worker


def read_worker_terminal(path):
    """Always retain parse failure as unknown work; never manufacture zero counts."""
    terminal = {'worker': None, 'raw_pin': None, 'result_parse_error': None,
                'schema_valid': False, 'complete': False, 'worker_CPU_seconds': None,
                'worker_counters': None, 'work_accounting': 'unknown_worker_terminal'}
    try:
        raw = stable_read(path, 131072)
        terminal['raw_pin'] = {'path': 'worker/RESULT.json', 'bytes': len(raw), 'sha256': sha(raw)}
        worker = validate_worker(parse(raw))
        terminal.update(worker=worker, schema_valid=True, complete=worker['passed'],
                        worker_CPU_seconds=worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds'],
                        worker_counters={k: worker[k] for k in COUNTER_LIMITS},
                        work_accounting=('complete_result_and_paired_counters' if worker['passed']
                                         else 'partial_valid_worker_result'))
    except Exception as error:
        terminal['result_parse_error'] = type(error).__name__ + ': ' + str(error)
    return terminal


def terminal_admissible(terminal, returncode, observed_cpu, group_wall):
    return bool(terminal['schema_valid'] and terminal['complete']
                and terminal['result_parse_error'] is None and type(returncode) is int and returncode == 0
                and finite_nonnegative(observed_cpu) and observed_cpu <= 30
                and finite_nonnegative(terminal['worker_CPU_seconds'])
                and terminal['worker_CPU_seconds'] <= 30
                and finite_nonnegative(group_wall) and group_wall <= 45)
