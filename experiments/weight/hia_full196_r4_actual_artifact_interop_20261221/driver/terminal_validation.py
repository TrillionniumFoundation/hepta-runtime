"""Strict terminal accounting for two fixed existing-artifact full196 R4 calls."""
import datetime
import math
from io_support import need, parse, sha, stable_read

COUNTER_LIMITS = {
    "assembly_calls": 0,
    "emission_calls": 0,
    "compile_wrapper_calls": 0,
    "target_ELF_load_intents": 1,
    "target_ELF_loads_returned": 1,
    "target_call_intents": 2,
    "target_calls_returned": 2,
    "valid_target_calls": 2,
    "invalid_target_calls": 0,
    "host_binding_intents": 2,
    "host_binding_returns": 2,
    "fegetenv_call_intents": 6,
    "fegetenv_calls_returned": 6,
    "fesetenv_call_intents": 2,
    "fesetenv_calls_returned": 2,
    "process_global_handle_acquisitions": 1,
    "reference_norm_evaluations": 0,
    "fixture_constructor_calls": 0,
    "actual_model_JSON_parses": 0,
    "head_extractions": 0,
    "existing_F32_lift_word_checks": 0,
    "model_calls": 0,
    "training_steps": 0,
    "Actor_calls": 0,
    "DP_calls": 0,
    "NDU_calls": 0,
    "checkpoint_candidates": 0,
    "weight_edits": 0,
    "candidate_search_calls": 0
}

BASE_FIELDS = set(COUNTER_LIMITS) | {
    'schema', 'passed', 'failure', 'own_CPU_seconds', 'completed_child_CPU_seconds',
    'own_maxrss_KiB', 'child_maxrss_KiB', 'wall_seconds', 'NDU_quality_admission',
    'production_admission', 'automatic_retry', 'completed_utc',
}
COMPLETE_FIELDS = {
    'kernel_sha256', 'kernel_bytes', 'native_cases_passed', 'native_coordinate_outputs',
    'complete_norm_outputs', 'within_radius4_outputs', 'outside_radius4_outputs',
    'existing_actual_artifacts_only', 'checkpoint_or_quality_qualification',
    'fenv_scope', 'source_defined_machine_emissions', 'shared_links', 'linker_identity_queries',
    'source_defined_full196_arithmetic_counts',
}
PAIR_FIELDS = [
    ('target_ELF_load_intents', 'target_ELF_loads_returned'),
    ('target_call_intents', 'target_calls_returned'),
    ('host_binding_intents', 'host_binding_returns'),
    ('fegetenv_call_intents', 'fegetenv_calls_returned'),
    ('fesetenv_call_intents', 'fesetenv_calls_returned'),
]
SCHEMA = 'hepta.full196-f64-r4.existing-artifact-interop.v1'
FENV_SCOPE = 'observed MXCSR and x87 control word equality only; full snapshots retained'
SOURCE_COUNTS = {'coordinates': 392, 'u53_products': 1176,
                 'u64_small_multiplications': 4704, 'wide_limb_iterations': 77616}


def nonnegative_integer(value):
    return type(value) is int and value >= 0


def finite_nonnegative(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    except (ValueError, OverflowError):
        return False


def sha_word(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def validate_worker(worker):
    need(type(worker) is dict, 'worker RESULT must be an object')
    need(worker.get('schema') == SCHEMA, 'worker result schema')
    need(type(worker.get('passed')) is bool, 'worker passed is boolean')
    passed = worker['passed']
    need(set(worker) == BASE_FIELDS | (COMPLETE_FIELDS if passed else set()), 'complete known worker result fields')
    failure = worker['failure']
    if passed:
        need(failure is None, 'passed worker cannot carry a failure')
    else:
        need(type(failure) is dict and set(failure) == {'error', 'traceback'}
             and all(isinstance(failure[k], str) and failure[k] for k in failure), 'failed worker must retain exception')
    for name in ('own_CPU_seconds', 'completed_child_CPU_seconds', 'wall_seconds'):
        need(finite_nonnegative(worker[name]), 'finite nonnegative ' + name)
    need(finite_nonnegative(worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds']), 'finite completed worker CPU sum')
    for name in ('own_maxrss_KiB', 'child_maxrss_KiB'):
        need(nonnegative_integer(worker[name]), 'nonnegative integer ' + name)
    for name in ('NDU_quality_admission', 'production_admission', 'automatic_retry'):
        need(worker[name] is False, 'no undeclared admission or retry')
    stamp = worker['completed_utc']
    need(isinstance(stamp, str), 'worker completion timestamp string')
    parsed = datetime.datetime.fromisoformat(stamp)
    need(parsed.tzinfo is not None and parsed.utcoffset() == datetime.timedelta(0), 'worker timestamp is aware UTC')
    for name, cap in COUNTER_LIMITS.items():
        need(nonnegative_integer(worker[name]) and worker[name] <= cap, 'bounded nonnegative integer ' + name)
    for intent, returned in PAIR_FIELDS:
        need(worker[returned] <= worker[intent], 'return cannot precede intent: ' + returned)
    need(worker['valid_target_calls'] + worker['invalid_target_calls'] == worker['target_call_intents'], 'case categories cover intents')
    if passed:
        need(all(worker[k] == cap for k, cap in COUNTER_LIMITS.items()), 'complete fixed counters and paired returns')
        exact = {'native_cases_passed': 2, 'native_coordinate_outputs': 392,
                 'complete_norm_outputs': 2, 'within_radius4_outputs': 2,
                 'outside_radius4_outputs': 0, 'source_defined_machine_emissions': 0,
                 'shared_links': 0, 'linker_identity_queries': 0}
        for name, value in exact.items():
            need(type(worker[name]) is int and worker[name] == value, 'fixed completed ' + name)
        counts = worker['source_defined_full196_arithmetic_counts']
        need(type(counts) is dict and set(counts) == set(SOURCE_COUNTS)
             and all(type(counts[k]) is int and counts[k] == v for k, v in SOURCE_COUNTS.items()), 'fixed source-derived arithmetic counts')
        need(nonnegative_integer(worker['kernel_bytes']) and worker['kernel_bytes'] == 50936, 'bounded kernel size')
        need(worker['kernel_sha256'] == '107fb9f351f9858162cc3024171357cc6322ced4006c85711c12e81a15595851', 'previously qualified kernel SHA identity')
        need(worker['existing_actual_artifacts_only'] is True and worker['checkpoint_or_quality_qualification'] is False, 'existing-artifact interoperability scope')
        need(worker['fenv_scope'] == FENV_SCOPE, 'observed floating environment scope')
    return worker


def read_worker_terminal(path):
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
                        work_accounting=('complete_result_and_paired_counters' if worker['passed'] else 'partial_valid_worker_result'))
    except Exception as error:
        terminal['result_parse_error'] = type(error).__name__ + ': ' + str(error)
    return terminal


def terminal_admissible(terminal, returncode, observed_cpu, group_wall):
    return bool(terminal['schema_valid'] and terminal['complete']
                and terminal['result_parse_error'] is None and type(returncode) is int and returncode == 0
                and finite_nonnegative(observed_cpu) and observed_cpu <= 30
                and finite_nonnegative(terminal['worker_CPU_seconds']) and terminal['worker_CPU_seconds'] <= 30
                and finite_nonnegative(group_wall) and group_wall <= 45)
