"""Strict terminal accounting for 104 fixed synthetic exact Q147/H49 calls."""
import datetime
import math
from io_support import need, parse, sha, stable_read

EXECUTION_KEY = 'wsp-exact-q147-h49-native-functional-20261221-4f65-v1'
SCHEMA = 'hepta.exact-q147-head.native-qualification.v1'
FENV_SCOPE = 'observed MXCSR and x87 control word equality only; full snapshots retained'
COUNTER_LIMITS = {
    'assembly_calls': 1, 'emission_calls': 1, 'compile_wrapper_calls': 1,
    'target_ELF_load_intents': 1, 'target_ELF_loads_returned': 1,
    'target_call_intents': 104, 'target_calls_returned': 104,
    'valid_target_calls': 42, 'invalid_target_calls': 62,
    'host_binding_intents': 42, 'host_binding_returns': 42,
    'fegetenv_call_intents': 312, 'fegetenv_calls_returned': 312,
    'fesetenv_call_intents': 104, 'fesetenv_calls_returned': 104,
    'process_global_handle_acquisitions': 1,
    'reference_head_evaluations': 0, 'fixture_constructor_calls': 0,
    'model_calls': 0, 'training_steps': 0, 'Actor_calls': 0, 'DP_calls': 0,
    'NDU_calls': 0, 'checkpoint_candidates': 0, 'weight_edits': 0,
    'candidate_search_calls': 0,
}
BASE_FIELDS = set(COUNTER_LIMITS) | {
    'schema', 'execution_key', 'protocol_sha256', 'passed', 'failure',
    'own_CPU_seconds', 'completed_child_CPU_seconds', 'own_maxrss_KiB',
    'child_maxrss_KiB', 'wall_seconds', 'NDU_quality_admission',
    'production_admission', 'automatic_retry', 'completed_utc',
}
COMPLETE_FIELDS = {
    'kernel_sha256', 'kernel_bytes', 'native_cases_passed', 'complete_head_batches',
    'native_Q49_scores', 'argmax_outputs', 'safe_membership_outputs',
    'synthetic_inputs_only', 'checkpoint_or_quality_qualification',
    'fenv_scope', 'source_defined_machine_emissions', 'shared_links',
    'linker_identity_queries', 'source_defined_valid_arithmetic_counts',
    'arithmetic_count_scope', 'exact_real_not_floating_Actor_equivalence',
}
PAIR_FIELDS = [
    ('target_ELF_load_intents', 'target_ELF_loads_returned'),
    ('target_call_intents', 'target_calls_returned'),
    ('host_binding_intents', 'host_binding_returns'),
    ('fegetenv_call_intents', 'fegetenv_calls_returned'),
    ('fesetenv_call_intents', 'fesetenv_calls_returned'),
]
SOURCE_COUNTS = {
    'complete_rows': 360, 'Q49_forms': 1080,
    'unique_Q_input_words_prevalidated_across_valid_batches': 6174,
    'unique_H_input_words_prevalidated': 17640,
    'unique_terminal_input_words_prevalidated': 720,
    'Q_mantissa_decompositions_for_products': 52920,
    'H_mantissa_decompositions_for_products': 52920,
    'terminal_mantissa_decompositions': 720,
    'exact_integer_products': 52920, 'u64_small_multiplications': 105840,
    'wide_limb_iterations': 1180080, 'legal_comparisons': 813,
}
ARITHMETIC_SCOPE = (
    'source-derived completed valid arithmetic; header validation-word counts are '
    'not total loads or mantissa decodes; refused validation prefixes are not instrumented'
)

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
    need(set(worker) == BASE_FIELDS | (COMPLETE_FIELDS if passed else set()), 'complete known worker fields')
    need(worker['execution_key'] == EXECUTION_KEY, 'unique frozen native execution key')
    need(sha_word(worker['protocol_sha256']), 'protocol SHA format')
    failure = worker['failure']
    if passed:
        need(failure is None, 'passed worker cannot carry failure')
    else:
        need(type(failure) is dict and set(failure) == {'error', 'traceback'}
             and all(isinstance(failure[k], str) and failure[k] for k in failure), 'failed exception retained')
    for name in ('own_CPU_seconds', 'completed_child_CPU_seconds', 'wall_seconds'):
        need(finite_nonnegative(worker[name]), 'finite nonnegative ' + name)
    need(finite_nonnegative(worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds']), 'finite worker CPU sum')
    for name in ('own_maxrss_KiB', 'child_maxrss_KiB'):
        need(nonnegative_integer(worker[name]), 'nonnegative integer ' + name)
    for name in ('NDU_quality_admission', 'production_admission', 'automatic_retry'):
        need(worker[name] is False, 'no undeclared admission or retry')
    stamp = worker['completed_utc']
    need(isinstance(stamp, str), 'UTC timestamp string')
    parsed = datetime.datetime.fromisoformat(stamp)
    need(parsed.tzinfo is not None and parsed.utcoffset() == datetime.timedelta(0), 'aware UTC')
    for name, cap in COUNTER_LIMITS.items():
        need(nonnegative_integer(worker[name]) and worker[name] <= cap, 'bounded nonboolean counter ' + name)
    for intent, returned in PAIR_FIELDS:
        need(worker[returned] <= worker[intent], 'return cannot precede intent')
    need(worker['valid_target_calls'] + worker['invalid_target_calls'] == worker['target_call_intents'], 'case categories cover intents')
    if passed:
        need(all(worker[k] == v for k, v in COUNTER_LIMITS.items()), 'complete fixed counters and paired returns')
        exact = {'native_cases_passed': 104, 'complete_head_batches': 42,
                 'native_Q49_scores': 1080, 'argmax_outputs': 360, 'safe_membership_outputs': 360,
                 'source_defined_machine_emissions': 2, 'shared_links': 1, 'linker_identity_queries': 1}
        for name, value in exact.items():
            need(type(worker[name]) is int and worker[name] == value, 'fixed completed ' + name)
        counts = worker['source_defined_valid_arithmetic_counts']
        need(type(counts) is dict and set(counts) == set(SOURCE_COUNTS)
             and all(type(counts[k]) is int and counts[k] == v for k, v in SOURCE_COUNTS.items()), 'source-derived valid arithmetic')
        need(worker['arithmetic_count_scope'] == ARITHMETIC_SCOPE, 'bounded count interpretation')
        need(worker['exact_real_not_floating_Actor_equivalence'] is True, 'stored-real scope')
        need(nonnegative_integer(worker['kernel_bytes']) and 0 < worker['kernel_bytes'] <= 2 << 20, 'kernel size')
        need(sha_word(worker['kernel_sha256']), 'kernel SHA identity')
        need(worker['synthetic_inputs_only'] is True and worker['checkpoint_or_quality_qualification'] is False, 'synthetic-only scope')
        need(worker['fenv_scope'] == FENV_SCOPE, 'observed FENV scope')
    return worker

def read_worker_terminal(path, expected_protocol_sha256):
    terminal = {'worker': None, 'raw_pin': None, 'result_parse_error': None,
                'schema_valid': False, 'complete': False, 'worker_CPU_seconds': None,
                'worker_counters': None, 'work_accounting': 'unknown_worker_terminal'}
    try:
        raw = stable_read(path, 131072)
        terminal['raw_pin'] = {'path': 'worker/RESULT.json', 'bytes': len(raw), 'sha256': sha(raw)}
        worker = validate_worker(parse(raw))
        need(worker['protocol_sha256'] == expected_protocol_sha256, 'worker bound to exact launched protocol')
        terminal.update(worker=worker, schema_valid=True, complete=worker['passed'],
            worker_CPU_seconds=worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds'],
            worker_counters={k: worker[k] for k in COUNTER_LIMITS},
            work_accounting='complete_result_and_paired_counters' if worker['passed'] else 'partial_valid_worker_result')
    except Exception as error:
        terminal['result_parse_error'] = type(error).__name__ + ': ' + str(error)
    return terminal

def terminal_admissible(terminal, returncode, observed_cpu, group_wall):
    return bool(terminal['schema_valid'] and terminal['complete']
        and terminal['result_parse_error'] is None and type(returncode) is int and returncode == 0
        and finite_nonnegative(observed_cpu) and observed_cpu <= 30
        and finite_nonnegative(terminal['worker_CPU_seconds']) and terminal['worker_CPU_seconds'] <= 30
        and finite_nonnegative(group_wall) and group_wall <= 45)
