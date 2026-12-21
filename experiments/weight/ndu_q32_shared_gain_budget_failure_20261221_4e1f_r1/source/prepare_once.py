"""One-time artifact preparation; no compiler, VM, native or model invocation."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from build_gain_hia import program
from fixed_gain_oracle import roster, independent_extrema, point_difference, encode

EVENT = 'wsp4e1f-ndu-q32-shared-instant-gain-20261221-r1'
STEP_SHA = 'cf52f28121c2a37ea6ddbb54ee5e0074a1cd3c9d2f8f93321225fc3c710354b5'


def need(value, reason):
    if not value:
        raise ValueError(reason)


def pinned(path):
    raw = path.read_bytes()
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def save(name, value, compact=False):
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    kwargs = {'separators': (',', ':')} if compact else {'indent': 2}
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False, **kwargs) + '\n').encode()
    need(len(raw) <= 1048576, 'PREPARATION_SINGLE_OUTPUT_CAP')
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def static_ssa_check(doc):
    """Check declared names/edge types only, without executing HIA or Core."""
    functions = {f['name']: f for f in doc['functions']}
    need(len(functions) == 3, 'THREE_FUNCTIONS')
    ops = 0
    for function in doc['functions']:
        blocks = {b['id']: b for b in function['blocks']}
        need(len(blocks) == len(function['blocks']), 'UNIQUE_BLOCK_IDS')
        need(blocks[function['entry']]['params'] == function['params'], 'ENTRY_PARAMETERS')
        for block in function['blocks']:
            names = {p['name']: p['type'] for p in block['params']}
            need(len(names) == len(block['params']), 'UNIQUE_BLOCK_PARAMETERS')
            for op in block['ops']:
                need(all(arg in names for arg in op['args']), 'DEFINED_LOCAL_OPERANDS')
                if op['op'] == 'call':
                    callee = functions[op['attrs']['function']]
                    need([names[x] for x in op['args']] == [x['type'] for x in callee['params']], 'CALL_ARGUMENT_TYPES')
                    need([x['type'] for x in op['out']] == callee['returns'], 'CALL_RESULT_TYPES')
                if op['op'] in ('bool.and', 'bool.or'):
                    need([names[x] for x in op['args']] == ['bool', 'bool'], 'BOOLEAN_OPERANDS')
                if op['op'] == 'select':
                    need(names[op['args'][0]] == 'bool' and
                         names[op['args'][1]] == names[op['args'][2]] == op['out'][0]['type'], 'SELECT_TYPES')
                for value in op['out']:
                    need(value['name'] not in names, 'SINGLE_LOCAL_DEFINITION')
                    names[value['name']] = value['type']
                ops += 1
            term = block['term']
            if term['op'] == 'branch':
                need(names[term['cond']] == 'bool', 'BRANCH_BOOLEAN')
                for side in ('then', 'else'):
                    edge = term[side]
                    need([names[x] for x in edge['args']] ==
                         [x['type'] for x in blocks[edge['target']]['params']], 'BRANCH_PARAMETERS')
            elif term['op'] == 'ret':
                need([names[x] for x in term['values']] == function['returns'], 'RETURN_TYPES')
            else:
                need(term['op'] == 'trap', 'SUPPORTED_TERMINATOR')
    return ops


def main():
    started, cpu = time.monotonic(), time.process_time()
    os.umask(0o077)
    for kind, limits in ((resource.RLIMIT_CPU, (5, 6)),
                         (resource.RLIMIT_AS, (268435456, 268435456)),
                         (resource.RLIMIT_FSIZE, (1048576, 1048576))):
        old = resource.getrlimit(kind)
        need(all(x == resource.RLIM_INFINITY or x >= y for x, y in zip(old, limits)),
             'INHERITED_LIMIT_CANNOT_BE_RAISED')
        resource.setrlimit(kind, limits)

    def alarm(signum, frame):
        raise RuntimeError('PREPARATION_WALL_9')
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 9)
    before = {n: pinned(ROOT / 'source' / n) for n in
              ('build_gain_hia.py', 'fixed_gain_oracle.py', 'prepare_once.py')}
    save('PREPARATION_ONCE.json', {'event_key': EVENT, 'source_pins': before,
         'started_unix_ns': time.time_ns(), 'native_calls_allowed': 0,
         'automatic_retry': False, 'phase': 'ARTIFICIAL_INTEGER_ORACLE_AND_SOURCE_GENERATION'})
    original_raw = (ROOT / 'source_snapshot/ndu_q32_step.hia.json').read_bytes()
    need(hashlib.sha256(original_raw).hexdigest() == STEP_SHA, 'QUALIFIED_ORIGINAL_STEP_SHA')
    original = json.loads(original_raw)
    doc = program(original)
    need(doc['functions'][0] == original['functions'][0], 'ORIGINAL_HELPER_OBJECT_UNCHANGED')
    operation_count = static_ssa_check(doc)
    cases, descriptions, certificates, brute = [], [], [], []
    oracle_points = brute_points = 0
    for index, (group, domain) in enumerate(roster()):
        bounds = independent_extrema(domain)
        need((bounds is None) == (group == 'invalid_guard_domain'), 'FIXED_DOMAIN_GROUP')
        if bounds is not None:
            oracle_points += bounds['point_oracle_calls']
            certificates.append({'domain_index': index, 'group': group, **bounds})
        if group == 'small_full_integer_interval':
            il, ih, d, u, up, eta, lo, hi = domain
            values = [point_difference(i, d, u, up, eta, lo, hi) for i in range(il, ih + 1)]
            need([min(values), max(values)] == [bounds['lower'], bounds['upper']],
                 'INDEPENDENT_SMALL_INTEGER_ENUMERATION')
            brute_points += len(values)
            brute.append({'domain_index': index, 'integer_points': len(values),
                          'minimum': min(values), 'maximum': max(values)})
        for side in ('lower', 'upper'):
            expected = ({'status': 'trapped'} if bounds is None
                        else {'status': 'returned', 'values': [encode(bounds[side])]})
            cases.append({'function': 'ndu_q32_shared_gain_' + side,
                          'arguments': [encode(v) for v in domain], 'expected': expected})
            descriptions.append({'case_index': len(cases) - 1, 'domain_index': index,
                'group': group, 'signed_domain': list(domain), 'side': side})
    need(len(cases) == 256 and len(certificates) == 116 and len(brute) == 96, 'FIXED_ROSTER_COUNTS')
    workload = {'schema': 'hepta.hia.agent.workload.v1', 'cases': cases,
                'warmup_iterations': 0, 'repetitions': 1}
    wire_cases = [{key: value for key, value in case.items()
                   if key != 'expected' or case['expected']['status'] == 'trapped'} for case in cases]
    pins = [save('ndu_q32_shared_gain.hia.json', doc, True),
            save('WORKLOAD.json', workload),
            save('WORKLOAD_WIRE.json', {**workload, 'cases': wire_cases}, True),
            save('ORACLE_EXPECTED.json', {'cases': [x['expected'] for x in cases]}),
            save('CASE_DESCRIPTIONS.json', descriptions),
            save('PREPARATION_ORACLE_POINTS.json', certificates),
            save('PREPARATION_SMALL_ENUMERATION.json', brute)]
    need(pins[0]['bytes'] <= 65536 and pins[2]['bytes'] <= 65536, 'OFFICIAL_INLINE_SIZE')
    need(pins[1]['bytes'] <= 200000, 'MATURE_CHECKER_FULL_WORKLOAD_CAP')
    old = (ROOT / 'source_snapshot/interval_qualify_measurements.py').read_text()
    need(pinned(ROOT / 'source_snapshot/interval_qualify_measurements.py')['sha256'] ==
         '757dd36ec3ca279fac4e5f07c13b5998519fdd2ca5378f3ee8ea68994e2ae9ff', 'ORIGINAL_QUALIFIER')
    replacements = [
        ('1f187646c121dc80c2d76d58c2580a2cb547fa60d68f64c2ae56b23be26cf02c', pins[1]['sha256'], 1),
        ('843ee9d9a68a42a80967f71943f1e834c5a5134f42819a5ecac9f925607d4ace', pins[2]['sha256'], 1),
        (' == 288', ' == 256', 3), ('"planned_cases": 288', '"planned_cases": 256', 1),
        ('{"returned": 268, "trapped": 20}', '{"returned": 232, "trapped": 24}', 1),
        ('hepta.wsp.ndu-q32-native-interval.saved-oracle-check.v1',
         'hepta.wsp.ndu-q32-shared-instant-gain-b60.saved-oracle-check.v1', 1),
    ]
    derived = old
    for old_value, new_value, count in replacements:
        need(derived.count(old_value) == count, 'EXACT_CHECKER_REPLACEMENT_COUNT')
        derived = derived.replace(old_value, new_value)
    checker = ROOT / 'source/qualify_measurements.py'
    with checker.open('x') as stream:
        stream.write(derived)
        stream.flush()
        os.fsync(stream.fileno())
    pins.append({'path': 'source/qualify_measurements.py', **pinned(checker)})
    pins.append(save('QUALIFIER_DERIVATION.json', {'original_sha256':
        '757dd36ec3ca279fac4e5f07c13b5998519fdd2ca5378f3ee8ea68994e2ae9ff',
        'replacements': replacements, 'control_flow_changed': False, 'qualifier_executions': 0}))
    pins.append(save('OBJECTIVE.json', {'schema': 'hepta.hia.agent.objective.v1',
        'metric': 'artifact_bytes', 'required_claims': ['core_admission', 'encoding_check'],
        'allow_unchanged': True, 'min_improvement_ratio': 0, 'require_net_benefit': False}))
    pins.append(save('COST_POLICY.json', {'schema': 'hepta.hia.agent.cost-policy.v1',
        'expected_invocations': '256', 'external_costs_complete': False,
        'external_costs': {'model_tokens': None, 'model_wall_ns': None, 'discovery_wall_ns': None}}))
    after = {name: pinned(ROOT / 'source' / name) for name in before}
    need(before == after, 'PREPARATION_SOURCE_FINAL_IDENTITY')
    output_bytes = sum(p.stat().st_size for p in ROOT.rglob('*') if p.is_file())
    need(output_bytes <= 2097152 and time.monotonic() - started <= 10
         and time.process_time() - cpu <= 5, 'PREPARATION_FINAL_BUDGET')
    summary = {'status': 'PREPARED_NATIVE_NOT_AUTHORIZED', 'event_key': EVENT,
        'files': pins, 'source_pins': before, 'source_operation_count': operation_count,
        'function_count': 3, 'export_count': 2, 'domain_count': 128, 'case_count': 256,
        'normal_cases': 232, 'expected_traps': 24,
        'unchanged_step_source': {'bytes': len(original_raw), 'sha256': STEP_SHA},
        'unchanged_private_helper_object': True,
        'independent_breakpoint_point_oracle_calls': oracle_points,
        'small_full_integer_domains': 96, 'small_full_integer_point_oracle_calls': brute_points,
        'wide_integer_rounded_product_calls': 2 * (116 + oracle_points + brute_points),
        'point_oracle_preparation_is_not_native_qualification': True,
        'preparation_CPU_from_main_before_result_seconds': time.process_time() - cpu,
        'preparation_wall_from_main_before_result_seconds': time.monotonic() - started,
        'new_compiler_calls': 0, 'new_Core_calls': 0, 'new_VM_calls': 0, 'new_native_calls': 0,
        'model_calls': 0, 'optimizer_calls': 0, 'production_changes': 0,
        'static_SSA_scope': 'Declared names and edge/call types only; not Core or semantic execution'}
    save('PREPARATION_SUMMARY.json', summary)
    need(time.monotonic() - started <= 10 and time.process_time() - cpu <= 5,
         'PREPARATION_AFTER_WRITE_BUDGET')
    signal.setitimer(signal.ITIMER_REAL, 0)
    print(json.dumps({'status': summary['status'], 'cases': 256,
        'operations': operation_count, 'HIA_bytes': pins[0]['bytes'], 'wire_bytes': pins[2]['bytes'],
        'new_native_calls': 0}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except BaseException as exc:
        try:
            save('PREPARATION_FAILURE.json', {'event_key': EVENT,
                'type': type(exc).__name__, 'message': str(exc)[:500],
                'preserve_no_automatic_retry': True, 'native_calls': 0})
        except BaseException:
            pass
        raise
