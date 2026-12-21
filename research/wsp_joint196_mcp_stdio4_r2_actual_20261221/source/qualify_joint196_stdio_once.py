"""One frozen two-process JSON-RPC qualification of four read-only routes.

Only operator-owned registry keys/digest assertions are sent by the client.
Existing 576 artifact bytes and saved receipts are inspected, never modified.
Synthetic rows/witnesses qualify transport/checker semantics, not model quality.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import resource
import sys
import time
import traceback


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(p):
    path = Path(p['path'])
    need(path.is_file() and not path.is_symlink(), 'regular pinned file')
    raw = path.read_bytes()
    need(len(raw) == p['bytes'] and sha(raw) == p['sha256'], 'pin: ' + p['path'])


def protected(p):
    for row in p['protected_files']:
        pin(row)
    original = sorted(str(f) for root in p['protected_owner_roots']
                      for f in Path(root).rglob('*') if f.is_file() or f.is_symlink())
    need(original == sorted(p['protected_owner_paths']), 'original owner artifact/journal path set')
    root = Path(p['isolated_artifact_root'])
    actual = sorted(str(f) for f in root.rglob('*') if f.is_file() or f.is_symlink())
    need(actual == sorted(p['isolated_artifact_files']), 'isolated original artifact path set')
    need(not Path(p['forbidden_new_journal_root']).exists(), 'read-only planner must not create an owner journal')
    return {'static_files': len(p['protected_files']), 'original_owner_files': len(original),
            'isolated_artifact_files': len(actual),
            'new_owner_journal_created': False}


def success(response):
    need(type(response) is dict and 'error' not in response and type(response.get('result')) is dict, 'JSON-RPC success object')
    return response['result']


def route_result(response, p):
    value = success(response)
    need(value.get('isError') is not True, 'successful typed route content')
    found = []
    for item in value.get('content', []):
        if item.get('type') != 'text':
            continue
        try:
            v = json.loads(item.get('text', ''))
        except (ValueError, TypeError):
            continue
        if type(v) is dict and v.get('schema') == 'hepta.weight.joint196-mcp-response.research.v1':
            found.append(v)
    need(len(found) == 1, 'one exact typed Joint196 route result')
    v = found[0]
    route = v['route']
    need(route['registry_id'] == p['registry_id'] and route['operator_registry_sha256'] == p['fixture']['registry_pin']['sha256'], 'operator registry identity')
    for key in ['operator_registry_is_fixed', 'caller_cannot_supply_approved_evidence', 'host_checker_is_not_native_solver']:
        need(route[key] is True, 'required route boundary: ' + key)
    for key in ['production_eligible', 'quality_admission', 'global_NDU_promotion']:
        need(route[key] is False, 'no promotion: ' + key)
    for key in ['native_HIA_calls', 'model_calls', 'Actor_calls', 'DP_calls', 'optimizer_calls', 'owner_mutations']:
        need(type(route[key]) is int and route[key] == 0, 'zero actual side-effect declaration: ' + key)
    return v['result']


def check_success(kind, value, p):
    f = p['fixture']
    expected_plan = f['expected_plan_sha256']
    if kind == 'catalog':
        need(value['catalog'] == f['expected_catalog'], 'literal semantic catalog')
        need(value['approved_plan_keys'] == [p['plan_key']] and value['read_only'] is True
             and value['automatic_circuit_discovery'] is False, 'closed approved catalog')
    elif kind == 'prepare':
        prepared = value['prepared']
        need(value['plan_key'] == p['plan_key'] and prepared['plan_sha256'] == expected_plan, 'prepared identity')
        need(prepared['changes'] == f['expected_changes'] and prepared['saved_value_binding'] == f['expected_saved_value_binding'], 'complete Q-only changes and evidence binding')
        need(prepared['constraint_bindings'] == p['expected_request']['constraint_bindings']
             and prepared['state_witnesses'] == p['expected_request']['state_witnesses'], 'declared synthetic fixture provenance')
        patch = prepared['patch_request']
        for output, original in [('source_path', 'source_path'), ('target_path', 'target_path'),
                                 ('expected_source_sha256', 'source_gzip_sha256'), ('expected_target_sha256', 'target_gzip_sha256'),
                                 ('expected_source_head_sha256', 'source_head_sha256'), ('expected_target_head_sha256', 'target_head_sha256'),
                                 ('problem_sha256', 'problem_sha256'), ('protocol_sha256', 'protocol_sha256'), ('squared_q_step', 'squared_q_step')]:
            need(patch[output] == p['expected_request'][original], 'original owner patch request binding')
        need(patch['request_id'] == expected_plan and value['next_owner_tool'] == 'weight_gzip_f64_patch'
             and value['owner_request_executed'] is False, 'preparation is not publication')
        boundary = prepared['verification_boundary']
        need(boundary['owner_mutations'] == boundary['native_calls'] == boundary['optimizer_calls'] == 0
             and boundary['production_eligible'] is False and boundary['reference_value_or_native_policy_recomputed_here'] is False,
             'preparation quality boundary')
    elif kind == 'linear':
        need(value['plan_key'] == p['plan_key'] and value['plan_sha256'] == expected_plan
             and value['registered_rows'] == 3, 'registered fixed three-row batch')
        checked = value['checker']
        need(checked['passed'] is True and checked['q_words_sha256'] == f['expected_q_words_sha256'], 'exact retained Q-word checker')
        need(len(checked['rows']) == 3 and checked['optimizer_calls'] == checked['native_HIA_calls'] == 0
             and checked['whole_design_coverage_checked'] is False, 'bounded host-only row check')
        for i, row in enumerate(checked['rows']):
            expected = f['expected_rows'][i]
            need(row['row_id'] == expected['row_id'] and row['passed'] is True
                 and row['rhs_denominator_hex'] == expected['rhs_denominator_hex']
                 and row['product_grid_denominator_power_of_two'] == 2148, 'original exact row contract')
            residual = int(row['residual_numerator_hex'], 16)
            need(residual == (0 if i < 2 else int(expected['rhs_denominator_hex'], 16) << 2148), 'exact equality/strict-unit fixture residual')
        need(value['whole_design_coverage_checked'] is False and value['provenance_recomputed'] is False
             and value['native_policy_or_value_verified'] is False, 'no scientific upgrade from fixtures')
    elif kind == 'inverse':
        need(value['plan_key'] == p['plan_key'] and value['plan_sha256'] == expected_plan
             and value['original_subject_sha256'] == f['expected_subject_sha256'], 'actual original-owner subject binding')
        need(value['original_owner_subject_reads'] == 1 and value['owner_request_executed'] is False
             and value['next_owner_tool'] == 'weight_gzip_f64_restore', 'inverse preparation only')
        need(value['restore_request'] == {'request_id': f['expected_restore_request_id'], 'artifact_id': f['expected_subject']['artifact_id']}, 'exact existing-owner inverse request')
    else:
        raise ValueError('unfrozen success kind')


def phase(p, label, config, out, deadline, enabled, wire_module):
    wire = None
    result = {'label': label, 'passed': False, 'calls': []}
    argv = [p['server']['path'], 'mcp', '--runtime-config', config['path'], '--path', p['session_root']]
    env = dict(p['environment'])
    try:
        wire = wire_module.Wire(label, argv, p['session_root'], env, out, deadline, p['stdio_byte_cap'])
        wire.start_process(argv, p['session_root'], env)
        init = success(wire.send('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                               'clientInfo': {'name': 'frozen-joint196-readonly-qualification', 'version': '1'}}))
        need(init['protocolVersion'] == '2025-11-25', 'frozen protocol version')
        wire.send('notifications/initialized', {}, notification=True)
        listing = success(wire.send('tools/list', {}))
        tools = {v['name']: v for v in listing['tools']}
        if not enabled:
            need(all(name not in tools for name in p['tools']), 'all four routes hidden when planner uninstalled')
            for call in p['fixture']['calls'][:4]:
                response = wire.send('tools/call', {'name': call['name'], 'arguments': call['arguments']})
                need(type(response.get('error')) is dict and response['error']['code'] == -32602, 'disabled structured refusal')
                result['calls'].append({'name': call['name'], 'kind': 'disabled_refusal', 'passed': True})
        else:
            for name in p['tools']:
                t = tools[name]
                need(t['inputSchema']['additionalProperties'] is False and t['annotations']['readOnlyHint'] is True, 'closed read-only tool schema')
            for call in p['fixture']['calls']:
                response = wire.send('tools/call', {'name': call['name'], 'arguments': call['arguments']})
                if call['kind'] == 'typed_argument_error':
                    error = success(response)
                    need(error == {'isError': True, 'content': [{'type': 'text', 'text': call['error_text_exact']}]},
                         'exact typed unknown-field refusal before handler')
                elif call['kind'] == 'tool_error':
                    error = success(response)
                    need(error.get('isError') is True, 'structured handler refusal')
                    text = '\n'.join(x.get('text', '') for x in error.get('content', []) if x.get('type') == 'text')
                    need(call['reason'] in text, 'fixed handler error reason')
                else:
                    check_success(call['kind'], route_result(response, p), p)
                result['calls'].append({'name': call['name'], 'kind': call['kind'], 'passed': True})
        result['passed'] = True
    except BaseException as error:
        result.update(passed=False, error=repr(error), traceback=traceback.format_exc())
    finally:
        if wire is not None:
            state = wire.stop()
            result['process'] = state
            if state.get('exit_code') != 0 or state.get('cleanup_error') or state.get('termination_required') or not state.get('output_complete'):
                result['passed'] = False
        else:
            result['process'] = {'started': False, 'completed': False}
        wire_module.put(out.parent / (label + '.PHASE_RESULT.json'), result)
    return result


def main():
    path, expected = sys.argv[1:]
    raw = Path(path).read_bytes()
    need(sha(raw) == expected, 'frozen stdio protocol')
    p = json.loads(raw)
    need(p['schema'] == 'hepta.joint196.real-stdio-frozen.v1' and p['expected_processes'] == 2
         and p['expected_tools_call_requests'] == 12 and len(p['fixture']['calls']) == 8, 'fixed event cardinality')
    need(p['tools'] == ['weight_joint196_catalog', 'weight_joint196_prepare', 'weight_joint196_check_linear', 'weight_joint196_prepare_inverse'], 'only four read-only routes')
    release = json.loads(Path(p['root_release_path']).read_bytes())
    need(release['approved_for_one_real_stdio'] is True and release['protocol_sha256'] == expected
         and release['execution_key'] == p['execution_key'] and release['server_sha256'] == p['server']['sha256'], 'root release bound to actual build')
    pin(p['wire_pin'])
    spec = importlib.util.spec_from_file_location('frozen_stdio_wire', p['wire_pin']['path'])
    wire_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wire_module)
    out = Path(p['output_root'])
    out.mkdir(mode=0o700, exist_ok=False)
    wire_module.put(out / 'RUN_STARTED.json', {'event_key': p['execution_key'], 'protocol_sha256': expected,
                                             'server_sha256': p['server']['sha256'], 'pid': os.getpid(), 'unix_time': time.time()})
    start, own_start = time.monotonic(), time.process_time()
    child_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {'schema': 'hepta.joint196.actual-stdio-result.v1', 'passed': False, 'protocol_sha256': expected,
              'server': p['server'], 'phases': [], 'new_native_HIA_calls': 0, 'new_model_calls': 0,
              'new_Actor_calls': 0, 'new_DP_calls': 0, 'new_optimizer_calls': 0, 'owner_mutations': 0,
              'quality_admission': False, 'native_solver_qualified': False, 'production_service_installed_or_replaced': False,
              'synthetic_rows_do_not_requalify_scientific_constraints': True,
              'original_13452_policy_qualification_repeated': False, 'original_owner_artifact_bytes_reused': True}
    try:
        need(os.sched_getaffinity(0) == set(p['CPU_affinity']), 'owned cgroup affinity')
        process = Path('/proc/self/exe').read_bytes()
        need(len(process) == p['python_process_pin']['bytes'] and sha(process) == p['python_process_pin']['sha256'], 'running Python pin')
        resource.setrlimit(resource.RLIMIT_FSIZE, (p['per_file_write_bytes'], p['per_file_write_bytes']))
        pin(p['server'])
        for v in p['pins']:
            pin(v)
        result['protected_before'] = protected(p)
        deadline = start + p['driver_wall_seconds']
        for label, cfg, enabled in [('disabled', p['fixture']['disabled_config'], False),
                                    ('enabled', p['fixture']['enabled_config'], True)]:
            state = phase(p, label, cfg, out / label, deadline, enabled, wire_module)
            result['phases'].append(state)
            need(state['passed'], 'first failed stdio phase')
        need(len(result['phases'][0]['calls']) == 4 and len(result['phases'][1]['calls']) == 8, 'complete fixed calls')
        result['passed'] = True
    except BaseException as error:
        result.update(passed=False, error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            result['protected_after'] = protected(p)
            pin(p['server'])
            for v in p['pins']:
                pin(v)
            result['all_original_and_isolated_artifacts_unchanged'] = True
        except BaseException as error:
            result.update(passed=False, terminal_identity_error=repr(error))
        result['server_processes_attempted'] = sum(bool(x.get('process', {}).get('attempted')) for x in result['phases'])
        result['server_processes_started'] = sum(bool(x.get('process', {}).get('started')) for x in result['phases'])
        result['server_processes_completed'] = sum(bool(x.get('process', {}).get('completed')) for x in result['phases'])
        calls = [v for x in result['phases'] for v in x.get('process', {}).get('requests', []) if v['method'] == 'tools/call']
        result['tools_call_attempted'] = len(calls)
        result['tools_call_sent'] = sum(bool(v['sent']) for v in calls)
        result['tools_call_valid_responses'] = sum(bool(v['valid_response']) for v in calls)
        result['new_original_owner_subject_reads_returned'] = sum(c['kind'] == 'inverse' and c['passed'] for x in result['phases'] for c in x['calls'])
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(wall_seconds=time.monotonic() - start, driver_CPU_seconds=time.process_time() - own_start,
                      reaped_children_CPU_seconds=child.ru_utime + child.ru_stime - child_start.ru_utime - child_start.ru_stime,
                      maximum_child_RSS_KiB=child.ru_maxrss, child_RSS_is_not_cgroup_peak=True)
        size = sum(f.stat().st_size for f in out.rglob('*') if f.is_file())
        result['output_bytes_before_terminal'] = size
        if size > p['total_output_bytes'] - 1024 * 1024 or result['wall_seconds'] >= p['driver_wall_seconds']:
            result.update(passed=False, terminal_resource_bound_exceeded=True)
        if result['passed']:
            complete = (result['server_processes_started'] == result['server_processes_completed'] == 2
                        and result['tools_call_sent'] == result['tools_call_valid_responses'] == 12)
            if not complete:
                result.update(passed=False, terminal_accounting_error='incomplete fixed process/call receipts')
        wire_module.put(out / 'RESULT.json', result)
        print(json.dumps({'passed': result['passed'], 'tools_call_sent': result['tools_call_sent'],
                          'server_processes_started': result['server_processes_started'], 'new_native_HIA_calls': 0}), flush=True)
    return 0 if result['passed'] else 2


if __name__ == '__main__':
    sys.exit(main())
