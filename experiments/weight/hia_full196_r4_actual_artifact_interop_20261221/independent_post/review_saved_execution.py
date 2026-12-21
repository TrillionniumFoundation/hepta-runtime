from pathlib import Path
import datetime, hashlib, json, math, struct, sys, time

ROOT = Path(__file__).resolve().parent
START_CPU, START_WALL = time.process_time(), time.monotonic()

def need(ok, message):
    if not ok:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(path):
    return Path(path).read_bytes()

def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, 'duplicate JSON key')
        value[key] = item
    return value

def obj(path):
    return json.loads(read(path), object_pairs_hook=unique)

def check(item, base=Path('/')):
    path = base / item['path']
    need(path.is_file() and not path.is_symlink(), 'regular evidence')
    raw = read(path)
    need(len(raw) == item['bytes'] and sha(raw) == item['sha256'], 'evidence pin: ' + str(path))
    return raw

def integer(value, expected):
    return type(value) is int and value == expected

def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0

def save(path, value):
    with path.open('x') as out:
        json.dump(value, out, indent=2, sort_keys=True, allow_nan=False)
        out.write('\n')

need(len(sys.argv) == 2, 'exact protocol SHA')
raw_protocol = read(ROOT / 'PROTOCOL_FROZEN.json')
need(sha(raw_protocol) == sys.argv[1], 'independent review protocol')
spec = json.loads(raw_protocol)
need(sha(read(__file__)) == spec['checker_sha256'], 'independent checker pin')
out = ROOT / 'execution_v1'
out.mkdir(mode=0o700)
save(out / 'CLAIM.json', {'review_key': spec['review_key'], 'protocol_sha256': sha(raw_protocol)})
for item in spec['files']:
    check(item)
a = Path(spec['author_root'])
p = obj(a / 'PROTOCOL_FROZEN.json')
need(sha(read(a / 'PROTOCOL_FROZEN.json')) == spec['author_protocol_sha256'], 'author protocol')
frozen = 0
for field, base in [('source_files', a / 'source'), ('driver_files', a), ('input_files', Path(p['input_root'])),
                    ('external_files', Path('/')), ('host_files', Path('/'))]:
    rows = list(p[field].values()) if field == 'host_files' else p[field]
    for row in rows:
        check(row, base)
        frozen += 1
need(frozen == 132, 'complete old frozen closure')
run, worker = a / 'native_execution_v1', a / 'native_execution_v1/worker'
request, parent, result = obj(a / 'REQUEST_FROZEN.json'), obj(run / 'LAUNCH_RESULT.json'), obj(worker / 'RESULT.json')
claim, admitted = obj(run / 'CLAIM.json'), obj(run / 'REQUEST_AND_INPUTS.json')
need(admitted['request'] == request and admitted['request_sha256'] == sha(read(a / 'REQUEST_FROZEN.json')), 'exact admitted request')
need(claim['argv'] == request['argv'][6:] and claim['expected_protocol_sha256'] == spec['author_protocol_sha256'], 'claim argv and protocol')
review = json.loads(check(request['independent_review'], a))
need(review['review_status'] == 'PASS' and review['protocol_sha256'] == spec['author_protocol_sha256']
     and review['qualified_kernel_sha256'] == p['qualified_kernel']['sha256'], 'preexecution independent admission')
need(parent['execution_key'] == request['execution_key'] == p['execution_key']
     and parent['protocol_sha256'] == request['protocol_sha256'] == spec['author_protocol_sha256'], 'one exact execution identity')
need(check(parent['worker_result'], run) == read(worker / 'RESULT.json'), 'parent binds exact terminal')
need(parent['passed'] is True and parent['failure'] is None and parent['stop_reason'] is None
     and integer(parent['unique_fork_started'], 1) and integer(parent['child_returncode'], 0)
     and integer(parent['raw_wait_status'], 0) and parent['worker_result_parse_error'] is None
     and parent['worker_result_schema_valid'] is True and parent['worker_terminal_complete'] is True
     and parent['immutable_inputs_verified_after_terminal'] is True
     and parent['work_accounting'] == 'complete_result_and_paired_counters', 'normal reaped complete parent')
for name in ('NDU_quality_admission', 'production_admission', 'automatic_retry'):
    need(parent[name] is False and result[name] is False, 'no quality/production/retry')
for name in ('CPU_seconds', 'user_CPU_seconds', 'system_CPU_seconds'):
    need(nonnegative(parent['wait4_usage'][name]) and nonnegative(parent['launcher_own_usage'][name]), 'finite observed CPU')
need(parent['wait4_usage']['CPU_seconds'] <= 30 and parent['child_group_wall_seconds'] <= 45, 'observed resource gate')

zeros = ['assembly_calls', 'emission_calls', 'compile_wrapper_calls', 'invalid_target_calls',
         'reference_norm_evaluations', 'fixture_constructor_calls', 'actual_model_JSON_parses', 'head_extractions',
         'existing_F32_lift_word_checks', 'model_calls', 'training_steps', 'Actor_calls', 'DP_calls', 'NDU_calls',
         'checkpoint_candidates', 'weight_edits', 'candidate_search_calls']
ones = ['target_ELF_load_intents', 'target_ELF_loads_returned', 'process_global_handle_acquisitions']
twos = ['target_call_intents', 'target_calls_returned', 'valid_target_calls', 'host_binding_intents',
        'host_binding_returns', 'fesetenv_call_intents', 'fesetenv_calls_returned']
sixes = ['fegetenv_call_intents', 'fegetenv_calls_returned']
counters = dict.fromkeys(zeros, 0) | dict.fromkeys(ones, 1) | dict.fromkeys(twos, 2) | dict.fromkeys(sixes, 6)
for name, expected in counters.items():
    need(integer(result[name], expected) and integer(parent['worker_counters'][name], expected), 'exact counter: ' + name)
base_fields = set(counters) | {'schema', 'passed', 'failure', 'own_CPU_seconds', 'completed_child_CPU_seconds',
    'own_maxrss_KiB', 'child_maxrss_KiB', 'wall_seconds', 'NDU_quality_admission', 'production_admission',
    'automatic_retry', 'completed_utc'}
complete_fields = {'kernel_sha256', 'kernel_bytes', 'native_cases_passed', 'native_coordinate_outputs',
    'complete_norm_outputs', 'within_radius4_outputs', 'outside_radius4_outputs', 'existing_actual_artifacts_only',
    'checkpoint_or_quality_qualification', 'fenv_scope', 'source_defined_machine_emissions', 'shared_links',
    'linker_identity_queries', 'source_defined_full196_arithmetic_counts'}
need(set(result) == base_fields | complete_fields and result['schema'] == 'hepta.full196-f64-r4.existing-artifact-interop.v1'
     and result['passed'] is True and result['failure'] is None, 'independent complete worker schema')
for record in (parent, result):
    stamp = datetime.datetime.fromisoformat(record['completed_utc'])
    need(stamp.tzinfo is not None and stamp.utcoffset() == datetime.timedelta(0), 'aware UTC completion')
need(obj(run / 'worker.stdout') == result and read(run / 'worker.stderr') == b'', 'complete original child output')
for name in ('own_CPU_seconds', 'completed_child_CPU_seconds', 'wall_seconds'):
    need(nonnegative(result[name]), 'finite worker usage')
need(result['own_CPU_seconds'] + result['completed_child_CPU_seconds'] <= 30, 'worker observed CPU')
for name in ('own_maxrss_KiB', 'child_maxrss_KiB'):
    need(type(result[name]) is int and result[name] >= 0, 'worker memory integers')
for name, n in {'kernel_bytes': 50936, 'native_cases_passed': 2, 'native_coordinate_outputs': 392,
                'complete_norm_outputs': 2, 'within_radius4_outputs': 2, 'outside_radius4_outputs': 0,
                'source_defined_machine_emissions': 0, 'shared_links': 0, 'linker_identity_queries': 0}.items():
    need(integer(result[name], n), 'fixed exact result count')
need(result['kernel_sha256'] == p['qualified_kernel']['sha256'] and result['existing_actual_artifacts_only'] is True
     and result['checkpoint_or_quality_qualification'] is False, 'same retained kernel and limited scope')
source_counts = {'coordinates': 392, 'u53_products': 1176, 'u64_small_multiplications': 4704, 'wide_limb_iterations': 77616}
need(set(result['source_defined_full196_arithmetic_counts']) == set(source_counts)
     and all(integer(result['source_defined_full196_arithmetic_counts'][k], v) for k, v in source_counts.items()), 'source-defined counts')
need(result['fenv_scope'] == 'observed MXCSR and x87 control word equality only; full snapshots retained', 'limited FENV scope')
for path in (worker / 'INPUTS_BEFORE.json', worker / 'INPUTS_AFTER.json'):
    need(obj(path) == {'actual_model_JSON_parses': 0, 'checked_pins': 132, 'compiler_imports': 0}, 'runtime pre/post pins')

manifest = json.loads(check(p['input_manifest'], Path(p['input_root'])))
calls = obj(worker / 'CALL_RESULTS.json')
need(len(calls) == len(manifest['cases']) == 2, 'exact saved cases')
prefix, suffix = b'\xd3' * 32, b'\x7b' * 32
sentinel = bytes((37 * i + 165) & 255 for i in range(2048))
buffer_bytes = 0
for i, (case, call) in enumerate(zip(manifest['cases'], calls)):
    need(integer(case['index'], i) and integer(call['index'], i) and call['name'] == case['name'], 'fixed two-point order')
    need(obj(worker / ('case%03d.json' % i)) == call, 'per-case raw receipt')
    wire = check(case['wire'], Path(p['input_root']))
    header = check(case['expected_header'], Path(p['input_root']))
    expected = check(case['expected_output'], Path(p['input_root']))
    actual = check(call['output'], worker)
    need(len(actual) == 2048 and actual == expected, 'complete saved output equals independently checked old-scalar encoding')
    fields = struct.unpack_from('<10Q', actual)
    need(fields == (int.from_bytes(b'R4F_DONE', 'little'), 1, 196, 16, 2148, 1, 66, 196, 1, 4206)
         and actual[512:768] == header, 'complete output header/strict inside status')
    buffers = call['complete_buffer_evidence']
    need(set(buffers) == {name + '_' + side for name in ('input', 'binding', 'output') for side in ('before', 'after')}, 'all six guarded buffers')
    for name, payload in [('input', wire), ('binding', header), ('output', sentinel)]:
        before = check(buffers[name + '_before'], worker)
        after = check(buffers[name + '_after'], worker)
        need(before == prefix + payload + suffix, 'full original guarded bytes')
        need(after == prefix + (actual if name == 'output' else payload) + suffix, 'full final guarded bytes and complete canary regions')
        buffer_bytes += len(before) + len(after)
    states = []
    for name in ('fenv_before_hex', 'fenv_after_hex', 'fenv_restored_hex'):
        raw = bytes.fromhex(call[name]); need(len(raw) == 32, 'complete fenv snapshot')
        states.append({'mxcsr': struct.unpack_from('<I', raw, 28)[0], 'x87_control_word': struct.unpack_from('<H', raw, 0)[0]})
    need(states == call['control_states'] and states[0] == states[1] == states[2], 'independent saved FENV control decoding')
    for flag in ('passed', 'all_canaries_unchanged', 'complete_expected_output_equal', 'complete_math_output',
                 'controls_unchanged', 'input_and_binding_unchanged', 'radius_gate_admitted'):
        need(call[flag] is True, 'complete case acceptance')
    need(integer(call['return_word'], 0) and integer(call['completed_coordinates'], 196)
         and integer(call['within_radius4'], 1) and call['owner_or_model_quality_admitted'] is False
         and call['saved_full196_norm_squared_exact'] == case['saved_full196_norm_squared_exact'], 'saved scalar identity and geometric scope')

events = [json.loads(line) for line in (worker / 'ATTEMPTS.jsonl').read_text().splitlines()]
need([e['phase'] for e in events] == ['before_ELF_load', 'before_target_call', 'target_return', 'before_target_call', 'target_return'], 'exact native attempt order')
for i in (0, 1):
    before, after = events[1 + 2*i], events[2 + 2*i]
    need(integer(before['case'], i) and integer(after['case'], i) and integer(before['target_call_intents'], i)
         and integer(after['target_call_intents'], i+1) and integer(after['target_calls_returned'], i+1)
         and integer(after['fegetenv_calls_returned'], 3*(i+1)) and integer(after['fesetenv_calls_returned'], i+1), 'durable paired native/fenv counters')
need(all(integer(events[-1][name], value) for name, value in counters.items()), 'final attempt counters complete')
launch_events = [json.loads(line) for line in (run / 'LAUNCH_EVENTS.jsonl').read_text().splitlines()]
need([e['phase'] for e in launch_events].count('before_unique_fork') == 1
     and [e['phase'] for e in launch_events].count('unique_child_started') == 1
     and all(e['phase'] in ('before_unique_fork', 'unique_child_started', 'group_sample') for e in launch_events), 'one fork without stop/cleanup events')
samples = obj(run / 'PROCESS_GROUP_SAMPLES.json')
need(len(samples['observed_pid_start_identities']) == 1 and all(len(s['members']) <= 1 for s in samples['samples']), 'observed no extra descendants')
aux = obj(Path('/workspace/scratch/4f65de059a71/neuron_audit/native_r4_actual_bytes_aux_v1/execution_v1/RESULT.json'))
need(aux['author_protocol_sha256'] == spec['author_protocol_sha256'] and aux['new_norm_evaluations'] == 0
     and aux['old_scalar_serializations_checked'] == 2, 'existing independent cached-scalar review binding')

report = {'review_status': 'PASS_SAVED_TWO_POINT_INTEROPERABILITY_WITH_FULL_BUFFER_EVIDENCE',
    'author_protocol_sha256': spec['author_protocol_sha256'], 'execution_key': p['execution_key'],
    'launch_result_sha256': sha(read(run / 'LAUNCH_RESULT.json')), 'worker_result_sha256': sha(read(worker / 'RESULT.json')),
    'call_results_sha256': sha(read(worker / 'CALL_RESULTS.json')), 'qualified_kernel_sha256': p['qualified_kernel']['sha256'],
    'frozen_pins_rechecked': frozen, 'actual_and_auxiliary_pins': len(spec['files']),
    'complete_native_outputs_checked': 2, 'complete_native_output_bytes': 4096,
    'complete_guarded_buffers_checked': 12, 'guarded_buffer_bytes_checked': buffer_bytes,
    'raw_FENV_snapshots_decoded': 6, 'native_attempt_records_checked': len(events),
    'same_reference_and_existing_artifacts_bound': True, 'normal_wait4_and_complete_strict_counters': True,
    'actual_execution_CPU_seconds': parent['wait4_usage']['CPU_seconds'] + parent['launcher_own_usage']['CPU_seconds'],
    'actual_fork_wall_seconds': parent['child_group_wall_seconds'], 'actual_launcher_wall_seconds': parent['launcher_total_wall_seconds'],
    'reviewer_new_native_calls': 0, 'reviewer_new_host_norms': 0, 'reviewer_model_JSON_parses': 0,
    'reviewer_new_expected_scalar_encodings': 0, 'reviewer_model_head_DP_Actor_solver_training_calls': 0,
    'reviewer_new_candidates_or_quantizations': 0, 'author_modules_imported': 0,
    'limitations': ['Only two preserved existing parameter points; no universal ABI/backend proof.',
        'Original artifact-to-head extraction is inherited from the reviewed pinned preparation; not repeated.',
        'Complete before/after buffers now independently checked; no raw live pointer address instrumentation claimed.',
        'FENV claim only saved MXCSR/x87 control equality; no all-environment mathematical claim.',
        'Geometry/interop does not grant owner, production, NDU or model-quality acceptance. No new scientific candidate.'],
    'own_CPU_seconds': time.process_time() - START_CPU, 'wall_seconds': time.monotonic() - START_WALL,
    'cost_scope': 'Read/hash/compare/decode only; final receipt write excluded.',
    'completed_UTC': datetime.datetime.now(datetime.timezone.utc).isoformat()}
save(out / 'INDEPENDENT_EXECUTION_REVIEW.json', report)
print(json.dumps({'review_status': report['review_status'], 'sha256': sha(read(out / 'INDEPENDENT_EXECUTION_REVIEW.json')),
    'bytes': (out / 'INDEPENDENT_EXECUTION_REVIEW.json').stat().st_size, 'CPU_seconds': report['own_CPU_seconds']}))
