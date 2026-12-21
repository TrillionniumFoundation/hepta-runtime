"""Read-only posterior review, using already frozen independent expected bytes.

No kernel, assembler, model or parameter projection is executed. Search depths
are counted from already-known integer cut indices, not from weight arithmetic.
"""
from pathlib import Path
import hashlib
import json
import os
import resource
import struct
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'native_exact_dyadic_box'
P_SHA = '508297ed83f7eb94967f10473b6cc2a6659b92a98aaac0caa0072f78a0ae7d4e'
S_SHA = 'ad68d108469c61db1d1f25c7e231a44b306865457be2269d80003743b121b253'
R_SHA = 'a7bbca960b97f2757da00b2e4f9cf988b524a0fe19e0fb97916f05d15f58066c'
A = 0x7f7fffff
N = 2 * A + 1
CAPS = {
    'assembly_calls': 1, 'emission_calls': 1, 'compile_wrapper_calls': 1,
    'target_ELF_load_intents': 1, 'target_ELF_loads_returned': 1,
    'target_call_intents': 44, 'target_calls_returned': 44,
    'valid_target_calls': 4, 'invalid_target_calls': 40, 'empty_target_calls': 7,
    'fegetenv_call_intents': 132, 'fegetenv_calls_returned': 132,
    'fesetenv_call_intents': 44, 'fesetenv_calls_returned': 44,
    'process_global_handle_acquisitions': 1, 'reference_projection_evaluations': 0,
    'fixture_constructor_calls': 0, 'model_calls': 0, 'training_steps': 0,
    'Actor_calls': 0, 'DP_calls': 0, 'NDU_calls': 0, 'checkpoint_candidates': 0,
    'weight_edits': 0, 'candidate_search_calls': 0,
}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def save(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())


def load(path):
    return json.loads(path.read_bytes())


def pin_read(base, item):
    raw = (base / item['path']).read_bytes()
    need((len(raw), sha(raw)) == (item['bytes'], item['sha256']), 'pin ' + item['path'])
    return raw


def rank(word):
    magnitude = word & 0x7fffffff
    return A - magnitude if word >> 31 else A + magnitude


def depth(cut):
    need(type(cut) is int and 0 <= cut <= N, 'known monotone cut')
    lo, hi, steps = 0, N, 0
    while lo < hi:
        mid = (lo + hi) // 2
        if mid < cut:
            lo = mid + 1
        else:
            hi = mid
        steps += 1
    need(lo == cut and steps <= 32, 'bounded cut depth')
    return steps


def expected_depth(raw, count):
    answer = 0
    for i in range(count):
        row = struct.unpack_from('<12Q', raw, 3008 + i * 96)
        answer += depth(row[10]) + depth(row[11]) + depth(rank(row[8]))
    return answer


def empty_depth(index):
    positive, negative = A + 0x3f800001, A - 0x3f800000
    cuts = {2: (positive,)*3, 3: (positive,)*3, 4: (negative,)*3,
            5: (A+1, A+1, A), 6: (N,N,A), 7: (0,0,A), 8: (positive,)*3}
    answer = sum(depth(k) for k in cuts[index])
    return answer + depth(A) + depth(A+1) + depth(A) if index == 8 else answer


def main(post, out):
    raw = (ROOT / 'PROTOCOL_FROZEN.json').read_bytes()
    need(sha(raw) == P_SHA, 'frozen native protocol')
    p = json.loads(raw); run = Path(p['execution_root']); inputs = Path(p['input_root'])
    launch_raw = (run / 'LAUNCH_RESULT.json').read_bytes()
    need(sha(launch_raw) == post['launch_result_sha256'], 'pinned actual parent terminal')
    launch = json.loads(launch_raw)
    need(launch['passed'] is True and launch['protocol_sha256'] == P_SHA, 'native PASS identity')
    need(launch['failure'] is None and launch['stop_reason'] is None
         and launch['worker_result_parse_error'] is None and launch['worker_result_schema_valid'] is True
         and launch['worker_terminal_complete'] is True and launch['child_returncode'] == 0
         and launch['unique_fork_started'] == 1 and launch['immutable_inputs_verified_after_terminal'] is True,
         'normal complete reaped parent terminal')
    need(launch['work_accounting'] == 'complete_result_and_paired_counters', 'complete accounting')
    need(0 <= launch['child_group_wall_seconds'] <= 45 and 0 <= launch['wait4_usage']['CPU_seconds'] <= 30,
         'observed resource envelope')
    reviewer_raw = (ROOT / 'INDEPENDENT_REVIEW.json').read_bytes()
    need(sha(reviewer_raw) == R_SHA, 'original preexecution reviewer')
    for item in json.loads(reviewer_raw)['review_support']:
        pin_read(HERE, item)
    request = load(ROOT / 'REQUEST_FROZEN.json')
    need(request['protocol_sha256'] == P_SHA and request['independent_review']['sha256'] == R_SHA, 'reviewed request')
    claim = load(run / 'CLAIM.json')
    need(claim['expected_protocol_sha256'] == P_SHA and claim['argv'] == request['argv'][6:], 'claim exact argv')
    used = load(run / 'REQUEST_AND_INPUTS.json')
    need(used['request'] == request and used['request_sha256'] == sha((ROOT / 'REQUEST_FROZEN.json').read_bytes()),
         'actual request identity')
    pins = []
    for group, base in [('source_files', ROOT/'source'), ('driver_files', ROOT),
                        ('compiler_files', Path(p['compiler_root'])), ('input_files', inputs)]:
        for item in p[group]:
            pin_read(base, item); pins.append({'group': group, **item})
    for name, item in p['host_files'].items():
        pin_read(Path('/'), item); pins.append({'group': 'host_files', 'name': name, **item})
    worker_raw = pin_read(run, launch['worker_result']); worker = json.loads(worker_raw)
    need(sha(worker_raw) == post['worker_result_sha256'] and worker['passed'] is True and worker['failure'] is None,
         'actual worker terminal')
    for key, value in CAPS.items():
        need(type(worker[key]) is int and worker[key] == value and type(launch['worker_counters'][key]) is int
             and launch['worker_counters'][key] == value, 'complete paired/zero counter ' + key)
    need(0 <= worker['own_CPU_seconds'] + worker['completed_child_CPU_seconds'] <= 30, 'worker group CPU')
    kernel = (run/'worker/f64_dyadic128_f32_box_project.so').read_bytes()
    need((len(kernel), sha(kernel)) == (worker['kernel_bytes'], worker['kernel_sha256']), 'actual ELF identity')
    emission = load(run/'worker/EMISSION_RECEIPT.json')
    need(emission['source_sha256'] == S_SHA and emission['implementation_sha256'] == p['compiler_implementation_sha256']
         and emission['exports'] == [p['native_export']], 'emitted source/implementation/export')
    commands = load(run/'worker/COMMAND_LOG.json')
    need(len(commands) == 2 and all(c['status'] == 'completed' and c['returncode'] == 0 for c in commands),
         'identity query and shared link completed')
    manifest = load(inputs/'MANIFEST.json'); captured = load(run/'worker/CALL_RESULTS.json')
    old = load(HERE/'input_review_v1/INPUT_REVIEW_DETAILS.private.json')
    need(len(captured) == len(manifest['cases']) == len(old['cases']) == 44, 'complete case arrays')
    reports = []; coordinates = search_total = full_fenv_equal = 0
    for case, report_in_list, reference in zip(manifest['cases'], captured, old['cases']):
        i = case['ordinal']; report = load(run/'worker'/('case%03d.json' % i))
        need(report == report_in_list and report['ordinal'] == i and report['name'] == case['name'], 'case identity')
        raw_out = pin_read(run/'worker', report['output'])
        need(len(raw_out) == case['output_bytes'] and report['passed'] is True
             and report['return_word'] == report['expected_return'] == reference['status'], 'independent expected status')
        before, after, restored = (bytes.fromhex(report[k]) for k in ('fenv_before_hex','fenv_after_hex','fenv_restored_hex'))
        need(len(before) == len(after) == len(restored) == 32, 'full captured FENV bytes')
        controls = [{'mxcsr': struct.unpack_from('<I', v, 28)[0], 'x87_control_word': struct.unpack_from('<H', v, 0)[0]}
                    for v in (before, after, restored)]
        need(controls == report['control_states'] and controls[0] == controls[1] == controls[2], 'independent FENV controls')
        full_fenv_equal += int(before == after == restored)
        need(report['input_and_binding_unchanged'] is True and report['all_canaries_unchanged'] is True,
             'captured input/canary checks')
        steps = None
        if case['expected_return'] == 0:
            expected = pin_read(HERE, reference['independent_output'])
            normalized = bytearray(raw_out); observed_steps = struct.unpack_from('<Q', raw_out, 232)[0]
            struct.pack_into('<Q', normalized, 232, 0)
            need(bytes(normalized) == expected, 'full independent raw output equality')
            steps = expected_depth(expected, case['physical_rows'])
            need(observed_steps == steps == report['search_steps'], 'exact index search depth')
            coordinates += case['physical_rows']
            if case['name'].startswith('original147-'):
                words = [struct.unpack_from('<Q', raw_out, 3008+j*96+40)[0] for j in range(147)]
                need(sha(struct.pack('<147I', *words)) == reference['projected_words_sha256']
                     == report['original147_stored_words_sha256'], 'old parameter output words')
        elif case['expected_return'] == 8:
            binding = pin_read(inputs, case['binding'])
            need(raw_out[:8] == b'\0'*8 and raw_out[512:768] == binding
                 and struct.unpack_from('<Q',raw_out,8)[0] == 2, 'empty zero magic and complete binding')
            steps = empty_depth(i)
            need(struct.unpack_from('<Q',raw_out,232)[0] == steps == report['search_steps'], 'empty exact search depth')
            if i == 8:
                first = pin_read(HERE, old['cases'][0]['independent_output'])
                need(raw_out[3008:3104] == first[3008:3104], 'allowed completed prefix')
        else:
            need(raw_out == b'\xa5'*len(raw_out) and report['complete_output_unchanged'] is True, 'all sentinel bytes')
        search_total += steps or 0
        reports.append({'ordinal': i, 'name': case['name'], 'native_status': report['return_word'],
                        'raw_sha256': sha(raw_out), 'independent_search_steps': steps, 'matched': True})
    need(coordinates == 1360 and search_total == worker['native_search_steps'], 'complete coordinates/search total')
    events = [json.loads(line) for line in (run/'worker/ATTEMPTS.jsonl').read_bytes().splitlines()]
    intents = [e for e in events if e['phase'] == 'before_target_call']
    returns = [e for e in events if e['phase'] == 'target_return']
    need([e['case'] for e in intents] == [e['case'] for e in returns] == list(range(44)), 'durable call pairing')
    need(all(e['passed'] is True for e in returns), 'durable successful returns')
    save(out/'CASE_REVIEW.json', reports); save(out/'POST_PIN_VERIFICATION.json', pins)
    save(out/'LAUNCH_RESULT.snapshot.json', launch_raw)
    return {'protocol_sha256': P_SHA, 'launch_result_sha256': sha(launch_raw), 'worker_result_sha256': sha(worker_raw),
        'kernel_sha256': sha(kernel), 'immutable_pins_verified': len(pins), 'native_outputs_verified': 44,
        'valid_coordinates_raw_equal': coordinates, 'structural_all_sentinel_cases': 33, 'empty_zero_magic_cases': 7,
        'exact_search_steps_independently_counted': search_total, 'fenv_control_equal_cases': 44,
        'full_fenv_byte_snapshots_equal_cases_observed': full_fenv_equal, 'reviewer_native_calls': 0,
        'reviewer_assembler_calls': 0, 'reviewer_projection_calls': 0, 'reviewer_model_calls': 0,
        'reviewer_training_updates': 0, 'reviewer_solver_calls': 0, 'new_checkpoint_candidates': 0,
        'qualification_rerun': False, 'scope': 'actual native functional receipts; no full196 R4/model/quality admission'}


if __name__ == '__main__':
    need(len(sys.argv) == 2, 'one frozen posterior protocol')
    resource.setrlimit(resource.RLIMIT_CPU, (10,10)); resource.setrlimit(resource.RLIMIT_AS,(128<<20,128<<20))
    os.umask(0o077)
    raw = Path(sys.argv[1]).read_bytes(); post = json.loads(raw)
    need(post['reviewer_source_sha256'] == sha(Path(__file__).read_bytes()), 'frozen posterior checker')
    out = HERE/'postexecution_review_v1'; out.mkdir(exist_ok=False)
    start, cpu = time.monotonic(), time.process_time()
    save(out/'CLAIM.json', {'key': post['key'], 'protocol_sha256': sha(raw), 'native_calls': 0, 'pid': os.getpid()})
    result, failure = {}, None
    try:
        result = main(post, out)
    except BaseException as exc:
        failure = {'error': repr(exc), 'traceback': traceback.format_exc()}
    result.update(passed=failure is None, failure=failure, CPU_seconds=time.process_time()-cpu,
                  wall_seconds=time.monotonic()-start)
    save(out/'RESULT.json', result); print(json.dumps(result,sort_keys=True))
    raise SystemExit(0 if failure is None else 1)
