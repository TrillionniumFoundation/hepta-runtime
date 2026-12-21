"""One owned C_B worker, zero or one numerical grandchild by frozen original-support branch."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from concat_runtime import bootstrap, source_checks, need, only_lower, sha


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    need(path.read_bytes() == raw, 'owner terminal readback')
    return {'bytes': len(raw), 'sha256': sha(raw)}


def main():
    os.umask(0o077)
    need(len(sys.argv) == 2, 'one fixed protocol identity')
    expected = sys.argv[1]
    p = bootstrap(expected)
    limits = p['resources']
    started, cpu = time.monotonic(), time.process_time()
    inherited = {}
    for name, kind, required in [
        ('CPU', resource.RLIMIT_CPU, (limits['worker_CPU_soft_seconds'], limits['worker_CPU_hard_seconds'])),
        ('AS', resource.RLIMIT_AS, (limits['worker_AS_bytes'], limits['worker_AS_bytes'])),
        ('FSIZE', resource.RLIMIT_FSIZE, (limits['single_file_bytes'], limits['single_file_bytes']))]:
        previous = resource.getrlimit(kind)
        need(all(a == resource.RLIM_INFINITY or a >= b for a, b in zip(previous, required)),
             'inherited worker ceiling sufficient; no limit may be raised')
        inherited[name] = {'observed': list(previous), 'required_for_worker': list(required)}
    only_lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(not (ROOT / 'run').exists(), 'no existing scientific run')
    out = ROOT / 'owner'
    out.mkdir(mode=0o700, exist_ok=False)
    argv = [p['runtime_python']['path'], '-I', '-B', str(ROOT / 'source/run_concat_diagnostic.py'), expected]
    request = {'event_key': p['event_key'], 'protocol_sha256': expected, 'argv': argv,
               'automatic_retry': False, 'inherited_limits_preflight': inherited}
    write(out / 'ATTEMPTED.json', request)
    env = os.environ.copy()
    env.update(p['thread_env'])
    env['WSP_CONCAT_EXPECTED_PARENT_PID'] = str(os.getpid())
    result = {'schema': 'hepta.anchor-safe-CB.owner.v1', 'event_key': p['event_key'],
              'protocol_sha256': expected, 'passed': False, 'child_started': False, 'child_reaped': False,
              'decision': 'UNDECIDED', 'quality_admission': False, 'automatic_retry': False,
              'owner_is_not_a_cgroup': True, 'one_original_process_group_plus_parent_death_binding': True}
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    child = None
    def alarm(*_):
        raise TimeoutError('fixed owner wall deadline')
    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(limits['owner_wall_seconds'])
    try:
        with (out / 'stdout').open('xb') as stdout, (out / 'stderr').open('xb') as stderr:
            child = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                     stdout=stdout, stderr=stderr, start_new_session=True)
            result.update(child_started=True, child_pid=child.pid)
            write(out / 'STARTED.json', {**request, 'pid': child.pid, 'process_group': child.pid})
            # Never make the worker inherit the owner's smaller hard ceilings.
            only_lower(resource.RLIMIT_CPU, limits['owner_CPU_soft_seconds'], limits['owner_CPU_hard_seconds'])
            only_lower(resource.RLIMIT_AS, limits['owner_AS_bytes'], limits['owner_AS_bytes'])
            began = time.monotonic()
            while child.poll() is None:
                if time.monotonic() - began > limits['owner_child_wall_seconds']:
                    result['forced_stop_reason'] = 'FIXED_OWNER_CHILD_WALL'
                    os.killpg(child.pid, signal.SIGKILL)
                    break
                if any((out / name).stat().st_size > limits['monitored_log_bytes_per_stream'] for name in ('stdout', 'stderr')):
                    result['forced_stop_reason'] = 'FIXED_OWNER_LOG_LIMIT'
                    os.killpg(child.pid, signal.SIGKILL)
                    break
                time.sleep(0.1)
            result['child_exit_code'] = child.wait(timeout=10)
            result['child_reaped'] = True
            stdout.flush(); os.fsync(stdout.fileno())
            stderr.flush(); os.fsync(stderr.fileno())
        need(result['child_exit_code'] == 0 and not result.get('forced_stop_reason'), 'owned worker completed within budget')
        raw = (ROOT / 'run/RESULT.json').read_bytes()
        complete = json.loads((ROOT / 'run/COMPLETE.json').read_bytes())
        need(complete['status'] == 'COMPLETE' and complete['event_key'] == p['event_key']
             and complete['result'] == {'bytes': len(raw), 'sha256': sha(raw)}, 'complete original result binding')
        worker = json.loads(raw)
        need(worker['status'] == 'COMPLETE' and worker['event_key'] == p['event_key']
             and worker['protocol_sha256'] == expected and worker['quality_admission'] is False, 'worker terminal identity')
        c = worker['counts']
        need(c['input_pin_checks_before'] == c['input_pin_checks_after'] == 548
             and c['safe_state_records_bound'] == 76522 and c['safe_world_files_bound'] == 177
             and c['saved_advantage_sign_checks'] == 573302 and c['safe_evidence_pins_after'] == 179
             and c['retained_FB_rows_checked'] == 100 and c['retained_FB_exact_coefficient_identities_checked'] == 149
             and c['retained_FB_evidence_pins_after'] == 4,
             'complete unchanged original and saved-safety inputs')
        support_raw = (ROOT / 'run/RETAINED_FB_SUPPORT_MEMBERSHIP.private.json').read_bytes()
        need(worker['retained_support_membership'] == {'bytes':len(support_raw),'sha256':sha(support_raw)}, 'fixed support terminal pin')
        support = json.loads(support_raw)
        if worker['decision_route'] == 'ORIGINAL_EXACT_SUPPORT_RETAINED_BY_CB':
            need(support['passed'] is True and worker['decision'] == 'PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED'
                 and c['optimizer_calls_attempted'] == c['optimizer_calls_returned'] == c['solver_processes_started'] == 0
                 and c['comparison_rows_compiled'] == c['normalization_rows_compiled'] == 0
                 and not (ROOT / 'run/SOLVER_PROCESS_INTENT.json').exists(), 'zero-solver exact carryover branch')
        else:
            need(worker['decision_route'] == 'ONE_FRESH_CB_LP' and support['passed'] is False
                 and c['comparison_rows_compiled'] == c['anchor_unsafe_comparisons_expected']
                 and 0 <= c['comparison_rows_compiled'] <= 210129 and c['normalization_rows_compiled'] == 299
                 and c['optimizer_calls_attempted'] == c['optimizer_calls_returned'] == c['solver_processes_started'] == 1,
                 'one and only one C_B solve after nontransfer')
        need(worker['decision'] in ('PROVEN_IDEAL_ANCHOR_SAFE_FEASIBLE', 'PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED', 'UNDECIDED'),
             'bounded mathematical conclusion vocabulary')
        result.update(passed=True, decision=worker['decision'], worker_result={'bytes': len(raw), 'sha256': sha(raw)})
    except BaseException as error:
        result['error'] = repr(error)
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            result['child_exit_code'] = child.wait(timeout=10)
            result['child_reaped'] = True
        # Any live worker is killed as its original group before wait. The
        # numerical child also has its own parent-death SIGKILL binding.
        # Do not signal a recycled group identifier after its owner is reaped.
        try:
            result['source_pins_verified_after'] = source_checks(p)
        except BaseException as error:
            result.update(passed=False, decision='UNDECIDED', terminal_source_error=repr(error))
        result['logs'] = {}
        for name in ('stdout', 'stderr'):
            path = out / name
            if path.exists():
                digest, length = hashlib.sha256(), 0
                with path.open('rb') as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(block)
                        length += len(block)
                result['logs'][name] = {'bytes': length, 'sha256': digest.hexdigest(), 'retained_complete': True}
                if length > limits['monitored_log_bytes_per_stream']:
                    result.update(passed=False, decision='UNDECIDED', terminal_log_limit_exceeded=True)
        result['known_solver_process_intent'] = (ROOT / 'run/SOLVER_PROCESS_INTENT.json').exists()
        result['known_solver_terminal'] = (ROOT / 'run/SOLVER_PROCESS_TERMINAL.json').exists()
        result['missing_solver_response_is_not_zero_calls'] = True
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(reaped_worker_and_descendant_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                      owner_CPU_seconds=time.process_time() - cpu, wall_seconds=time.monotonic() - started,
                      nested_worker_and_solver_costs_not_added_again=True,
                      cost_sample_after_complete_log_hashes=True,
                      final_receipt_serialization_and_terminal_print_excluded_from_cost_sample=True)
        identity = write(out / 'OWNER_RESULT.json', result)
        signal.alarm(0)
        print(json.dumps({'passed': result['passed'], 'decision': result['decision'], 'owner_result': identity}), flush=True)
    return 0 if result['passed'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
