"""Single local owner. Per-process limits, process-group cleanup and pdeath binding."""
from pathlib import Path
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from saved_bytes_io import Writer, need, sha, pin_file
from runtime_contract import (bootstrap, inherited_worker_limits, apply_limits,
                              source_checks, runtime_checks, Budget)


def main():
    started, cpu = time.monotonic(), time.process_time()
    child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    os.umask(0o077)
    expected = sys.argv[1]
    p = bootstrap(expected)
    out = ROOT / 'owner'
    out.mkdir(mode=0o700, exist_ok=False)
    writer = Writer(out, 4 * 1024 * 1024, 16 * 1024 * 1024)
    writer.write('OWNER_STARTED.json', {'event_key': p['event_key'], 'protocol_sha256': expected,
                                      'pid': os.getpid(), 'single_dispatch': True})
    proc, error, code = None, None, None
    result = {'schema': 'wsp.sb15.owner-result.v1', 'event_key': p['event_key'],
              'protocol_sha256': expected, 'passed': False, 'worker_process_attempted': True,
              'worker_process_started': False, 'not_a_cgroup_or_whole_host_resource_claim': True}
    budget = Budget(p, 'owner', started)
    child_start = None
    try:
        inherited_worker_limits(p)
        fs = os.statvfs(ROOT)
        result['free_output_bytes_before_dispatch'] = fs.f_bavail * fs.f_frsize
        need(result['free_output_bytes_before_dispatch'] >= p['resources']['minimum_free_output_bytes'],
             'predeclared free output space before child dispatch')
        env = dict(os.environ, WSP_SB_EXPECTED_PARENT_PID=str(os.getpid()),
                   PYTHONDONTWRITEBYTECODE='1', **p['thread_env'])
        argv = [p['runtime_python']['path'], '-I', '-B', str(ROOT / 'source/worker_once.py'), expected]
        with (out / 'stdout').open('xb') as stdout, (out / 'stderr').open('xb') as stderr:
            writer.write('WORKER_PROCESS_INTENT.json', {'argv': argv, 'start_new_session': True})
            child_start = time.monotonic()
            proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, start_new_session=True)
            result.update(worker_process_started=True, child_pid=proc.pid)
            # Only now lower the owner's limits: child must not inherit these lower hard limits.
            apply_limits(p, 'owner')
            while proc.poll() is None:
                budget()
                need(time.monotonic() - child_start < p['resources']['owner_child_wall_seconds'],
                     'fixed owned worker wall')
                need(all((out / k).stat().st_size <= p['resources']['log_bytes_per_stream']
                         for k in ('stdout', 'stderr')), 'owner live log cap')
                time.sleep(.05)
            code = proc.wait()
            need(time.monotonic() - child_start < p['resources']['owner_child_wall_seconds'],
                 'reaped worker wall acceptance')
            need(all((out / k).stat().st_size <= p['resources']['log_bytes_per_stream']
                     for k in ('stdout', 'stderr')), 'owner final log cap')
        need(code == 0, 'worker exit is not complete')
        raw = (ROOT / 'run/RESULT.json').read_bytes()
        doc = json.loads(raw)
        need(doc['status'] == 'COMPLETE' and doc['protocol_sha256'] == expected
             and doc['event_key'] == p['event_key'], 'full worker terminal result identity')
        result['worker_result'] = {'bytes': len(raw), 'sha256': sha(raw)}
        result['accepted_fixed_design'] = doc['accepted_fixed_design']
        result['worker_decision'] = doc['decision']
        result['passed'] = True
    except BaseException as exc:
        error = repr(exc)
        result['traceback'] = traceback.format_exc()
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=2)
        if proc is not None:
            code = proc.returncode
        result.update(error=error, returncode=code, child_reaped=proc is not None and code is not None)
        result['logs'] = {}
        for name in ('stdout', 'stderr'):
            path = out / name
            if path.exists():
                result['logs'][name] = pin_file(path)
        try:
            result['source_pins_after'] = source_checks(p)
            result['runtime_pins_after'] = runtime_checks(p)
            for key in ('B_archive', 'original_SB_archive', 'semantic_archive'):
                pin = p[key]
                need(pin_file(Path(pin['path'])) == {k: pin[k] for k in ('bytes', 'sha256')}, 'owner final original archive identity')
            need(all(v['bytes'] <= p['resources']['log_bytes_per_stream'] for v in result['logs'].values()),
                 'final hashed log cap')
            if child_start is not None:
                need(time.monotonic() - child_start < p['resources']['owner_child_wall_seconds'],
                     'terminal child observation wall bound')
            bytes_used = sum(x.stat().st_size for sub in ('owner', 'run')
                             for x in (ROOT / sub).rglob('*') if x.is_file())
            need(bytes_used <= p['resources']['total_output_bytes'], 'whole event current output cap')
            result['output_bytes_before_final_receipt'] = bytes_used
            budget()
        except BaseException as exc:
            result.update(passed=False, final_identity_or_resource_error=repr(exc))
        if error is not None:
            result['passed'] = False
        child_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        child_cpu = child_after.ru_utime + child_after.ru_stime - child_before.ru_utime - child_before.ru_stime
        own_cpu = time.process_time() - cpu
        result.update(owner_self_CPU_seconds=own_cpu, reaped_child_CPU_seconds=child_cpu,
            additive_CPU_seconds=own_cpu + child_cpu, owner_wall_seconds=time.monotonic() - started,
            owner_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
            child_cost_includes_reaped_solver_and_is_not_added_twice=True,
            cost_sample_after_final_log_hashes_and_identities=True,
            final_receipt_serialization_fsync_print_excluded_from_sample=True)
        if own_cpu + child_cpu > p['resources']['aggregate_CPU_soft_seconds']:
            result.update(passed=False, aggregate_CPU_acceptance_failed=True)
        writer.write('OWNER_RESULT.json', result, final=True)
        signal.alarm(0)
        print(json.dumps({'passed': result['passed'], 'returncode': code,
                          'additive_CPU_seconds': result['additive_CPU_seconds']}), flush=True)
    return 0 if result['passed'] else 2


if __name__ == '__main__':
    raise SystemExit(main())

