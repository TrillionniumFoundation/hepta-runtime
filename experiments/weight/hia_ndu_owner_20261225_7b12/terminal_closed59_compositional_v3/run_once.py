"""Single-use outer supervisor; preserve unknown prefixes and never retry."""
from pathlib import Path
import hashlib
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put(name, value):
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with (ROOT / name).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    if not __debug__:
        raise RuntimeError('optimized Python is outside this proof contract')
    resource.setrlimit(resource.RLIMIT_CPU, (5, 100))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024**2,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    if shutil.disk_usage(ROOT).free < 64 * 1024**2:
        raise RuntimeError('insufficient scratch before unique proof dispatch')
    if (ROOT / 'run').exists():
        raise RuntimeError('an existing proof round is not restartable')
    freeze_raw = (ROOT / 'SOURCE_FREEZE.json').read_bytes()
    for name, expected in json.loads(freeze_raw)['files'].items():
        if pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('frozen source/subject changed')
    intent = {'schema': 'hepta-closed59-compositional-run-intent-v1',
              'request_id': 'wsp25-7b12-closed59-compositional-v3', 'source_freeze': pin(freeze_raw),
              'child_CPU_soft_hard_seconds': [85, 90], 'child_wall_seconds': 115,
              'outer_wall_seconds': 120, 'launcher_CPU_soft_hard_seconds': [5, 100],
              'single_CPU': True, 'address_space_bytes': 2 * 1024**3,
              'scientific_dispatch_attempt_bound': [0, 1], 'solver_check_bound': [0, 23],
              'new_native_compiler_model_DP_gradient_world_calls': [0] * 6,
              'automatic_retries': 0}
    put('RUN_INTENT.json', intent)
    cpu, wall = time.process_time(), time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    outcome = {'schema': 'hepta-closed59-compositional-execution-v1',
               'request_id': intent['request_id'], 'round_completed': False,
               'intent': pin((ROOT / 'RUN_INTENT.json').read_bytes()), 'subprocess_attempts': 1,
               'solver_checks_bound_without_complete_result': [0, 23], 'automatic_retries': 0}
    child = None
    with (ROOT / 'stdout.log').open('xb') as out, (ROOT / 'stderr.log').open('xb') as err:
        try:
            child = subprocess.Popen([sys.executable, '-B', str(ROOT / 'run.py'), '--parent-pid', str(os.getpid())],
                                     cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
            put('PROCESS_STARTED.json', {'pid': child.pid, 'request_id': intent['request_id']})
            outcome['returncode'] = child.wait(timeout=120)
        except subprocess.TimeoutExpired:
            outcome['outer_timeout'] = True
            os.killpg(child.pid, signal.SIGKILL)
            outcome['returncode'] = child.wait()
        except BaseException as error:
            outcome.update(launcher_failure_type=type(error).__name__, returncode=None)
        finally:
            if child is not None and child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            out.flush(); os.fsync(out.fileno())
            err.flush(); os.fsync(err.fileno())
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    outcome.update(child_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                   launcher_window_CPU_seconds=time.process_time() - cpu, outer_wall_seconds=time.monotonic() - wall)
    outcome['artifacts'] = {}
    try:
        raw = (ROOT / 'run/RESULT.json').read_bytes()
        report = json.loads(raw)
        if raw != (ROOT / 'run/SUMMARY.json').read_bytes():
            raise ValueError('final SUMMARY/RESULT differ')
        for path in sorted((ROOT / 'run').iterdir()):
            if path.is_symlink() or not path.is_file():
                raise ValueError('unexpected nonregular proof artifact')
            outcome['artifacts']['run/' + path.name] = pin(path.read_bytes())
        complete = (outcome['returncode'] == 0 and report['round_completed'] is True and
                    report['positive_refinement_proved'] is True and report['expected_outcomes_all_match'] is True and
                    report['active'] is None and report['active_solver_check_bound'] == [0, 0] and
                    report['solver_checks_started'] == report['solver_checks_completed'] == 21 and
                    len(report['lemmas']) == 18 and all(r['result'] == 'unsat' for r in report['lemmas']) and
                    [c['result'] for c in report['cases']] == ['unsat', 'sat', 'sat'])
        outcome.update(round_completed=complete, reported_solver_checks_started=report['solver_checks_started'],
                       reported_solver_checks_completed=report['solver_checks_completed'],
                       reported_active_check_bound=report['active_solver_check_bound'])
        if complete:
            outcome['solver_checks_bound_without_complete_result'] = None
    except BaseException as error:
        outcome['collection_failure_type'] = type(error).__name__
    for name in ['stdout.log', 'stderr.log', 'run/SUMMARY.json']:
        path = ROOT / name
        outcome['artifacts'][name] = pin(path.read_bytes()) if path.is_file() else None
    put('EXECUTION_RECEIPT.json', outcome)
    print(json.dumps({key: outcome[key] for key in ['round_completed', 'returncode',
        'child_CPU_seconds', 'outer_wall_seconds']}, sort_keys=True))
    return 0 if outcome['round_completed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
