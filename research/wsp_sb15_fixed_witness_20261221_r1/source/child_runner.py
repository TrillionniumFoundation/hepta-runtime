"""Single owned solver process and complete log/terminal accounting."""
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import time
from saved_bytes_io import need, sha, pin_file
from runtime_contract import ROOT


def solver_once(p, protocol_sha, matrix_sha, writer, counts, budget):
    logs = ROOT / 'run/solver_logs'
    logs.mkdir(mode=0o700, exist_ok=False)
    env = dict(os.environ, WSP_SB_EXPECTED_PARENT_PID=str(os.getpid()),
               PYTHONDONTWRITEBYTECODE='1', **p['thread_env'])
    cmd = [p['runtime_python']['path'], '-I', '-B', str(ROOT / 'source/solve_once.py'),
           protocol_sha, matrix_sha]
    proc = None
    started = time.monotonic()
    child_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    error = None
    try:
        with (logs / 'stdout').open('xb') as stdout, (logs / 'stderr').open('xb') as stderr:
            writer.write('SOLVER_PROCESS_INTENT.json', {'argv': cmd, 'new_session': False})
            proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, start_new_session=False)
            counts['solver_processes_started'] += 1
            while proc.poll() is None:
                budget()
                need(time.monotonic() - started < p['resources']['solver_child_wall_seconds'], 'solver child wall')
                need(all((logs / k).stat().st_size <= p['resources']['log_bytes_per_stream']
                         for k in ('stdout', 'stderr')), 'solver live log cap')
                time.sleep(.05)
            proc.wait()
            need(time.monotonic() - started < p['resources']['solver_child_wall_seconds'], 'reaped solver wall')
            need(all((logs / k).stat().st_size <= p['resources']['log_bytes_per_stream']
                     for k in ('stdout', 'stderr')), 'solver final log cap')
    except BaseException as exc:
        error = repr(exc)
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                proc.wait(timeout=2)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        log_pins = {}
        for name in ('stdout', 'stderr'):
            path = logs / name
            if path.exists():
                log_pins[name] = pin_file(path)
        receipt = {'attempted': True, 'started': proc is not None,
                   'pid': None if proc is None else proc.pid,
                   'returncode': None if proc is None else proc.returncode,
                   'child_reaped': proc is not None and proc.returncode is not None,
                   'wall_seconds': time.monotonic() - started,
                   'reaped_child_CPU_seconds': after.ru_utime + after.ru_stime - child_cpu.ru_utime - child_cpu.ru_stime,
                   'logs': log_pins, 'error': error,
                   'optimizer_count_not_inferred_from_missing_response': True}
        writer.write('SOLVER_PROCESS_TERMINAL.json', receipt)
    need(error is None and proc is not None and proc.returncode == 0, 'sole solver process not complete')
    raw = (ROOT / 'run/solver/RESULT.json').read_bytes()
    doc = json.loads(raw)
    need(doc['status'] == 'COMPLETE' and doc['protocol_sha256'] == protocol_sha
         and doc['matrix_sha256'] == matrix_sha and doc['optimizer_calls_attempted'] == 1
         and doc['optimizer_calls_returned'] == 1, 'complete original solver result binding')
    counts['optimizer_calls_attempted'] = counts['optimizer_calls_returned'] = 1
    return doc, {'bytes': len(raw), 'sha256': sha(raw)}

