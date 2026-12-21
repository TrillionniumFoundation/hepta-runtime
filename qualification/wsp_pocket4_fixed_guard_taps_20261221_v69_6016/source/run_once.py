"""Normal one-shot supervisor; SOURCE ONLY until root admits the fixed request."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import subprocess
import time

B = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes() != raw:
        raise ValueError('parent receipt readback')


def main():
    before_cpu = time.process_time_ns()
    before_wall = time.monotonic_ns()
    ready = json.loads((B / 'READY.json').read_bytes())
    if ready['key'] != 'wsp601614-pocket4-first-act-guard-two-exact-dots-20261221-v1':
        raise ValueError('unique key')
    def verify():
        for item in ready['pins']:
            path = Path(item['path'])
            if path.is_symlink():
                raise ValueError('source/input symlink')
            raw = path.read_bytes()
            if len(raw) != item['bytes'] or sha(raw) != item['sha256']:
                raise ValueError('source/input pin: ' + str(path))
        host = ready['python']
        path = Path(host['resolved_path'])
        st = path.stat()
        if st.st_uid != host['uid'] or st.st_gid != host['gid'] or st.st_mode & 511 != host['mode'] or len(path.read_bytes()) != host['bytes'] or sha(path.read_bytes()) != host['sha256']:
            raise ValueError('platform Python metadata/bytes')
    verify()
    execution = Path(ready['execution_directory'])
    if execution.exists():
        raise ValueError('execution directory already exists')
    write(B / 'EXECUTION_CLAIM.json', {'key': ready['key'], 'one_child_maximum': 1, 'automatic_retry': False, 'pins': ready['pins']})
    execution.mkdir(mode=0o700)
    resource.setrlimit(resource.RLIMIT_CPU, (3, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def limits():
        resource.setrlimit(resource.RLIMIT_CPU, (3, 4))
        resource.setrlimit(resource.RLIMIT_AS, (128 * 1048576, 128 * 1048576))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.nice(15)
    previous = resource.getrusage(resource.RUSAGE_CHILDREN)
    timed_out = False
    cleanup_signal = None
    process = None
    with (execution / 'STDOUT.log').open('xb') as stdout, (execution / 'STDERR.log').open('xb') as stderr:
        process = subprocess.Popen(ready['proposed_argv'], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, cwd='/', preexec_fn=limits, start_new_session=True, env={'PATH': '/usr/bin:/bin', 'PYTHONHASHSEED': '0', 'LC_ALL': 'C'})
        resource.setrlimit(resource.RLIMIT_CPU, (3, 5))
        try:
            code = process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            timed_out = True
            cleanup_signal = 'SIGKILL_for_normal_deadline_only'
            os.killpg(process.pid, signal.SIGKILL)
            code = process.wait()
        stdout.flush()
        stderr.flush()
        os.fsync(stdout.fileno())
        os.fsync(stderr.fileno())
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    unchanged = False
    verification_error = None
    try:
        verify()
        unchanged = True
    except Exception as exc:
        verification_error = {'type': type(exc).__name__, 'message': str(exc)}
    files = []
    for path in sorted(execution.rglob('*')):
        if path.is_file():
            raw = path.read_bytes()
            files.append({'path': str(path.relative_to(execution)), 'bytes': len(raw), 'sha256': sha(raw)})
    result_path = execution / 'scientific/RESULT.json'
    completed = False
    if result_path.is_file():
        result = json.loads(result_path.read_bytes())
        completed = result.get('status') == 'COMPLETED_TWO_FIXED_DOTS' and result.get('counts', {}).get('integer_products') == 1536 and result.get('counts', {}).get('integer_additions') == 1536 and result.get('counts', {}).get('exact_dot_products') == 2
    receipt = {'key': ready['key'], 'child_launches': 1, 'returncode': code, 'timed_out': timed_out, 'cleanup_signal': cleanup_signal,
               'passed': code == 0 and not timed_out and unchanged and completed, 'input_source_pins_unchanged': unchanged, 'verification_error': verification_error,
               'child_cpu_measurement': 'RUSAGE_CHILDREN difference; exactly one child in this parent',
               'child_user_seconds': after.ru_utime - previous.ru_utime, 'child_system_seconds': after.ru_stime - previous.ru_stime,
               'parent_cpu_ns_before_receipt': time.process_time_ns() - before_cpu, 'wall_ns_before_receipt': time.monotonic_ns() - before_wall,
               'files': files, 'scope': 'two exact stored-word dot products only; no model/covariance/fit/native; no fault-injection experiment'}
    write(execution / 'PROCESS_RECEIPT.json', receipt)
    print(json.dumps(receipt, sort_keys=True))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
