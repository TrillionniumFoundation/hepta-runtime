"""Single bounded qualification attempt; a failed attempt is never auto-retried."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

sys.dont_write_bytecode = True


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def main():
    root = Path(__file__).resolve().parent
    freeze_raw = (root / 'SOURCE_FREEZE.json').read_bytes()
    freeze = json.loads(freeze_raw)
    for name, expected in freeze['files'].items():
        if pin((root / name).read_bytes()) != expected:
            raise ValueError('source/input changed before dispatch')
    # Existence is an irrevocable local dispatch fence, including failed runs.
    intent = {'schema': 'hepta-closed-box-static-single-attempt-v1',
              'source_freeze': pin(freeze_raw), 'request_id': 'wsp25-7b12-terminal-closed-box-static-v1',
              'command': [sys.executable, '-B', str(root / 'qualify.py')],
              'outer_wall_seconds': 30, 'child_CPU_soft_hard_seconds': [18, 20],
              'child_wall_seconds': 25, 'child_address_space_bytes': 1 << 30,
              'scientific_dispatch_bound': [0, 1], 'new_native_solver_model_DP_calls': [0, 0, 0, 0]}
    put(root / 'RUN_INTENT.json', intent)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    clock, cpu = time.monotonic(), time.process_time()
    outcome = {'schema': 'hepta-closed-box-static-execution-v1', 'scientific_completed': False,
               'automatic_retries': 0, 'scientific_subprocess_attempts': 1,
               'intent': pin((root / 'RUN_INTENT.json').read_bytes())}
    with (root / 'stdout.log').open('xb') as out, (root / 'stderr.log').open('xb') as err:
        child = subprocess.Popen(intent['command'], cwd=root, stdout=out, stderr=err)
        put(root / 'PROCESS_STARTED.json', {'pid': child.pid, 'request_id': intent['request_id']})
        try:
            outcome['returncode'] = child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            outcome['outer_timeout'] = True
            child.kill(); outcome['returncode'] = child.wait()
        out.flush(); os.fsync(out.fileno()); err.flush(); os.fsync(err.fileno())
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    outcome['child_CPU_seconds'] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    outcome['outer_CPU_seconds'] = time.process_time() - cpu
    outcome['wall_seconds'] = time.monotonic() - clock
    outcome['artifacts'] = {}
    for name in ['run/START.json', 'run/SUMMARY.json', 'run/RESULT.json', 'run/DETAILS.jsonl', 'stdout.log', 'stderr.log']:
        path = root / name
        outcome['artifacts'][name] = pin(path.read_bytes()) if path.is_file() else None
    try:
        summary = json.loads((root / 'run/SUMMARY.json').read_text())
        result = json.loads((root / 'run/RESULT.json').read_text())
        detail = (root / 'run/DETAILS.jsonl').read_bytes()
        expected = json.loads((root / 'PROTOCOL.json').read_text())['expected']
        valid = (summary == result and result['completed'] is True and
                 result['fixtures_completed'] == expected['fixtures'] and
                 result['static_verifier_calls_completed'] == expected['static_verifier_calls'] and
                 len(result['negative_controls']) == expected['negative_controls'] and
                 result['active_fixture_bound'] == [0, 0] and
                 result['active_static_verifier_bound'] == [0, 0] and
                 len(detail.splitlines()) == expected['fixtures'] and
                 hashlib.sha256(detail).hexdigest() == result['details_sha256'])
        outcome['scientific_completed'] = outcome['returncode'] == 0 and valid
    except BaseException as error:
        outcome['collection_failure_type'] = type(error).__name__
    put(root / 'EXECUTION_RECEIPT.json', outcome)
    print(json.dumps({k: outcome[k] for k in ['scientific_completed', 'returncode', 'child_CPU_seconds', 'wall_seconds']}, sort_keys=True))


if __name__ == '__main__':
    main()
