"""One create-only bounded launch, complete child accounting, no automatic retry."""
from pathlib import Path
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import time
from support import canonical, load_protocol, need, read_pin, sha


def create(path, value):
    raw = canonical(value)
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    need(path.read_bytes() == raw, 'owner receipt readback')


def main():
    started, cpu = time.monotonic(), time.process_time()
    os.umask(0o077)
    need(len(sys.argv) == 3, 'protocol path and SHA')
    p, raw = load_protocol(sys.argv[1], sys.argv[2])
    root = Path(p['event_root'])
    intent, result = root/'OUTER_LAUNCH_INTENT.json', root/'OUTER_RESULT.json'
    need(not intent.exists() and not result.exists() and not Path(p['output_root']).exists(), 'one event, no prior launch/run marker')
    need(shutil.disk_usage(root).free >= p['resources']['minimum_free_bytes'], 'frozen storage admission')
    prelaunch = json.loads((root/'PRELAUNCH_SAVED.json').read_text())
    need(prelaunch['protocol_sha256'] == sha(raw) and type(prelaunch['library_file_id']) is str
         and prelaunch['library_file_id'] and prelaunch['archive_sha256'], 'complete prelaunch Library checkpoint')
    worker = p['source_pins']['alias_precheck.py']
    read_pin(worker)
    create(intent, {'event_key': p['event_key'], 'protocol_sha256': sha(raw),
        'wall_start_unix_ns': time.time_ns(), 'pid': os.getpid(), 'automatic_retry': False,
        'child_launch_count': 1})
    environment = dict(os.environ, **p['resources']['thread_env'], PYTHONDONTWRITEBYTECODE='1')
    log = root/'CHILD_STDOUT_STDERR.txt'
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    timed_out = False
    with log.open('xb') as output:
        child = subprocess.Popen([p['python_entry'], '-B', worker['path'], sys.argv[1], sys.argv[2]],
            cwd=root, env=environment, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = child.wait(timeout=p['resources']['outer_wall_seconds'])
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            code = child.wait()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    elapsed = time.monotonic()-started
    complete = Path(p['output_root'])/'COMPLETE.json'
    ok = code == 0 and complete.is_file() and not timed_out and elapsed <= p['resources']['outer_wall_seconds']
    result_pin = None
    if ok:
        record = json.loads(complete.read_text())
        need(record['status'] == 'COMPLETE', 'worker terminal status')
        result_pin = record['result']; read_pin(result_pin)
    receipt = {'event_key': p['event_key'], 'protocol_sha256': sha(raw),
        'status': 'COMPLETE' if ok else 'FAILED_NO_RETRY', 'exit_code': code,
        'timeout': timed_out, 'child_launch_count': 1, 'worker_result': result_pin,
        'whole_child_user_system_CPU_seconds': (after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime),
        'owner_CPU_seconds_before_final_receipt': time.process_time()-cpu,
        'wall_seconds_including_child_exit_before_final_receipt': elapsed,
        'automatic_retry': False, 'cost_scope': 'Full reaped child; owner excludes final receipt serialization/write and its process exit.'}
    create(result, receipt)
    print(json.dumps(receipt, sort_keys=True), flush=True)
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
