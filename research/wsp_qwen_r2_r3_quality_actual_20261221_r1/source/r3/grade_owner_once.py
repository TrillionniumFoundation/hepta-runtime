"""Single CPU grading owner. Prepared only until an exact root release exists."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import traceback
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from grader_io import check_manifest, check_pin, js, pin, read, sha, tree_size, write_json

def need(value, reason):
    if not value:
        raise RuntimeError(reason)

def check_archive(rec, maximum):
    need(type(rec) is dict and set(rec) == {'path','bytes','sha256'}, 'ARCHIVE_PIN_SCHEMA')
    path = Path(rec['path'])
    need(path.is_absolute() and not path.is_symlink() and path.is_file(), 'ARCHIVE_FILE')
    before = path.stat()
    need(before.st_size == rec['bytes'] <= maximum, 'PRELAUNCH_ARCHIVE_BOUND')
    fields = ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
    digest = hashlib.sha256(); count = 0
    with path.open('rb') as f:
        need(all(getattr(os.fstat(f.fileno()), k) == getattr(before, k) for k in fields), 'ARCHIVE_OPEN_IDENTITY')
        while True:
            chunk = f.read(1 << 20)
            if not chunk: break
            count += len(chunk); need(count <= maximum, 'ARCHIVE_STREAM_BOUND'); digest.update(chunk)
        need(all(getattr(os.fstat(f.fileno()), k) == getattr(before, k) for k in fields), 'ARCHIVE_FD_STABLE')
    after = path.stat()
    need(all(getattr(after, k) == getattr(before, k) for k in fields) and
         count == rec['bytes'] and digest.hexdigest() == rec['sha256'], 'PRELAUNCH_ARCHIVE_PIN')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--protocol', required=True)
    ap.add_argument('--sha256', required=True)
    args = ap.parse_args()
    started, cpu = time.monotonic(), time.process_time()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    raw = read(args.protocol, 1 << 20)
    need(sha(raw) == args.sha256, 'PROTOCOL_SHA')
    p = json.loads(raw)
    need(p['status'] == 'APPROVED_ONCE' and p['stage'] == 'grade_saved_cells', 'NO_GRADING_RELEASE')
    release = js(p['root_release_pin'])
    need(release['status'] == 'APPROVED_ONCE' and release['stage'] == p['stage'] and
         release['draft_sha256'] == p['draft_pin']['sha256'], 'RELEASE_SCOPE')
    expected = dict(js(p['draft_pin']))
    expected.update(status='APPROVED_ONCE', root_release_pin=p['root_release_pin'], draft_pin=p['draft_pin'])
    need(expected == p, 'UNDECLARED_DRAFT_CHANGE')
    saved = json.loads(read(Path(args.protocol).parent / 'PRELAUNCH_SAVED.json'))
    need(saved['protocol_sha256'] == args.sha256, 'PRELAUNCH_PROTOCOL')
    check_archive(saved['archive_pin'], p['budget']['prelaunch_archive_bytes'])
    need(os.getxattr(saved['archive_pin']['path'], 'user.library-file-id').decode() == saved['library_file_id'],
         'PRELAUNCH_LIBRARY_ID')
    need(int(os.getxattr(saved['archive_pin']['path'], 'user.library-file-version').decode()) == saved['library_version'],
         'PRELAUNCH_LIBRARY_VERSION')
    check_manifest(p['source_manifest_pin'])
    check_manifest(p['input_manifest_pin'])
    check_pin(p['worker_pin'])
    need(p['evidence_index_pin'] is not None, 'ALL_EIGHT_CELL_STATES_REQUIRED')
    out, claim = Path(p['output']), Path(p['claim'])
    need(not out.exists() and not out.is_symlink() and not claim.exists() and not claim.is_symlink(), 'EXISTING_CLAIM_OR_OUTPUT')
    ancestor = out.parent
    while not ancestor.exists():
        ancestor = ancestor.parent
    fs = os.statvfs(ancestor)
    need(fs.f_bavail * fs.f_frsize >= p['budget']['free_bytes'], 'FREE_SPACE')
    parent = os.getppid()
    need(parent > 1, 'LIVE_OUTER_OWNER_REQUIRED')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGTERM, 0, 0, 0) == 0 and os.getppid() == parent, 'OWNER_PARENT_GUARD')
    claim.parent.mkdir(parents=True, exist_ok=True)
    write_json(claim, {'event_key': p['event_key'], 'protocol_sha256': args.sha256,
                      'status': 'CLAIMED_BEFORE_CHILD', 'pid': os.getpid()})
    out.mkdir(parents=True, exist_ok=False)
    argv = [p['python_executable'], '-I', '-B', p['worker_pin']['path'], str(Path(args.protocol).resolve()), args.sha256]
    write_json(out / 'OWNER_INTENT.json', {'argv': argv, 'event_key': p['event_key'],
        'protocol_sha256': args.sha256, 'uses_signal_alarm': False})
    owner_pid = os.getpid()
    def child_guard():
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != owner_pid:
            os._exit(125)
    child = None
    result = {'status': 'FAILED', 'event_key': p['event_key'], 'protocol_sha256': args.sha256,
              'child_launches': 0, 'model_calls': 0, 'automatic_retry': False}
    try:
        with (out / 'worker.stdout').open('xb') as so, (out / 'worker.stderr').open('xb') as se:
            child_started = time.monotonic()
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=so, stderr=se,
                                     start_new_session=True, preexec_fn=child_guard)
            result['child_launches'] = 1
            try:
                result['returncode'] = child.wait(timeout=p['budget']['child_wall_seconds'])
            except subprocess.TimeoutExpired:
                result['child_timeout'] = True
                os.killpg(child.pid, signal.SIGKILL)
                result['returncode'] = child.wait()
            result['full_child_wall_seconds'] = time.monotonic() - child_started
        result['combined_log_bytes'] = sum((out / n).stat().st_size for n in ('worker.stdout', 'worker.stderr'))
        need(result['combined_log_bytes'] <= p['budget']['log_bytes'], 'FINAL_LOG_SIZE')
        result['source_after'] = check_manifest(p['source_manifest_pin'])
        result['inputs_after'] = check_manifest(p['input_manifest_pin'])
        result['output_bytes'] = tree_size(out)
        result['result_pin'] = pin(out / 'RESULT.json') if (out / 'RESULT.json').is_file() else None
        if result['result_pin']:
            worker = js(result['result_pin'])
            need(worker['event_key'] == p['event_key'] and worker['protocol_sha256'] == args.sha256,
                 'WORKER_EVENT_IDENTITY')
            result['worker_status'] = worker['status']
        else:
            result['worker_status'] = 'UNKNOWN_NO_RESULT'
    except BaseException as exc:
        result['error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result['child_cpu_seconds'] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        result['owner_cpu_seconds_through_closure'] = time.process_time() - cpu
        result['combined_cpu_seconds_through_closure'] = result['child_cpu_seconds'] + result['owner_cpu_seconds_through_closure']
        result['owner_wall_seconds_through_closure'] = time.monotonic() - started
        result['peak_child_rss_bytes'] = after.ru_maxrss * 1024
        result['cost_scope'] = 'Owner entry through child reap, evidence checks, and terminal input/source closure; before final receipt serialization. A separate outer launch-to-exit receipt covers remaining work.'
    passed = (result.get('returncode') == 0 and not result.get('error') and not result.get('child_timeout') and
        result.get('worker_status') == 'COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES' and
        result.get('full_child_wall_seconds', float('inf')) <= p['budget']['child_wall_seconds'] and
        result['owner_wall_seconds_through_closure'] <= p['budget']['wall_seconds'] and
        result['combined_cpu_seconds_through_closure'] <= p['budget']['cpu_seconds'] and
        result['peak_child_rss_bytes'] <= p['budget']['rss_bytes'] and
        result.get('output_bytes', float('inf')) <= p['budget']['output_bytes'])
    result['status'] = 'COMPLETE' if passed else 'FAILED_NO_RETRY'
    write_json(out / 'OWNER_RECEIPT.json', result)
    write_json(str(claim) + '.terminal.json', {'event_key': p['event_key'], 'status': result['status'],
        'owner_receipt_pin': pin(out / 'OWNER_RECEIPT.json')})
    return 0 if passed else 1

if __name__ == '__main__':
    raise SystemExit(main())
