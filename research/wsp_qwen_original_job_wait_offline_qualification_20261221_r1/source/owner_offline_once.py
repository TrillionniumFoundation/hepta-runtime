"""One local fakeCLI child, complete reaped-child accounting, no provider calls."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import signal
import stat
import subprocess
import sys
import time


class OwnerLimit(BaseException):
    pass


def require(value, message):
    if not value:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def write_once(path, value):
    with path.open('xb') as f:
        f.write(encode(value)); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity(path, maximum=16777216):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                0 <= before.st_size <= maximum, 'PIN_TYPE_SIZE')
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 262144)
            if not b:
                break
            h.update(b)
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                'PIN_CHANGED_DURING_READ')
        return {'bytes':before.st_size, 'sha256':h.hexdigest()}
    finally:
        os.close(fd)


def verify(base, pins):
    rows = []
    for item in pins:
        p = Path(item['path'])
        p = p if p.is_absolute() else base/p
        got = identity(p)
        require(got == {k:item[k] for k in ('bytes','sha256')}, 'PIN_MISMATCH_' + p.name)
        rows.append({'path':str(p), **got})
    return rows


def sizes(*roots):
    total = 0
    files = 0
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob('*'):
            require(not p.is_symlink(), 'OUTPUT_SYMLINK')
            if p.is_file():
                n = p.stat().st_size
                require(n <= 2097152, 'OUTPUT_SINGLE_FILE')
                total += n; files += 1
    require(total <= 8388608 and files <= 128, 'OUTPUT_TOTAL_OR_COUNT')
    return {'bytes':total, 'files':files}


def stop_child(proc):
    if proc is None or proc.poll() is not None:
        return
    for sig, timeout in ((signal.SIGTERM, 0.5), (signal.SIGKILL, 1.0)):
        if proc.poll() is not None:
            break
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass


def main():
    started = time.monotonic(); cpu = time.process_time()
    ap = argparse.ArgumentParser()
    ap.add_argument('--plan', required=True)
    ap.add_argument('--plan-sha256', required=True)
    args = ap.parse_args()
    plan_path = Path(args.plan)
    require(plan_path.is_absolute(), 'ABSOLUTE_PLAN')
    plan_pin = identity(plan_path, 2097152)
    require(plan_pin['sha256'] == args.plan_sha256, 'PLAN_SHA')
    plan = json.loads(plan_path.read_bytes())
    base = Path(plan['preparation_root'])
    require(Path(__file__).resolve() == base/plan['owner_source_pin']['path'], 'OWNER_SOURCE_PATH')
    require(plan['status'] == 'ROOT_AUTHORIZED_ONCE_INSTRUMENTATION', 'OWNER_NOT_RELEASED')
    require(str(Path(sys.executable).resolve()) == plan['python']['path'], 'PYTHON_PATH')
    for which, soft, hard in ((resource.RLIMIT_CPU,12,13),
                              (resource.RLIMIT_AS,268435456,268435456),
                              (resource.RLIMIT_FSIZE,2097152,2097152)):
        old = resource.getrlimit(which)
        require(all(x == resource.RLIM_INFINITY or x >= y for x,y in zip(old,(soft,hard))),
                'NO_RAISING_INHERITED_RESOURCE_LIMIT')
        resource.setrlimit(which,(soft,hard))
    def alarm(signum, frame):
        raise OwnerLimit('OWNER_WALL_LIMIT')
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, max(0.001,30-(time.monotonic()-started)))
    before_pins = verify(base, plan['pins'])
    require(identity(plan_path,2097152) == plan_pin, 'PLAN_CHANGED_BEFORE')
    marker = json.loads((base/'PRELAUNCH_SAVED.json').read_bytes())
    require(marker['owner_plan_sha256'] == plan_pin['sha256'] and
            marker['protocol_sha256'] == plan['protocol_pin']['sha256'], 'PRELAUNCH_BINDING')
    archive = Path(marker['archive_path'])
    require(identity(archive) == {k:marker[k] for k in ('bytes','sha256')}, 'PRELAUNCH_ARCHIVE')
    require(os.getxattr(archive,'user.library-file-id').decode() == marker['library_file_id'] and
            os.getxattr(archive,'user.library-file-version').decode() == str(marker['library_version']),
            'PRELAUNCH_LIBRARY_IDENTITY')
    out = Path(plan['owner_output']); child_out = Path(plan['child_output'])
    require(not out.exists() and not child_out.exists(), 'ONCE_OUTPUT_ALREADY_EXISTS')
    require(30-(time.monotonic()-started) >= 25, 'NO_FULL_CHILD_AND_CLOSURE_BUDGET')
    claim = Path(plan['once_claim'])
    write_once(claim, {'event_key':plan['event_key'],'owner_plan_sha256':plan_pin['sha256'],
        'protocol_sha256':plan['protocol_pin']['sha256'],'created_at_unix_ns':time.time_ns(),
        'at_most_one_child':True,'no_retry_after_any_launch_uncertainty':True})
    out.mkdir(mode=0o700, exist_ok=False)
    write_once(out/'INTENT.json', {'argv':plan['child_argv'],'event_key':plan['event_key'],
        'owner_plan_sha256':plan_pin['sha256'],'source_input_before':before_pins,
        'fixture_provider_model_calls_before':0,'child_launches_allowed':1})
    proc = None; failure = None; child_start = child_end = None
    child_usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    local_stdout = out/'child.stdout'; local_stderr = out/'child.stderr'
    try:
        with local_stdout.open('xb',buffering=0) as stdout, local_stderr.open('xb',buffering=0) as stderr:
            child_start = time.monotonic()
            proc = subprocess.Popen(plan['child_argv'],cwd=str(base),stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True)
            write_once(out/'CHILD_STARTED.json', {'pid':proc.pid,'started_at_unix_ns':time.time_ns()})
            try:
                proc.wait(timeout=max(0.001,20-(time.monotonic()-child_start)))
            finally:
                stop_child(proc)
                child_end = time.monotonic()
            os.fsync(stdout.fileno()); os.fsync(stderr.fileno())
        require(proc.returncode == 0 and child_end-child_start <= 20, 'CHILD_EXIT_OR_WALL_GATE')
    except BaseException as exc:
        failure = {'type':type(exc).__name__,'message':str(exc)[:300]}
        stop_child(proc)
        if child_start is not None:
            child_end = time.monotonic()
    child_usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu = child_usage_after.ru_utime+child_usage_after.ru_stime-child_usage_before.ru_utime-child_usage_before.ru_stime
    result = None; final_pins = None; output_size = None
    try:
        require(proc is not None and proc.poll() is not None, 'CHILD_NOT_REAPED')
        require(child_cpu <= 10, 'COMPLETE_CHILD_CPU_GATE')
        final_pins = verify(base,plan['pins'])
        require(final_pins == before_pins and identity(plan_path,2097152) == plan_pin, 'FINAL_IDENTITY_GATE')
        output_size = sizes(out,child_out)
        result_path = child_out/'RESULT.json'
        if result_path.exists():
            result = json.loads(result_path.read_bytes())
        require(result is not None and result['status'] == 'COMPLETE' and len(result['cases']) == 10 and
                all(x['passed'] is True for x in result['cases']) and
                result['actual_provider_calls'] == 0 and result['actual_model_calls'] == 0 and
                result['source_input_final_hashes_passed'] is True, 'TEN_CASE_AND_IDENTITY_GATE')
    except BaseException as exc:
        if failure is None:
            failure = {'type':type(exc).__name__,'message':str(exc)[:300]}
    wall = time.monotonic()-started; self_cpu = time.process_time()-cpu
    resource_ok = wall <= 30 and self_cpu <= 2 and child_cpu+self_cpu <= 12
    terminal = {'schema':'hepta.qwen.offline_wait.owner.v1','event_key':plan['event_key'],
        'status':'COMPLETE' if failure is None and resource_ok else 'FAILED_NO_RETRY',
        'failure':failure,'owner_plan_sha256':plan_pin['sha256'],'protocol_sha256':plan['protocol_pin']['sha256'],
        'child_launches':int(proc is not None),'child_exit_code':proc.returncode if proc is not None else None,
        'child_reaped':proc is not None and proc.poll() is not None,
        'child_wall_launch_through_reap_seconds':child_end-child_start if child_end is not None else None,
        'complete_child_user_CPU_seconds':child_usage_after.ru_utime-child_usage_before.ru_utime,
        'complete_child_system_CPU_seconds':child_usage_after.ru_stime-child_usage_before.ru_stime,
        'complete_child_CPU_seconds':child_cpu,'child_peak_RSS_bytes':child_usage_after.ru_maxrss*1024,
        'owner_CPU_seconds':self_cpu,'owner_wall_seconds':wall,
        'owner_cost_scope':'Through final source/input hashes and output enumeration, before terminal serialization; full child launch-through-reap cost is complete and not added to nested fixture samples',
        'combined_owner_plus_reaped_child_CPU_seconds':self_cpu+child_cpu,
        'resource_acceptance':resource_ok,'output_at_sample':output_size,
        'source_input_final_hashes_passed':final_pins==before_pins,
        'fixture_result':identity(child_out/'RESULT.json',2097152) if (child_out/'RESULT.json').exists() else None,
        'provider_calls':0,'model_calls':0,'grading_calls':0,
        'limits_scope':'Helper-only offline fixture; no live caller collection, cancellation or scientific quality qualification'}
    write_once(out/'OWNER_RESULT.json',terminal)
    final_size=sizes(out,child_out)
    require(time.monotonic()-started <= 30 and time.process_time()-cpu <= 2 and
            time.process_time()-cpu+child_cpu <= 12, 'POST_TERMINAL_OWNER_RESOURCE_GATE')
    write_once(out/'OWNER_END.json', {'owner_plan_sha256':plan_pin['sha256'],
        'status':terminal['status'],'owner_result_pin':identity(out/'OWNER_RESULT.json',2097152),
        'final_gate_passed':True,'output_after_terminal':final_size,
        'owner_wall_after_terminal_write_seconds':time.monotonic()-started})
    require(time.monotonic()-started <= 30, 'FINAL_OWNER_WALL_GATE')
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps({'status':terminal['status'],'child_exit_code':terminal['child_exit_code'],
        'complete_child_CPU_seconds':child_cpu,'child_wall_seconds':terminal['child_wall_launch_through_reap_seconds'],
        'owner_result_sha256':identity(out/'OWNER_RESULT.json',2097152)['sha256']},sort_keys=True))
    return 0 if terminal['status']=='COMPLETE' else 1


if __name__ == '__main__':
    raise SystemExit(main())
