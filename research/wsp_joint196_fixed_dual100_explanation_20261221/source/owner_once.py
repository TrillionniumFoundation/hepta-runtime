"""Single owned local analysis child, exact existing input and bounded logs."""
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import subprocess
import sys
import time
import traceback

from dual100_runtime import ROOT, EVENT, need, bootstrap, lower, source_checks, pin

def identity(path):
    h, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024*1024), b''):
            h.update(block); size += len(block)
    return {'bytes': size, 'sha256': h.hexdigest()}

def write_once(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main(expected):
    wall0, cpu0 = time.monotonic(), time.process_time()
    p = bootstrap(expected)
    limits = p['resources']
    out = ROOT/'owner'
    out.mkdir(mode=0o700)
    write_once(out/'RUN_STARTED.json', {'event': EVENT, 'protocol_sha256': expected,
        'pid': os.getpid(), 'started_unix_seconds': time.time(), 'attempted': True})
    child = None
    ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    result = {'event': EVENT, 'passed': False, 'attempted_children': 0, 'started_children': 0}
    def stop(*_):
        raise TimeoutError('owned analysis overall wall bound')
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(limits['owner_wall_seconds'])
    try:
        for kind, requested in ((resource.RLIMIT_CPU,(limits['worker_CPU_soft_seconds'],limits['worker_CPU_hard_seconds'])),
                                (resource.RLIMIT_AS,(limits['worker_AS_bytes'],limits['worker_AS_bytes'])),
                                (resource.RLIMIT_FSIZE,(limits['single_file_bytes'],limits['single_file_bytes']))):
            need(all(a == resource.RLIM_INFINITY or a >= b for a,b in zip(resource.getrlimit(kind),requested)),
                 'inherited worker ceiling sufficient; never raised')
        env = dict(os.environ)
        env.update(PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1',
                   WSP_DUAL100_PARENT_PID=str(os.getpid()))
        argv = [str(Path(sys.executable).resolve()), '-B', '-s', str(ROOT/'source/worker_once.py'), expected]
        result['argv'] = argv
        result['attempted_children'] = 1
        with (out/'stdout.log').open('xb') as stdout, (out/'stderr.log').open('xb') as stderr:
            child = subprocess.Popen(argv, cwd=str(ROOT), env=env, stdout=stdout, stderr=stderr,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
            result.update(started_children=1, child_pid=child.pid, child_pgid=child.pid)
            # Lower owner only after fork. The worker lowers its inherited limits
            # before selected arithmetic; parent never raises a hard limit.
            lower(resource.RLIMIT_CPU, limits['owner_CPU_soft_seconds'], limits['owner_CPU_hard_seconds'])
            lower(resource.RLIMIT_AS, limits['owner_AS_bytes'], limits['owner_AS_bytes'])
            lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            child_start = time.monotonic()
            while child.poll() is None:
                need(time.monotonic()-child_start < limits['child_wait_wall_seconds'], 'owned child wall deadline')
                need((out/'stdout.log').stat().st_size <= limits['log_bytes']
                     and (out/'stderr.log').stat().st_size <= limits['log_bytes'], 'bounded live logs')
                time.sleep(.05)
            child.wait()
        result['return_code'] = child.returncode
        need((out/'stdout.log').stat().st_size <= limits['log_bytes']
             and (out/'stderr.log').stat().st_size <= limits['log_bytes'], 'bounded final logs')
        # Receipt already accounts for the started child even if JSON is absent.
        result['stdout'] = identity(out/'stdout.log'); result['stderr'] = identity(out/'stderr.log')
        need(child.returncode == 0, 'analysis child nonzero terminal')
        path = ROOT/'run/RESULT.json'
        need(path.exists() and path.stat().st_size <= limits['single_file_bytes'], 'complete bounded child receipt')
        value = json.loads(path.read_bytes())
        result['worker_result'] = identity(path)
        complete = json.loads((ROOT/'run/COMPLETE.json').read_bytes())
        need(isinstance(value,dict) and value.get('status') == 'COMPLETE' and value.get('passed') is True
             and value.get('event') == EVENT and value.get('original_support_size') == 100
             and complete == {'event': EVENT,'result': result['worker_result'],'protocol_sha256':expected},
             'complete fixed support terminal')
        result['source_pins_after'] = source_checks(p)
        pin(Path(sys.executable).resolve(),p['runtime_python'])
        need(time.monotonic()-wall0 < limits['owner_wall_seconds'], 'owner final wall acceptance')
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024 <= limits['owner_RSS_bytes'], 'owner final observed RSS acceptance')
        result['passed'] = True
    except BaseException as exc:
        result.update(failure_type=type(exc).__name__, failure=str(exc), traceback=traceback.format_exc(limit=12))
    finally:
        if child is not None and child.poll() is None:
            # Only the unreaped original child can own this freshly created group.
            try: os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            child.wait(timeout=10)
        if child is not None:
            result['return_code'] = child.returncode
            result['child_reaped'] = True
        for name in ('stdout','stderr'):
            path = out/(name+'.log')
            if path.exists():
                result[name] = identity(path)
                if result[name]['bytes'] > limits['log_bytes']:
                    result['passed'] = False
                    result['final_log_cap_exceeded'] = True
        ru1=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['reaped_child_and_descendants_CPU_seconds']=(ru1.ru_utime+ru1.ru_stime)-(ru0.ru_utime+ru0.ru_stime)
        result['own_CPU_seconds']=time.process_time()-cpu0
        result['additive_CPU_seconds']=result['own_CPU_seconds']+result['reaped_child_and_descendants_CPU_seconds']
        result['wall_seconds']=time.monotonic()-wall0
        result['observed_peak_RSS_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        result['cost_scope']='owner self and reaped children through final complete log length/hash; excludes final receipt serialization/fsync/print'
        result['supervision']='owned process group plus worker parent-death signal; RLIMIT_CPU is per process, not aggregate cgroup'
        result['scientific_operations']=p['scientific_operations']
        signal.alarm(0)
        receipt=write_once(out/'OWNER_RESULT.json',result)
        print(json.dumps({'event':EVENT,'passed':result['passed'],'receipt':receipt},sort_keys=True),flush=True)
    return 0 if result['passed'] else 2

if __name__ == '__main__':
    need(len(sys.argv)==2,'one frozen protocol hash')
    raise SystemExit(main(sys.argv[1]))

