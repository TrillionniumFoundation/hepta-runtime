"""One owned child, process-group cleanup and exact terminal identity; no model import."""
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

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()

def write(path, obj):
    raw = canonical(obj)
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    need(path.read_bytes() == raw, 'owned output readback')
    return {'bytes': len(raw), 'sha256': sha(raw)}

def main():
    os.umask(0o077)
    started = time.monotonic()
    need(len(sys.argv) == 2, 'one fixed protocol SHA')
    raw = (ROOT/'preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    need(sha(raw) == sys.argv[1], 'protocol identity')
    p = json.loads(raw)
    need(p['event_key'] == 'wsp4e1f-joint196-b-safety-alias-20261220-r1', 'fixed event key')
    need(sha(Path(__file__).read_bytes()) == p['source_pins']['owner_once.py']['sha256'], 'frozen owner identity')
    release = json.loads((ROOT/'preparation/ROOT_RELEASE.json').read_text())
    need(release['authorized'] is True and release['protocol_sha256'] == sha(raw)
         and release['event_key'] == p['event_key'], 'exact root release')
    limits = p['resources']
    inherited = {}
    for name, kind, required in [
        ('CPU',resource.RLIMIT_CPU,(limits['worker_CPU_soft_seconds'],limits['worker_CPU_hard_seconds'])),
        ('AS',resource.RLIMIT_AS,(limits['worker_AS_bytes'],limits['worker_AS_bytes'])),
        ('FSIZE',resource.RLIMIT_FSIZE,(limits['single_file_bytes'],limits['single_file_bytes']))]:
        actual = resource.getrlimit(kind)
        need(all(a == resource.RLIM_INFINITY or a >= b for a,b in zip(actual,required)),
             'inherited limits sufficient without raising ' + name)
        inherited[name] = {'actual': list(actual), 'required_for_child': list(required)}
    resource.setrlimit(resource.RLIMIT_FSIZE, (limits['single_file_bytes'],)*2)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    need(not (ROOT/'run').exists(), 'no existing worker event')
    runtime = p['runtime_python']
    b = Path(runtime['path']).read_bytes()
    need(len(b) == runtime['bytes'] and sha(b) == runtime['sha256'], 'fixed original Python image')
    claim = ROOT/'owner'
    claim.mkdir(mode=0o700)
    request = {'event_key': p['event_key'], 'protocol_sha256': sha(raw), 'automatic_retry': False,
               'argv': [runtime['path'],'-I','-B',str(ROOT/'source/diagnose_B_safety_alias.py'),sha(raw)],
               'inherited_limits_preflight': inherited}
    write(claim/'ATTEMPTED.json',request)
    env = os.environ.copy()
    env.update(p['thread_env'])
    env['WSP_B_DIAGNOSTIC_EXPECTED_PARENT_PID'] = str(os.getpid())
    child = None
    result = {'schema':'wsp.joint196.B-safety-alias-owner.v1','passed':False,'event_key':p['event_key'],
              'protocol_sha256':sha(raw),'child_started':False,'child_reaped':False,
              'automatic_retry':False,'new_model_candidate':False,'quality_admission':False}
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    def alarm(*_):
        raise TimeoutError('frozen overall owner wall limit')
    signal.signal(signal.SIGALRM,alarm)
    signal.alarm(limits['owner_wall_seconds'])
    try:
        with (claim/'stdout').open('xb') as stdout, (claim/'stderr').open('xb') as stderr:
            child = subprocess.Popen(request['argv'],cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            result['child_started'] = True
            write(claim/'STARTED.json',dict(request,pid=child.pid,process_group=child.pid))
            # Child keeps sufficient original limits; these reductions affect only this owner.
            resource.setrlimit(resource.RLIMIT_CPU, (limits['owner_CPU_soft_seconds'],limits['owner_CPU_hard_seconds']))
            resource.setrlimit(resource.RLIMIT_AS, (limits['owner_AS_bytes'],)*2)
            child_started = time.monotonic()
            while child.poll() is None:
                if time.monotonic()-child_started > limits['owner_child_wall_seconds']:
                    result['forced_stop_reason'] = 'OWNER_CHILD_WALL_LIMIT'
                    os.killpg(child.pid,signal.SIGKILL)
                    break
                if any((claim/name).stat().st_size > limits['monitored_log_bytes_per_stream'] for name in ('stdout','stderr')):
                    result['forced_stop_reason'] = 'OWNER_LOG_LIMIT'
                    os.killpg(child.pid,signal.SIGKILL)
                    break
                time.sleep(0.1)
            result['child_exit_code'] = child.wait(timeout=10)
            result['child_reaped'] = True
            stdout.flush(); os.fsync(stdout.fileno()); stderr.flush(); os.fsync(stderr.fileno())
        need(result['child_exit_code'] == 0 and not result.get('forced_stop_reason'), 'child completed within fixed budget')
        rr = (ROOT/'run/RESULT.json').read_bytes()
        complete = json.loads((ROOT/'run/COMPLETE.json').read_text())
        need(complete['status'] == 'COMPLETE' and complete['result']['bytes'] == len(rr)
             and complete['result']['sha256'] == sha(rr), 'complete/result binding')
        worker = json.loads(rr)
        need(worker['status'] == 'COMPLETE' and worker['protocol_sha256'] == sha(raw)
             and worker['baseline_Bellman_equalities_all_exact'] is True
             and worker['alias_saved_numerical_identity_qualified'] is True
             and worker['quality_admission'] is False, 'worker identity and exact diagnostic qualification')
        need(worker['counts']['states_assigned_to_alias'] == 76522
             and worker['counts']['legal_advantage_checks'] == 573302
             and worker['counts']['new_value_DP'] == worker['counts']['new_Actor'] == worker['counts']['new_candidate'] == 0, 'whole fixed diagnostic completed without new policies')
        result['worker_result'] = {'bytes':len(rr),'sha256':sha(rr)}
        result['passed'] = True
    except BaseException as error:
        result['error'] = repr(error)
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL)
            result['child_exit_code'] = child.wait(timeout=10)
            result['child_reaped'] = True
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result['reaped_child_CPU_seconds'] = (after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime)
        result['owner_CPU_seconds'] = time.process_time()
        result['wall_seconds'] = time.monotonic()-started
        result['logs'] = {}
        for name in ('stdout','stderr'):
            path = claim/name
            if path.exists():
                b = path.read_bytes()
                result['logs'][name] = {'bytes':len(b),'sha256':sha(b),'complete_retained':True}
        pin = write(claim/'OWNER_RESULT.json',result)
        signal.alarm(0)
        print(json.dumps({'passed':result['passed'],'owner_result':pin,'wall_seconds':result['wall_seconds']}),flush=True)
    return 0 if result['passed'] else 2

if __name__ == '__main__':
    raise SystemExit(main())
