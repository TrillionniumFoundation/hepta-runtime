"""Six new-host functional calls on old synthetic fixtures, with no actual artifacts."""
from pathlib import Path
import json,os,platform,resource,sys,time,traceback

START_CPU=time.process_time();START_WALL=time.monotonic()
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,pin_read,sha,stable_read
from native_driver import Journal,NativeSet,persist


def closure(p):
    count=0
    for item in p['files']:pin_read(ROOT,item);count+=1
    for item in p['host_files']:
        raw=stable_read(item['path'],item['bytes'])
        need((len(raw),sha(raw))==(item['bytes'],item['sha256']),'host pin '+item['path']);count+=1
    return count


def main():
    need(sys.flags.isolated==sys.flags.no_site==1 and not sys.flags.optimize,'isolated unoptimized no-site interpreter')
    need(len(sys.argv)==3,'protocol SHA and output directory')
    raw=stable_read(ROOT/'PROTOCOL_FROZEN.json',1<<20);need(sha(raw)==sys.argv[1],'protocol bytes')
    p=parse(raw);out=Path(sys.argv[2]);need(str(out)==p['execution_root']+'/worker','fixed worker output')
    out.mkdir(mode=0o700,exist_ok=False);j=Journal(out,p['counter_caps']);completed=[];error=None;checked=0
    try:
        need(platform.machine()=='x86_64' and sys.executable==p['python_executable'],'qualified ABI/interpreter')
        need(sorted(os.sched_getaffinity(0))==p['cpu_affinity'],'one fixed CPU')
        need(os.getpriority(os.PRIO_PROCESS,0)>=p['nice'],'low priority')
        need(list(resource.getrlimit(resource.RLIMIT_CPU))==[p['worker_cpu_seconds']]*2,'CPU hard budget')
        need(list(resource.getrlimit(resource.RLIMIT_AS))==[p['worker_address_space_bytes']]*2,'address-space budget')
        checked=closure(p);j.save('HOST_OBSERVED.json',{'python':sys.version,'executable':sys.executable,
            'platform':platform.platform(),'affinity':sorted(os.sched_getaffinity(0)),
            'nice':os.getpriority(os.PRIO_PROCESS,0),'closure_pins':checked})
        native=NativeSet(ROOT,p['kernels'],j)
        for case in p['cases']:
            native.call(case);completed.append(case['id']);j.event('case_accepted',case=case['id'])
        need(completed==p['case_order'],'all six fixed cases in order')
        need(j.counts==p['counter_caps'],'complete exact six-call counts')
        need(closure(p)==checked,'postexecution pins unchanged')
    except BaseException as exc:
        error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    result={'schema':'hepta.e6-owner.desktop-host-functional-result.v1','execution_key':p['execution_key'],
        'protocol_sha256':sha(raw),'passed':error is None,'status':'PASS_HOST_QUALIFIED' if error is None else 'FAIL_OR_UNKNOWN',
        'counts':dict(j.counts),'completed_cases':completed,'closure_pins':checked,'error':error,
        'scope':p['scope'],'CPU_seconds_worker_increment':time.process_time()-START_CPU,
        'wall_seconds_worker':time.monotonic()-START_WALL,'retry_count':0}
    j.save('RESULT.json',result)
    print(json.dumps({'status':result['status'],'result_sha256':sha((out/'RESULT.json').read_bytes())}),flush=True)
    return 0 if result['passed'] else 1

if __name__=='__main__':
    raise SystemExit(main())
