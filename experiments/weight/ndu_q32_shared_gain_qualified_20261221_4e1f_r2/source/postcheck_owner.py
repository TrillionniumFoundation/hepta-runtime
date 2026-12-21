"""One bounded invocation of the frozen saved-output qualifier; no native rerun."""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[1]
QUALIFIER_SHA='d4af556359d538055789ff911c15b34ba2036387bb505104e6a816f6964a8c95'

def limits():
    resource.setrlimit(resource.RLIMIT_CPU,(10,11))
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
    signal.alarm(20)

def main():
    a=argparse.ArgumentParser()
    for k in ('context-id','context-sha','native-sha','core-sha'):a.add_argument('--'+k,required=True)
    x=a.parse_args()
    for k in ('context_sha','native_sha','core_sha'):
        v=getattr(x,k);assert len(v)==64 and all(c in '0123456789abcdef' for c in v)
    qualifier=ROOT/'source/qualify_measurements.py'
    assert hashlib.sha256(qualifier.read_bytes()).hexdigest()==QUALIFIER_SHA
    out=ROOT/'completed/postcheck';out.mkdir(parents=True,exist_ok=False)
    argv=[sys.executable,'-I','-B',str(qualifier),
          '--measurements',str(ROOT/'completed/MEASUREMENTS.private.json'),
          '--workload',str(ROOT/'WORKLOAD.json'),'--wire',str(ROOT/'WORKLOAD_WIRE.json'),
          '--context-id',x.context_id,'--context-sha',x.context_sha,
          '--native-sha',x.native_sha,'--core-sha',x.core_sha,
          '--output',str(out/'SAVED_ORACLE_CHECK.json')]
    intent={'argv':argv,'qualifier_sha256':QUALIFIER_SHA,'limits':{'CPU_soft_seconds':10,'CPU_hard_seconds':11,'AS_bytes':268435456,'FSIZE_bytes':1048576,'child_alarm_seconds':20,'owner_wait_seconds':22},'native_calls':0,'model_calls':0}
    with (out/'INTENT.json').open('x') as f:json.dump(intent,f,sort_keys=True,indent=2);f.write('\n')
    start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    with (out/'stdout.bin').open('xb') as so,(out/'stderr.bin').open('xb') as se:
        p=subprocess.Popen(argv,stdout=so,stderr=se,preexec_fn=limits,start_new_session=True)
        timeout=False
        try:rc=p.wait(timeout=22)
        except subprocess.TimeoutExpired:
            timeout=True;os.killpg(p.pid,signal.SIGKILL);rc=p.wait(timeout=3)
        so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'exit_code':rc,'timeout':timeout,'child_reaped':True,'process_invocations':1,
            'wall_seconds':time.monotonic()-start,
            'reaped_child_CPU_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            'model_calls':0,'native_calls':0,'VM_calls':0}
    with (out/'OWNER.json').open('x') as f:json.dump(result,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps(result));return 0 if rc==0 and not timeout else 1

if __name__=='__main__':raise SystemExit(main())
