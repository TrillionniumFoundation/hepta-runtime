"""Two focused fake-child checks for the parent/worker hard-limit separation."""
from pathlib import Path
import copy,json,os,resource,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,sha
from native_driver import persist

def main():
    root=ROOT/'qualification/parent_resource_v2';root.mkdir(mode=0o700,exist_ok=False)
    key='wsp4f65-e6-host-parent-resource-controls-20261221-v2'
    inputs={n:sha((ROOT/n).read_bytes()) for n in ['launch_host_once.py','source/host_terminal.py','source/native_driver.py','source/io_support.py']}
    persist(root/'PROTOCOL_FROZEN.json',canonical({'execution_key':key,'source_pins':inputs,
        'fake_parent_calls':2,'fake_child_calls':2,'worker_CPU':30,'parent_CPU':10,'HIA_calls':0,
        'reason':'Test inherited-hard-limit fix without repeating unchanged 63 pure checks'})+b'\n')
    persist(root/'CLAIM.json',canonical({'execution_key':key,'retry_forbidden':True})+b'\n')
    p=parse((ROOT/'host_frozen/PROTOCOL_FOR_REVIEW.json').read_bytes());results=[];failure=None
    t=time.process_time();old=resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        for index in range(2):
            base=root/('case%d'%index);frozen=base/'host_frozen';(frozen/'source').mkdir(parents=True)
            for name in inputs:persist(frozen/name,(ROOT/name).read_bytes())
            fp=copy.deepcopy(p);fp.update(execution_key='SYNTHETIC_RESOURCE_V2_'+str(index),frozen_root=str(frozen),
                execution_root=str(base/'host_execution_v1'),python_executable=sys.executable,
                cpu_affinity=[min(os.sched_getaffinity(0))],worker_cpu_seconds=30,parent_cpu_seconds=10,
                parent_address_space_bytes=256<<20,worker_wall_seconds=5,host_files=[])
            template={'schema':'hepta.e6-owner.desktop-host-functional-result.v1','execution_key':None,
                'protocol_sha256':None,'passed':True,'status':'PASS_HOST_QUALIFIED','counts':[],
                'completed_cases':fp['case_order'],'closure_pins':0,'error':None,'scope':fp['scope'],
                'CPU_seconds_worker_increment':0.0,'wall_seconds_worker':0.0,'retry_count':0}
            code=("from pathlib import Path\nimport sys,json,resource\np=Path(sys.argv[2]);p.mkdir()\n"
                  "(p/'OBSERVED_LIMITS.json').write_text(json.dumps({'CPU':resource.getrlimit(resource.RLIMIT_CPU),'AS':resource.getrlimit(resource.RLIMIT_AS)}))\n")
            if index==0:code+="(p/'RESULT.json').write_bytes(b'{\"counts\":')\n"
            else:
                code+="x=json.loads("+repr(json.dumps(template))+ ")\nc=json.loads((Path(__file__).parent/'PROTOCOL_FROZEN.json').read_bytes())\n"
                code+="x.update(execution_key=c['execution_key'],protocol_sha256=sys.argv[1]);(p/'RESULT.json').write_text(json.dumps(x))\n"
            persist(frozen/'host_worker.py',code.encode())
            fp['files']=[{'path':str(f.relative_to(frozen)),'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())} for f in sorted(frozen.rglob('*')) if f.is_file()]
            pb=canonical(fp)+b'\n';persist(frozen/'PROTOCOL_FROZEN.json',pb)
            rb=canonical({'review_status':'PASS','protocol_sha256':sha(pb),'execution_key':fp['execution_key'],'synthetic_only':True})+b'\n'
            persist(frozen/'INDEPENDENT_REVIEW.json',rb)
            c=subprocess.run([sys.executable,'-I','-S',str(frozen/'launch_host_once.py'),sha(pb),sha(rb)],capture_output=True,timeout=10)
            persist(base/'stdout.log',c.stdout);persist(base/'stderr.log',c.stderr)
            result=parse((base/'host_execution_v1/LAUNCH_RESULT.json').read_bytes())
            observed=parse((base/'host_execution_v1/worker/OBSERVED_LIMITS.json').read_bytes())
            need(observed['CPU']==[30,30] and observed['AS']==[fp['worker_address_space_bytes']]*2,'independent child hard caps')
            need(c.returncode==1 and result['child_exit_code']==0 and result['reaped'] is True and result['passed'] is False
                 and result['parse_error'] is not None and result['parent_error'] is None
                 and result['work_accounting']=='UNKNOWN_OR_FAILED_RETAINED_INTENTS','durable malformed refusal')
            results.append({'index':index,'observed':observed,'parent_returncode':c.returncode,
                'parse_error':result['parse_error'],'LAUNCH_RESULT_sha256':sha((base/'host_execution_v1/LAUNCH_RESULT.json').read_bytes())})
        status='PASS'
    except BaseException as exc:status='FAIL';failure={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'status':status,'execution_key':key,'cases':results,'failure':failure,'CPU_seconds_self':time.process_time()-t,
        'children_CPU_seconds':children.ru_utime+children.ru_stime-old.ru_utime-old.ru_stime,
        'HIA_calls':0,'model_calls':0,'MCP_calls':0,'new_reference_math':0}
    persist(root/'RESULT.json',canonical(result)+b'\n');print(json.dumps(result))
    return 0 if status=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
