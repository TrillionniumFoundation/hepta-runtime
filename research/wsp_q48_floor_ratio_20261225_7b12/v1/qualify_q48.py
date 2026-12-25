# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify one frozen Q48 primitive in a new HIA service; no model effects."""
from pathlib import Path
import hashlib,json,os,resource,signal,sys,time
ROOT=Path(__file__).resolve().parent
OLD=Path('/tmp/hepta-wsp-weight-generation-20261225-7b12-v2')
COMPILER=OLD/'compiler_4c1b7b87'
NAMESPACE='wsp-q48-floor-ratio-20261225-7b12-v1'
OUT=ROOT/'run_once'
CAP=(1<<62)-1
ERROR=(1<<63)+1
def need(x,message):
    if not x:raise ValueError(message)
def encoded(x):
    return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode()
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def fresh(path,raw):
    need(len(raw)<=4*1024**2,'artifact cap')
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(path,0o600);sync(path.parent)
def save(name,value):fresh(OUT/name,encoded(value))
def atomic(value):
    raw=encoded(value);need(len(raw)<=1024**2,'summary cap')
    temp=OUT/'SUMMARY.pending'
    with temp.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.replace(temp,OUT/'SUMMARY.json');sync(OUT)
def verify_closure():
    raw=(OLD/'RUNTIME_CLOSURE.json').read_bytes()
    need(pin(raw)=={'bytes':137350,'sha256':'1350633ff4a82f6584f52513924ff3769d85fc539ebe2208c8bf7a8e91c2ec3f'},'compiler manifest')
    manifest=json.loads(raw);files=manifest['files']
    need(manifest['commit']=='4c1b7b8775acbbf4d68b36a42a313bb3a362e7a3' and len(files)==523,'compiler closure')
    actual=sorted(p.relative_to(COMPILER).as_posix() for p in COMPILER.rglob('*')
        if p.is_file() and '__pycache__' not in p.relative_to(COMPILER).parts)
    need(actual==sorted(files),'compiler file set')
    total=0
    for name,meta in files.items():
        path=COMPILER/name;need(not path.is_symlink(),'compiler symlink')
        body=path.read_bytes();need(pin(body)=={k:meta[k] for k in ('bytes','sha256')},'compiler source pin')
        total+=len(body)
    return {'files':len(files),'bytes_hashed':total,'manifest':pin(raw),'commit':manifest['commit']}
def interrupted(signum,frame):raise TimeoutError('qualification signal '+str(signum))
def main():
    need(len(sys.argv)==2,'frozen source SHA required')
    os.umask(0o077);OUT.mkdir(mode=0o700);sync(ROOT)
    state={'schema':'hepta-q48-native-result-v1','identity':NAMESPACE,'completed':False,
        'phase':'SOURCE_PREFLIGHT','formal_native_calls':[0,0],'formal_VM_calls':[0,0],
        'model_calls':0,'DP_calls':0,'gradient_steps':0,'model_publications':0,
        'owned_model_leases':0,'automatic_retry':False}
    atomic(state);cpu,wall=time.process_time(),time.monotonic()
    before=resource.getrusage(resource.RUSAGE_CHILDREN);service=None;stream=None
    try:
        need(sys.platform=='linux' and not sys.flags.optimize,'Linux exact runtime')
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_CPU,(30,35))
        resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
        resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024**2,4*1024**2))
        signal.signal(signal.SIGALRM,interrupted);signal.signal(signal.SIGXCPU,interrupted);signal.alarm(55)
        freeze=(ROOT/'SOURCE_FREEZE.json').read_bytes()
        need(hashlib.sha256(freeze).hexdigest()==sys.argv[1],'source freeze')
        for name,meta in json.loads(freeze)['files'].items():
            need(pin((ROOT/name).read_bytes())==meta,'source file pin')
        state['source_freeze']=pin(freeze);state['compiler_before']=verify_closure();atomic(state)
        sys.path.insert(0,str(COMPILER))
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_agent_contract import validate,WORKLOAD_SCHEMA
        from tools.hia_agent_native_qualification import ToolClient,Session
        source=(ROOT/'ratio.hia').read_bytes();raw_workload=(ROOT/'WORKLOAD.json').read_bytes()
        workload=json.loads(raw_workload);tags=json.loads((ROOT/'CASE_TAGS.json').read_bytes())
        validate(workload,WORKLOAD_SCHEMA,'workload');need(len(tags)==len(workload['cases']),'case count')
        for row,case in zip(tags,workload['cases']):
            need(case['arguments']==row['arguments'] and case['expected']==row['expected'],'case lineage')
            n,d,r=case['arguments'];valid=r==0 and 0<d<=CAP and 0<=n<=d
            expected=(n*(1<<48))//d if valid else ERROR
            need(case['expected']['values']==[expected],'independent exact quotient')
        count=len(tags);state.update(cases=count,independent_reference_values_checked=count)
        save('RUN_INTENT.json',{'source':pin(source),'workload':pin(raw_workload),'source_freeze':pin(freeze),
            'namespace':NAMESPACE,'new_service':True,'formal_native_max':2*count,'formal_VM_max':2*count,
            'same_build_as_baseline_and_candidate':True,'not_a_speed_comparison':True})
        service=HIAAgentService(OUT/'service',artifact_roots=(str(OUT),))
        stream=(OUT/'TOOL_JOURNAL.private.jsonl').open('xb')
        def journal(record):
            raw=encoded(record);need(len(raw)<=4*1024**2,'journal event cap')
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
        client=ToolClient(service.call,validate=False,journal=journal)
        class BoundSession(Session):
            def artifact(self,value):
                if value is not workload:return super().artifact(value)
                path=OUT/'FORMAL_WORKLOAD.json';fresh(path,raw_workload)
                return self.client.result('hia_artifact',self.arguments(context=False,
                    artifact_profile=self.profiles['artifact'],source={'kind':'path','path':str(path),
                    'expected_sha256':pin(raw_workload)['sha256'],'max_bytes':len(raw_workload)}))['artifact']
        session=BoundSession(client,prefix=NAMESPACE)
        session.freeze(workload,budget={'max_candidates':1,'max_total_wall_ms':45000,
            'max_native_wall_ms':5000,'max_memory_bytes':'536870912'})
        state['phase']='IMPORT_VERIFY_EMIT';atomic(state)
        candidate=session.import_program(source.decode(),format='hia-asm.v1')
        core=session.verify(candidate);save('CORE.json',core)
        need([x['claim'] for x in core['checks']]==['core_admission'] and
            all(x['status']=='proved' for x in core['checks']),'core admission')
        build=session.emit(candidate,receipts=[core['verification_receipt']]);save('BUILD.json',build)
        enc=session.encoding(candidate,build);save('ENCODING.json',enc)
        need([x['claim'] for x in enc['checks']]==['encoding_check'] and
            all(x['status']=='proved' for x in enc['checks']),'encoding check')
        receipts=[core['verification_receipt'],enc['verification_receipt']]
        state.update(phase='FORMAL_EVALUATION',formal_native_calls=[0,2*count],formal_VM_calls=[0,2*count]);atomic(state)
        result=session.evaluate(build,build,receipts=receipts);save('EVALUATION.json',result)
        need(result['outcome']=='unchanged' and result['termination_confirmed'] is True and
            result['planned_workload_complete'] is True,'complete formal evaluation')
        measurements=session.read_json(result['measurements']);save('MEASUREMENTS.private.json',measurements)
        need(len(measurements['observations'])==count and all(row[label+'_native']['mismatch'] is False
            for row in measurements['observations'] for label in ('baseline','candidate')),'native observations')
        need(all(measurements['reference_runs'][label]['status']=='returned' and
            measurements['reference_runs'][label]['report']['complete'] is True and
            len(measurements['reference_runs'][label]['report']['observations'])==count
            for label in ('baseline','candidate')),'VM observations')
        state.update(formal_native_calls=[2*count]*2,formal_VM_calls=[2*count]*2)
        state['compiler_after']=verify_closure()
        need(state['compiler_before']==state['compiler_after'],'compiler drift')
        state.update(completed=True,phase='COMPLETE',universal_machine_refinement_claimed=False,
            scope='Fixed arithmetic VM/native workload only. No owner adoption, policy or model quality claim.')
    except BaseException as exc:
        state.update(completed=False,failure={'type':type(exc).__name__,'message':str(exc)[:1200]})
    finally:
        signal.alarm(0);signal.signal(signal.SIGXCPU,signal.SIG_IGN)
        if stream is not None:stream.flush();os.fsync(stream.fileno());stream.close()
        if service is not None:
            try:service.close()
            except Exception as exc:state['service_close_error']=type(exc).__name__
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        state.update(self_CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,
            reaped_child_CPU_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            peak_self_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
            peak_child_RSS_bytes=after.ru_maxrss*1024)
        atomic(state);save('RESULT.json',state);print(json.dumps(state,sort_keys=True),flush=True)
    return 0 if state['completed'] else 1
if __name__=='__main__':raise SystemExit(main())
