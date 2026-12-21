"""Pure saved-output checks plus two fake-child parent failures; no HIA call."""
from pathlib import Path
import copy,hashlib,json,os,resource,struct,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,sha
from native_driver import accept_output,persist,sentinel
from host_terminal import verify,admissible

def main():
    need(sys.flags.isolated==sys.flags.no_site==1 and not sys.flags.optimize,'control interpreter')
    root=ROOT/'qualification/host_controls_v1';root.mkdir(mode=0o700,exist_ok=False)
    p=parse((ROOT/'host_frozen/PROTOCOL_FOR_REVIEW.json').read_bytes());ps=sha(canonical(p));tests=[];started=time.process_time()
    child_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    pins=[]
    for f in [Path(__file__),ROOT/'source/native_driver.py',ROOT/'source/host_terminal.py',ROOT/'launch_host_once.py',ROOT/'host_frozen/PROTOCOL_FOR_REVIEW.json']:
        b=f.read_bytes();pins.append({'path':str(f),'bytes':len(b),'sha256':sha(b)})
    protocol={'execution_key':'wsp4f65-e6-host-controller-controls-20261221-v1','pins':pins,
              'HIA_native_calls':0,'model_calls':0,'fake_parent_processes':2,'fake_worker_processes':2,
              'only_saved_synthetic_output_validation':True}
    persist(root/'PROTOCOL_FROZEN.json',canonical(protocol)+b'\n')
    persist(root/'CLAIM.json',canonical({'execution_key':protocol['execution_key'],'retry_forbidden':True})+b'\n')
    def check(name,fn,want=True):
        error=None
        try:fn();passed=True
        except (ValueError,TypeError,KeyError,OverflowError,struct.error) as exc:passed=False;error=type(exc).__name__+': '+str(exc)
        record={'name':name,'accepted':passed,'expected_accept':want,'passed':passed==want,'error':error};tests.append(record)
        with (root/'CHECKS.jsonl').open('ab') as f:f.write(canonical(record)+b'\n');f.flush();os.fsync(f.fileno())
        need(record['passed'],'control '+name)
    def term(x):return verify(json.dumps(x,allow_nan=True,separators=(',',':')).encode(),p,ps)
    try:
        for c in p['cases']:
            expected=(ROOT/'host_frozen'/c['expected']['path']).read_bytes();header=(ROOT/'host_frozen'/c['header']['path']).read_bytes()
            raw=bytearray(expected if c['output_mode']!='box_empty' else sentinel(c['sentinel'],c['output_bytes']))
            if c['output_mode'] in ['box_full','box_empty']:struct.pack_into('<Q',raw,232,1)
            if c['output_mode']=='box_empty':raw[:8]=b'\0'*8;struct.pack_into('<Q',raw,8,2);raw[512:768]=header
            check(c['id']+'.good',lambda:accept_output(c,c['expected_status'],bytes(raw),expected,header))
            check(c['id']+'.wrong-status',lambda:accept_output(c,99,bytes(raw),expected,header),False)
            check(c['id']+'.bool-status',lambda:accept_output(c,True,bytes(raw),expected,header),False)
            check(c['id']+'.short-output',lambda:accept_output(c,c['expected_status'],bytes(raw[:-1]),expected,header),False)
            wrong=bytearray(raw);wrong[0]^=1
            check(c['id']+'.wrong-first-word',lambda:accept_output(c,c['expected_status'],bytes(wrong),expected,header),False)
            if c['output_mode']=='box_full':
                for count in [0,96*c['physical_rows']+1]:
                    v=bytearray(raw);struct.pack_into('<Q',v,232,count)
                    check(c['id']+'.bad-steps-'+str(count),lambda:accept_output(c,0,bytes(v),expected,header),False)
            if c['output_mode']=='box_empty':
                v=bytearray(raw);v[1000]^=1
                check(c['id']+'.scratch-may-change',lambda:accept_output(c,8,bytes(v),expected,header))
        good={'schema':'hepta.e6-owner.desktop-host-functional-result.v1','execution_key':p['execution_key'],
              'protocol_sha256':ps,'passed':True,'status':'PASS_HOST_QUALIFIED','counts':copy.deepcopy(p['counter_caps']),
              'completed_cases':p['case_order'],'closure_pins':len(p['files'])+len(p['host_files']),
              'error':None,'scope':p['scope'],'CPU_seconds_worker_increment':0.0,'wall_seconds_worker':0.0,'retry_count':0}
        check('terminal-good',lambda:term(good))
        variants=[('missing-counts',lambda x:x.pop('counts')),('list-counts',lambda x:x.update(counts=[])),
                  ('bool-count',lambda x:x['counts'].update(native_started=True)),
                  ('negative-count',lambda x:x['counts'].update(native_started=-1)),
                  ('over-cap',lambda x:x['counts'].update(native_started=7)),
                  ('unmatched-return',lambda x:x['counts'].update(native_started=5)),
                  ('incomplete-pass',lambda x:x['counts'].update(native_returned=5)),
                  ('missing-field',lambda x:x.pop('error')),('wrong-protocol',lambda x:x.update(protocol_sha256='0'*64)),
                  ('bool-time',lambda x:x.update(wall_seconds_worker=True)),('nan-time',lambda x:x.update(wall_seconds_worker=float('nan'))),
                  ('infinite-time',lambda x:x.update(wall_seconds_worker=float('inf'))),('negative-time',lambda x:x.update(wall_seconds_worker=-1)),
                  ('bool-scope',lambda x:x['scope'].update(model_calls=False)),('bool-closure',lambda x:x.update(closure_pins=True)),
                  ('case-order',lambda x:x.update(completed_cases=list(reversed(p['case_order'])))),
                  ('retry',lambda x:x.update(retry_count=1)),('error-on-pass',lambda x:x.update(error={})),
                  ('false-status',lambda x:x.update(status='FAIL_OR_UNKNOWN'))]
        for name,mutate in variants:
            x=copy.deepcopy(good);mutate(x);check('terminal-'+name,lambda:term(x),False)
        check('terminal-duplicate-key',lambda:verify(b'{"x":1,"x":2}',p,ps),False)
        check('terminal-truncated',lambda:verify(b'{"counts":',p,ps),False)
        baseline=[good,0,True,False,False,None,None]
        need(admissible(*baseline),'parent good')
        for index,value in [(0,None),(1,False),(1,1),(2,False),(3,True),(4,True),(5,{}),(6,{})]:
            a=list(baseline);a[index]=value
            check('parent-refusal-'+str(index)+'-'+str(value),lambda:need(not admissible(*a),'parent refusal'))
        fake_receipts=[]
        for index,payload in enumerate([b'{"counts":',json.dumps({**good,'counts':[]}).encode()]):
            base=root/('fake_%d'%index);frozen=base/'host_frozen';(frozen/'source').mkdir(parents=True)
            for name in ['launch_host_once.py','source/io_support.py','source/native_driver.py','source/host_terminal.py']:
                persist(frozen/name,(ROOT/name).read_bytes())
            if index==0:
                fake="from pathlib import Path\nimport sys\np=Path(sys.argv[2]);p.mkdir();(p/'RESULT.json').write_bytes("+repr(payload)+")\n"
            else:
                fake=("from pathlib import Path\nimport sys,json\np=Path(sys.argv[2]);p.mkdir()\n"
                      "x=json.loads("+repr(payload)+")\nc=json.loads((Path(__file__).parent/'PROTOCOL_FROZEN.json').read_bytes())\n"
                      "x.update(execution_key=c['execution_key'],protocol_sha256=sys.argv[1])\n"
                      "(p/'RESULT.json').write_text(json.dumps(x))\n")
            persist(frozen/'host_worker.py',fake.encode())
            fp=copy.deepcopy(p);fp.update(execution_key='SYNTHETIC_PARENT_CONTROL_'+str(index),frozen_root=str(frozen),
               execution_root=str(base/'host_execution_v1'),python_executable=sys.executable,
               cpu_affinity=[min(os.sched_getaffinity(0))],worker_cpu_seconds=2,worker_wall_seconds=5,host_files=[])
            fp['files']=[{'path':str(f.relative_to(frozen)),'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())} for f in sorted(frozen.rglob('*')) if f.is_file()]
            pb=canonical(fp)+b'\n';persist(frozen/'PROTOCOL_FROZEN.json',pb)
            rb=canonical({'review_status':'PASS','protocol_sha256':sha(pb),'execution_key':fp['execution_key'],
                          'synthetic_review_fixture_only':True})+b'\n';persist(frozen/'INDEPENDENT_REVIEW.json',rb)
            cp=subprocess.run([sys.executable,'-I','-S',str(frozen/'launch_host_once.py'),sha(pb),sha(rb)],capture_output=True,timeout=10)
            persist(base/'stdout.log',cp.stdout);persist(base/'stderr.log',cp.stderr)
            saved=parse((base/'host_execution_v1/LAUNCH_RESULT.json').read_bytes())
            need(cp.returncode==1 and saved['passed'] is False and saved['reaped'] is True and saved['child_exit_code']==0
                 and saved['parse_error'] is not None and saved['work_accounting']=='UNKNOWN_OR_FAILED_RETAINED_INTENTS','real fake-child durable refusal')
            fake_receipts.append({'index':index,'parent_returncode':cp.returncode,'LAUNCH_RESULT_sha256':sha((base/'host_execution_v1/LAUNCH_RESULT.json').read_bytes())})
        status='PASS';failure=None
    except BaseException as exc:status='FAIL';failure={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()};fake_receipts=locals().get('fake_receipts',[])
    child=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'status':status,'execution_key':protocol['execution_key'],'checks':tests,'fake_parents':fake_receipts,
            'CPU_seconds_self':time.process_time()-started,'children_CPU_seconds':child.ru_utime+child.ru_stime-child_before.ru_utime-child_before.ru_stime,
            'failure':failure,'HIA_calls':0,'ELF_loads':0,'FENV_calls':0,'model_calls':0,'reference_math':0}
    persist(root/'RESULT.json',canonical(result)+b'\n');print(json.dumps({'status':status,'checks':len(tests),'fake_parents':len(fake_receipts),'failure':failure}))
    return 0 if status=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
