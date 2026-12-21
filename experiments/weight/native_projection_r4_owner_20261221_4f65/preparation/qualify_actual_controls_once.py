"""Synthetic byte-binding mutations and fake-child terminal/cleanup tests only."""
from pathlib import Path
import copy,hashlib,json,os,resource,shutil,struct,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,sha
from native_driver import persist
from owner_binding import (make_forward,make_inverse,patch_wire,request_binding,operation,owner_sha,
    expected_step,expected_subject,verify_artifact,verify_operation_response)
from actual_control import validate_success_result,terminal_admissible

KEY='wsp4f65-e6-actual-controls-20261221-v1'

def save(root,name,value):
    raw=value if type(value) is bytes else canonical(value)+b'\n';p=root/name
    p.parent.mkdir(parents=True,exist_ok=True);persist(p,raw)

def pin(p):
    b=p.read_bytes();return {'path':str(p.resolve()),'bytes':len(b),'sha256':sha(b)}

def put_fixture(case,p,source,target,a,b,request,parent_id=None):
    wire,header,binding=patch_wire(a,b,request,p,parent_id);digest=sha(canonical(binding))
    native={'schema':'hepta.weight.gzip-f64-native-return.v1','request_digest':digest,'output_hex':b.hex(),
        'receipt':{'status':0,'snapshot_sha256':sha(a),'request_sha256':sha(wire),'expected_header_sha256':sha(header),
            'output_sha256':sha(b),'input_unchanged':True,'canaries_unchanged':True,
            'rejected_output_unchanged':None,'passed':True,'actual_patch_calls':1}}
    m={'schema':'hepta.weight.native-gzip-f64.v1','artifact_id':'','operation':operation(request,p,parent_id),
        'owner_sha256':owner_sha(p),'implementation_sha256':p['core8_sha256'],'kernel':p['patch_kernel_identity'],
        'request_digest':digest,'source_bytes':len(source),'target_bytes':len(target),
        'non_q_raw_commitment_sha256':'e'*64,'source_gzip_hex':source.hex(),'complete_head_hex':b.hex(),
        'step':expected_step(p),'native':native}
    other=dict(m);other.pop('artifact_id');aid='wg64_'+sha(canonical(other));m['artifact_id']=aid
    directory=Path(p['state_dir'])/'weight-artifacts-v1'/aid;directory.mkdir(parents=True)
    raw=canonical(m);save(directory,'manifest.json',raw);save(directory,'model.json.gz',target)
    journal=Path(p['state_dir'])/'weight-cohort-journal-v1'/request['request_id'];journal.mkdir(parents=True)
    objects={'request.json':binding,'source.snapshot.json':{'gzip_hex':source.hex(),'sha256':sha(source)},
        'target.snapshot.json':{'gzip_hex':target.hex(),'sha256':sha(target)},
        'native.intent.json':{'schema':'hepta.weight.gzip-f64-native-intent.v1','request_digest':digest,
            'source_head_sha256':sha(a),'request_sha256':sha(wire),'expected_header_sha256':sha(header),
            'expected_complete_output_sha256':sha(b),'kernel':p['patch_kernel_identity']},
        'native.returned.json':native,'publication.intent.json':{'request_digest':digest,'artifact_id':aid,
            'manifest_sha256':sha(raw),'target_sha256':sha(target)},
        'outcome.json':{'schema':'hepta.weight.gzip-f64-outcome.v1','request_digest':digest,'artifact_id':aid,
            'target_sha256':sha(target),'original_gzip_bytes_preserved':True,'retained_native_patch_calls':1}}
    for name,value in objects.items():save(journal,name,value)
    return expected_subject(p,aid,request,len(target),parent_id),wire,directory,journal

def binding_controls(out):
    case=out/'binding_fixture';case.mkdir();a=b'\0'*1568;b=struct.pack('<d',1.0)+a[8:]
    source=b'not-a-real-gzip:source';target=b'not-a-real-gzip:target'
    p={'state_dir':str(case/'state'),'frozen_root':str(case/'frozen'),'controller_workspace_roots':[str(case/'frozen/inputs')],
        'patch_request_id':'1'*64,'restore_request_id':'2'*64,'r3_gzip_sha256':sha(source),'e6_gzip_sha256':sha(target),
        'r3_head_sha256':sha(a),'e6_head_sha256':sha(b),'problem_sha256':'3'*64,'core8_sha256':'4'*64,
        'patch_kernel_identity':{'synthetic_identity_only':True},'transport_squared_budget':{'numerator_hex':'1','denominator_hex':'1'},
        'cached_source_step_grid_hex':format(1<<2148,'x')}
    request=make_forward(p,'5'*64);subject,wire,directory,journal=put_fixture(case,p,source,target,a,b,request)
    checks=[]
    def reject(name,fn):
        try:fn()
        except (ValueError,KeyError,TypeError,OSError) as e:checks.append({'name':name,'rejected':True,'type':type(e).__name__})
        else:raise ValueError('synthetic malformed binding accepted: '+name)
    verify=lambda s=subject,pp=p:verify_artifact(pp,s,request,source,target,a,b)
    good,_=verify();checks.append({'name':'complete_synthetic_byte_chain','passed':True})
    need(len(wire)==416 and struct.unpack_from('<4Q',wire,384)==(0,0,0,0x3ff0000000000000),'manual single-record layout')
    need(wire[96:128]==bytes.fromhex(sha(source)) and wire[128:160]==bytes.fromhex(sha(target))
        and wire[352:384]==bytes.fromhex(sha(source)),'manual whole-gzip/restore-header fields')
    checks.append({'name':'manual_header_and_record_layout','passed':True})
    for key,value in [('generation',2),('production_eligible',True),('target_sha256','0'*64),('artifact_id','../../wrong')]:
        wrong=dict(subject);wrong[key]=value;reject('subject_'+key,lambda w=wrong:verify(w))
    return binding_mutations(checks,reject,verify,case,p,request,subject,wire,directory,journal,source,target,a,b)

def binding_mutations(checks,reject,verify,case,p,request,subject,wire,directory,journal,source,target,a,b):
    q=dict(p);q['cached_source_step_grid_hex']='0';reject('wrong_cached_step',lambda:verify(pp=q))
    reject('changed_B49_word',lambda:patch_wire(a,b[:1176]+b'\x01'+b[1177:],request,p))
    path=directory/'model.json.gz';old=path.read_bytes();path.write_bytes(old+b'x')
    reject('whole_gzip_identity',verify);path.write_bytes(old)
    for path in sorted(journal.glob('*.json')):
        old=path.read_bytes();bad=parse(old);bad['unexpected_extra']=True;path.write_bytes(canonical(bad))
        reject('journal_'+path.name,verify);path.write_bytes(old)
    inverse=make_inverse(request,p,subject['artifact_id'])
    inverse_subject,inverse_wire,_,_=put_fixture(case,p,target,source,b,a,inverse,subject['artifact_id'])
    restored,_=verify_artifact(p,inverse_subject,inverse,target,source,b,a,subject['artifact_id'])
    need(restored['whole_gzip_sha256']==sha(source) and struct.unpack_from('<4Q',inverse_wire,384)==(0,0,0x3ff0000000000000,0),'manual complete inverse')
    checks.append({'name':'inverse_whole_bytes_and_record','passed':True})
    return checks

FAKE_WORKER = '''from pathlib import Path
import json,os,sys,time
r=Path(__file__).resolve().parent;p=json.loads((r/'PROTOCOL_FROZEN.json').read_bytes())
out=Path(sys.argv[2]);out.mkdir()
if p['fake_case']=='orphan':
 pid=os.fork()
 if pid==0:time.sleep(10);os._exit(0)
v={'schema':'hepta.e6-owner.actual-functional-result.v1','execution_key':p['execution_key'],
 'protocol_sha256':sys.argv[1],'status':'PASS_EXISTING_E6_REJECTED_AND_R3_BYTES_RESTORED','passed':True,
 'counts':p['counter_caps'],'error':None,'MCP_close_error':None,
 'transaction':{'candidate_artifact_id':'wg64_'+'a'*64,'restored_artifact_id':'wg64_'+'b'*64,**p['expected_transaction_scalars']},
 'CPU_seconds_worker_increment':0.0,'CPU_seconds_reaped_MCP_children':0.0,
 'child_CPU_is_already_in_parent_wait4_scope':True,'wall_seconds_worker':0.0,'scope':p['scope'],'retry_count':0}
if p['fake_case']=='counts_list':v['counts']=[]
raw=b'{' if p['fake_case']=='malformed' else (json.dumps(v)+'\\n').encode()
with (out/'RESULT.json').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
'''

def fake_parent(out,name):
    case=out/('fake_'+name);frozen=case/'frozen';frozen.mkdir(parents=True)
    for filename in ['launch_actual_once.py','source/io_support.py','source/native_driver.py','source/actual_control.py']:
        save(frozen,filename,(ROOT/filename).read_bytes())
    save(frozen,'actual_worker.py',FAKE_WORKER.encode())
    save(frozen,'dummy_runtime_identity.txt',b'synthetic identity bytes; never executable\n')
    binary=pin(frozen/'dummy_runtime_identity.txt');binary.update(source_commit='482d393f9ff737e76080cdcb25a6629f0852a3ce',synthetic_not_real_runtime=True)
    files=[{'path':str(x.relative_to(frozen)),'bytes':x.stat().st_size,'sha256':sha(x.read_bytes())}
           for x in sorted(frozen.rglob('*')) if x.is_file()]
    p={'execution_key':KEY+'-fake-'+name,'frozen_root':str(frozen),'execution_root':str(case/'execution'),
       'state_dir':str(case/'execution/state'),'python_executable':sys.executable,'files':files,
       'host_files':[],'host_execution_pins':[],'runtime_binary':binary,
       'cpu_affinity':[min(os.sched_getaffinity(0))],'nice':19,'minimum_free_bytes':1<<20,
       'worker_cpu_seconds':30,'worker_address_space_bytes':1<<30,'worker_maximum_file_bytes':1<<20,
       'parent_cpu_seconds':10,'parent_address_space_bytes':256<<20,'worker_wall_seconds':3,
       'adopted_reap_wait_seconds':3,'counter_caps':{'native_started':0,'native_returned':0},
       'scope':{'synthetic_control_only':True},'expected_transaction_scalars':{'quality_admitted':False},'fake_case':name}
    save(frozen,'PROTOCOL_FROZEN.json',p);psha=sha((frozen/'PROTOCOL_FROZEN.json').read_bytes())
    save(frozen,'INDEPENDENT_REVIEW.json',{'review_status':'PASS','protocol_sha256':psha,'execution_key':p['execution_key'],
        'synthetic_mock_review_not_actual_native_admission':True})
    review_sha=sha((frozen/'INDEPENDENT_REVIEW.json').read_bytes())
    argv=[sys.executable,'-I','-S',str(frozen/'launch_actual_once.py'),psha,review_sha]
    save(case,'SUBPROCESS_INTENT.json',{'argv':argv,'native_calls':0,'model_calls':0})
    proc=subprocess.run(argv,capture_output=True,timeout=15)
    save(case,'stdout.bin',proc.stdout);save(case,'stderr.bin',proc.stderr)
    result=parse((case/'execution/LAUNCH_RESULT.json').read_bytes())
    need(result['reaped'] is True and result['child_exit_code']==0,'fake child really reaped')
    if name=='success':need(proc.returncode==0 and result['passed'] is True,'valid fake terminal')
    else:need(proc.returncode==1 and result['passed'] is False,'fake failure preserved')
    if name in ('malformed','counts_list'):need(result['parse_error'] is not None,'strict parse failure retained')
    if name=='orphan':need(result['group_remaining_at_exit'] is True and len(result['adopted_children'])==1
                          and result['adopted_children'][0]['exit_code']==-9 and not result['adopted_children_unreaped'],'owned orphan killed and reaped')
    return {'name':name,'exit_code':proc.returncode,'parent_result':result,'real_native_calls':0}

def success_fixture(p,psha):
    return {'schema':'hepta.e6-owner.actual-functional-result.v1','execution_key':p['execution_key'],
        'protocol_sha256':psha,'status':'PASS_EXISTING_E6_REJECTED_AND_R3_BYTES_RESTORED','passed':True,
        'counts':dict(p['counter_caps']),'error':None,'MCP_close_error':None,
        'transaction':{'candidate_artifact_id':'wg64_'+'a'*64,'restored_artifact_id':'wg64_'+'b'*64,**p['expected_transaction_scalars']},
        'CPU_seconds_worker_increment':0.0,'CPU_seconds_reaped_MCP_children':0.0,
        'child_CPU_is_already_in_parent_wait4_scope':True,'wall_seconds_worker':0.0,
        'scope':p['scope'],'retry_count':0}

def terminal_controls():
    p={'execution_key':'synthetic-control-only','counter_caps':{'native_started':2,'native_returned':2},
       'scope':{'test_only':True},'expected_transaction_scalars':{'quality_admitted':False}}
    good=success_fixture(p,'a'*64);validate_success_result(good,p,'a'*64);checks=[{'name':'valid','passed':True}]
    changes=[('nonmapping',None),('counts_list',('counts',[])),('error',('error',{})),
        ('wrong_protocol',('protocol_sha256','b'*64)),('wrong_status',('status','FAILED_OR_UNKNOWN')),
        ('NaN_cost',('CPU_seconds_worker_increment',float('nan'))),('bool_cost',('wall_seconds_worker',False)),
        ('scope_bool_int',('scope',{'test_only':1})),('retry_bool',('retry_count',False))]
    for name,change in changes:
        value=[] if change is None else copy.deepcopy(good)
        if change is not None:value[change[0]]=change[1]
        try:validate_success_result(value,p,'a'*64)
        except (ValueError,KeyError,TypeError):checks.append({'name':name,'rejected':True})
        else:raise ValueError('malformed terminal passed '+name)
    for name,kwargs in [('exit_bool',{'exit_code':False}),('unreaped',{'reaped':False}),('timeout',{'timed':True}),
            ('remaining',{'remaining':True}),('parse_error',{'parse_error':{}}),('parent_error',{'failure':{}})]:
        args={'worker':good,'exit_code':0,'reaped':True,'timed':False,'remaining':False,'parse_error':None,'failure':None}
        args.update(kwargs);need(not terminal_admissible(**args),'invalid parent '+name);checks.append({'name':name,'rejected':True})
    return checks

def main():
    need(len(sys.argv)==2 and not sys.flags.optimize and sys.flags.isolated==sys.flags.no_site==1,'fixed qualification invocation')
    raw=(ROOT/'ACTUAL_CONTROLS_FROZEN.json').read_bytes();need(sha(raw)==sys.argv[1],'qualification protocol');p=parse(raw)
    for item in p['files']:
        b=(ROOT/item['path']).read_bytes();need((len(b),sha(b))==(item['bytes'],item['sha256']),'control source pin')
    out=ROOT/'qualification/actual_control_v1';out.mkdir(mode=0o700,parents=False,exist_ok=False)
    save(out,'CLAIM.json',{'execution_key':KEY,'protocol_sha256':sha(raw),'retry_forbidden':True})
    start=time.process_time();wall=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    binding=None;terminal=None;parents=[];error=None
    try:
        binding=binding_controls(out);terminal=terminal_controls()
        for name in p['fake_parent_cases']:parents.append(fake_parent(out,name))
    except BaseException as exc:error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    child=resource.getrusage(resource.RUSAGE_CHILDREN)
    result={'schema':'hepta.e6-owner.actual-controls-qualification.v1','execution_key':KEY,'protocol_sha256':sha(raw),
        'passed':error is None,'error':error,'binding_checks':binding,'terminal_checks':terminal,'fake_parents':parents,
        'CPU_seconds_self':time.process_time()-start,'CPU_seconds_child_trees':child.ru_utime+child.ru_stime-before.ru_utime-before.ru_stime,
        'wall_seconds':time.monotonic()-wall,'real_native_calls':0,'target_ELF_loads':0,'model_JSON_parses':0,
        'MCP_launches':0,'quality_forwards':0,'new_real_model_candidates':0,'synthetic_artifact_instances':2,
        'fake_parent_processes':len(parents),'fake_worker_processes':len(parents),'fake_orphan_processes':int(any(x['name']=='orphan' for x in parents)),
        'OS_libc_subreaper_control_calls_are_not_HIA_calls':True,'no_author_worker_or_actual_key_executed':True}
    save(out,'RESULT.json',result);print(json.dumps(result));return 0 if result['passed'] else 1

if __name__=='__main__':raise SystemExit(main())
