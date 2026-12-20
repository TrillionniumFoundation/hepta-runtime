"""Fixed synthetic gzip/F64 qualification of the actual Rust owner; maximum4 native patches."""
from pathlib import Path
import copy,gzip,hashlib,json,math,os,resource,shutil,struct,subprocess,sys,time,traceback
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def write(p,x):
 b=x if isinstance(x,bytes) else encoded(x);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {'path':str(p),'bytes':len(b),'sha256':sha(b)}
def pin(p,h):
 b=Path(p).read_bytes();assert sha(b)==h,str(p);return b
def head(x):
 n=x['network'];return b''.join(struct.pack('<d',v) for row,bias in zip(n['w2'],n['b2']) for v in [*row,bias])
def key(name):return sha(('typed-gzip-f64-functional-r1:'+name).encode())
def main():
 protocol_path,protocol_sha,output=sys.argv[1:];protocol_raw=pin(protocol_path,protocol_sha);p=json.loads(protocol_raw)
 pin(__file__,p['driver_sha256']);pin(p['owner_path'],p['owner_sha256']);pin(p['profile_path'],p['profile_sha256']);pin(p['kernel_path'],p['kernel_sha256'])
 os.umask(0o077);root=Path(output);root.mkdir(mode=0o700);start=time.monotonic()
 result={'schema':'hepta.gzip-f64-owner.functional-qualification.v1','passed':False,
  'protocol_sha256':protocol_sha,'owner_sha256':p['owner_sha256'],'model_Actor_DP_calls':0,
  'old27fixtures_repeated':False,'original13452_repeated':False,'full_model_deployment_claimed':False,
  'native_patch_calls':0,'calls':[],'fault_injection_is_real_crash':False}
 write(root/'RUN_STARTED.json',{'pid':os.getpid(),'unix_time':time.time(),'protocol_sha256':protocol_sha})
 state=root/'owner-state';inputs=root/'inputs';inputs.mkdir(mode=0o700)
 source={'schema':'joint-policy-v1','public_dimensions':43,'head_dimensions':[85,48,4],
  'metadata':{'fixture':True,'no_Actor_or_behavior_claim':True},
  'network':{'w1':[[0.0]*85 for _ in range(48)],'b1':[0.0]*48,
   'w2':[[0.0]*48 for _ in range(4)],'b2':[0.0,0.0,0.0,0.125]}}
 source['network']['w1'][0][0]=0.03125;source['network']['w2'][0][0]=0.1
 source['network']['w2'][0][43]=-0.0;source['network']['w2'][3][17]=math.nextafter(0.1,1.0)
 target=copy.deepcopy(source);target['network']['w2'][0][2]=math.nextafter(0.5,1.0)
 target['network']['w2'][0][43]=0.0;target['network']['w2'][1][47]=-0.25;target['network']['b2'][2]=0.125
 source_raw=gzip.compress(encoded(source),mtime=111);target_raw=gzip.compress(encoded(target),mtime=222)
 source_path=inputs/'source.json.gz';target_path=inputs/'target.json.gz'
 write(source_path,source_raw);write(target_path,target_raw)
 config={'state_dir':str(state),'controller_workspace_roots':[str(inputs)],
 'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(root/'unused-host-state'),
                    'allow_execute':False,'allow_write':False}}}
 config_path=root/'runtime-config.json';write(config_path,config)
 base={'request_id':key('forward'),'source_path':str(source_path),'target_path':str(target_path),
  'expected_source_sha256':sha(source_raw),'expected_target_sha256':sha(target_raw),
  'expected_source_head_sha256':sha(head(source)),'expected_target_head_sha256':sha(head(target)),
  'problem_sha256':key('problem'),'protocol_sha256':protocol_sha,
  'squared_q_step':{'numerator_hex':'1','denominator_hex':'1'}}
 command=[p['owner_path'],str(config_path),p['profile_path'],p['profile_sha256'],p['kernel_path']]
 bad_plans=[]
 for label,change in [
  ('05_non_q_change',lambda q:q['metadata'].update(fixture=False)),
  ('06_wrong_schema',lambda q:q.update(schema='not-joint-policy')),
  ('07_belief_change',lambda q:q['network']['b2'].__setitem__(3,0.25))]:
  bad=copy.deepcopy(target);change(bad);raw=gzip.compress(encoded(bad),mtime=333)
  f=inputs/(label+'.json.gz');write(f,raw);q=copy.deepcopy(base)
  q.update(target_path=str(f),expected_target_sha256=sha(raw),expected_target_head_sha256=sha(head(bad)))
  bad_plans.append((label,q))
 def native_records():
  directory=state/'weight-cohort-journal-v1'
  return sorted(str(f.relative_to(state)) for f in directory.glob('*/native.returned.json')) if directory.exists() else []
 def call(label,request,ok=True):
  assert len(result['calls'])<20 and time.monotonic()-start<165,'fixed call/wall budget'
  raw=encoded(request);write(root/'calls'/(label+'.request.json'),raw)
  before=native_records();t=time.monotonic();u=resource.getrusage(resource.RUSAGE_CHILDREN)
  try:proc=subprocess.run(command,input=raw,capture_output=True,timeout=15)
  except subprocess.TimeoutExpired as e:
   write(root/'calls'/(label+'.stdout'),e.stdout or b'');write(root/'calls'/(label+'.stderr'),e.stderr or b'')
   row={'label':label,'request_sha256':sha(raw),'status':'TIMEOUT_OWNER_PROCESS_KILLED',
    'wall_seconds':time.monotonic()-t,'before_native_return_records':before,
    'after_native_return_records':native_records(),'native_completion_may_be_unknown':True}
   result['calls'].append(row);write(root/'calls'/(label+'.receipt.json'),row);raise
  write(root/'calls'/(label+'.stdout'),proc.stdout);write(root/'calls'/(label+'.stderr'),proc.stderr)
  r=json.loads(proc.stdout);v=resource.getrusage(resource.RUSAGE_CHILDREN)
  row={'label':label,'argv':command,'request_sha256':sha(raw),'exit_code':proc.returncode,
   'wall_seconds':time.monotonic()-t,'CPU_seconds':v.ru_utime+v.ru_stime-u.ru_utime-u.ru_stime,
   'stdout_sha256':sha(proc.stdout),'stderr_sha256':sha(proc.stderr),
   'before_native_return_records':before,'after_native_return_records':native_records(),'response':r}
  result['calls'].append(row);write(root/'calls'/(label+'.receipt.json'),row)
  assert r.get('ok') is ok and (proc.returncode==0) is ok,(label,r)
  if ok:
   count=r['result'].get('actual_native_patch_calls_this_invocation',0)
   result['native_patch_calls']+=count;assert result['native_patch_calls']<=4
  assert source_path.read_bytes()==source_raw and target_path.read_bytes()==target_raw
  return r.get('result'),row
 def reject_before_native(label,params):
  params['request_id']=key(label);_,row=call(label,{'op':'patch','params':params},False)
  assert row['before_native_return_records']==row['after_native_return_records']
  assert not (state/'weight-cohort-journal-v1'/params['request_id']/'native.intent.json').exists()
 def fault_journal(label,keep,expect,request):
  original=state/'weight-cohort-journal-v1'/base['request_id']
  snapshots=root/'fault-snapshots';snapshots.mkdir(exist_ok=True,mode=0o700)
  holder=snapshots/(label+'.original');observed=snapshots/(label+'.observed')
  before={f.name:sha(f.read_bytes()) for f in original.iterdir()}
  original.rename(holder);original.mkdir(mode=0o700)
  for n in keep:shutil.copy2(holder/n,original/n)
  try:
   response,row=call(label,request,expect)
   if expect:assert response['actual_native_patch_calls_this_invocation']==0
   else:assert 'UNKNOWN native completion' in row['response']['error']
  finally:
   original.rename(observed);holder.rename(original)
   assert before=={f.name:sha(f.read_bytes()) for f in original.iterdir()}
  write(snapshots/(label+'.json'),{'original_record_hashes_before_and_after':before,
   'observed_directory':str(observed),'artificial_record_loss_only':True,'native_replay':False})
 try:
  write(root/'FIXTURE_FROZEN.json',{'source':{'sha256':sha(source_raw),'bytes':len(source_raw)},
   'target':{'sha256':sha(target_raw),'bytes':len(target_raw)},'source_head':sha(head(source)),
   'target_head':sha(head(target)),'configuration':sha(config_path.read_bytes()),
   'all_prepared_input_files':[{'name':f.name,'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())} for f in sorted(inputs.iterdir())],
   'parameters':base,'maximum_native_calls':4,'maximum_owner_calls':20})
  request={'op':'patch','params':base}
  good,_=call('01_forward',request);assert good['actual_native_patch_calls_this_invocation']==1
  sid=good['subject']['artifact_id'];candidate_path=Path(good['subject']['artifact_path'])
  assert candidate_path.read_bytes()==target_raw
  retry,_=call('02_retry',request);assert retry['subject']==good['subject'] and retry['actual_native_patch_calls_this_invocation']==0
  conflict=copy.deepcopy(base);conflict['problem_sha256']=key('different-problem')
  _,row=call('03_conflicting_key',{'op':'patch','params':conflict},False)
  assert row['before_native_return_records']==row['after_native_return_records']
  wrong=copy.deepcopy(base);wrong['expected_source_sha256']='00'*32;reject_before_native('04_wrong_full_sha',wrong)
  for label,q in bad_plans:
   reject_before_native(label,q)
  small=copy.deepcopy(base);small['squared_q_step']={'numerator_hex':'1','denominator_hex':'10'}
  reject_before_native('08_exact_step_rejection',small)
  valid={'op':'validate','params':{'request_id':key('identity-pass'),'artifact_id':sid,
    'gate':{'kind':'head_identity','expected_head_sha256':sha(head(target))}}}
  passed,_=call('09_identity_only_gate',valid)
  assert passed['outcome']['accepted_research_evidence'] is True
  kept=['request.json','source.snapshot.json','target.snapshot.json','native.intent.json']
  fault_journal('10_unknown_native_completion',kept,False,request)
  fault_journal('11_returned_publication_reconcile',kept+['native.returned.json'],True,request)
  inverse={'op':'restore','params':{'request_id':key('inverse'),'artifact_id':sid}}
  restored,_=call('12_inverse',inverse);assert restored['actual_native_patch_calls_this_invocation']==1
  assert Path(restored['subject']['artifact_path']).read_bytes()==source_raw
  restored_retry,_=call('13_inverse_retry',inverse)
  assert restored_retry['subject']==restored['subject'] and restored_retry['actual_native_patch_calls_this_invocation']==0
  second=copy.deepcopy(base);second['request_id']=key('second-forward')
  other,_=call('14_second_forward',{'op':'patch','params':second})
  assert other['actual_native_patch_calls_this_invocation']==1
  reject={'op':'validate','params':{'request_id':key('identity-reject'),
    'artifact_id':other['subject']['artifact_id'],'gate':{'kind':'head_identity','expected_head_sha256':'00'*32}}}
  rejected,_=call('15_rejection_auto_inverse',reject)
  assert rejected['outcome']['accepted_research_evidence'] is False and rejected['outcome']['recovery_complete'] is True
  assert rejected['actual_native_patch_calls_this_invocation']==1
  assert Path(rejected['outcome']['restored_subject']['artifact_path']).read_bytes()==source_raw
  assert Path(other['subject']['artifact_path']).read_bytes()==target_raw
  replay,_=call('16_rejection_reconcile',reject)
  assert replay['outcome']==rejected['outcome'] and replay['actual_native_patch_calls_this_invocation']==0
  assert result['native_patch_calls']==4 and len(native_records())==4
  for f in (state/'weight-cohort-journal-v1').glob('*/native.returned.json'):
   r=json.loads(f.read_bytes());assert r['receipt']['passed'] is True and r['receipt']['actual_patch_calls']==1
  pin(p['owner_path'],p['owner_sha256']);pin(p['kernel_path'],p['kernel_sha256'])
  result.update(passed=True,exact_candidate_gzip_verified=True,exact_original_gzip_restored=True,
   all_non_q_and_Belief49_preserved=True,unknown_native_completion_not_replayed=True,
   retained_return_reconciles_publication_without_native=True,
   rejection_preserved_and_automatically_restored=True,source_unchanged=True)
 except BaseException as e:
  result['error']=repr(e);result['traceback']=traceback.format_exc()
 finally:
  result['successful_response_patch_calls']=result['native_patch_calls']
  result['observed_distinct_native_returns']=len(native_records())
  result['observed_distinct_native_intents']=len(list((state/'weight-cohort-journal-v1').glob('*/native.intent.json')))
  result['native_completion_unknown']=result['observed_distinct_native_intents']>result['observed_distinct_native_returns']
  result['native_patch_calls']=result['observed_distinct_native_returns']
  u=resource.getrusage(resource.RUSAGE_CHILDREN);v=resource.getrusage(resource.RUSAGE_SELF)
  result.update(wall_seconds=time.monotonic()-start,reaped_children_CPU_seconds=u.ru_utime+u.ru_stime,
   own_CPU_seconds=v.ru_utime+v.ru_stime,maximum_child_RSS_KiB=u.ru_maxrss,owner_calls=len(result['calls']),
   source_unchanged=source_path.read_bytes()==source_raw)
  write(root/'RESULT.json',result);print(json.dumps({k:v for k,v in result.items() if k!='calls'},sort_keys=True))
 return 0 if result['passed'] else 2
if __name__=='__main__':sys.exit(main())
