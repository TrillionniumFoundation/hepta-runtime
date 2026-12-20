"""One frozen real-artifact owner event. No Actor/head/DP/optimizer execution."""
from pathlib import Path
import hashlib,json,os,resource,signal,subprocess,sys,time,traceback

def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def write(p,x):
 b=x if isinstance(x,bytes) else encoded(x);p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {'path':str(p),'bytes':len(b),'sha256':sha(b)}
def pin(path,expected):
 b=Path(path).read_bytes();assert sha(b)==expected,str(path);return b

def main():
 protocol_path,protocol_sha,output=sys.argv[1:];p=json.loads(pin(protocol_path,protocol_sha))
 pin(__file__,p['driver_sha256'])
 immutable=[(p['owner_path'],p['owner_sha256']),(p['profile_path'],p['profile_sha256']),(p['kernel_path'],p['kernel_sha256'])]
 immutable += [(v['path'],v['sha256']) for v in p['inputs'].values()]
 for path,h in immutable:pin(path,h)
 root=Path(output);os.umask(0o077);root.mkdir(mode=0o700);start=time.monotonic()
 result={'schema':'hepta.gzip-f64-owner.actual-r3-candidate-transfer.v1','passed':False,
  'protocol_sha256':protocol_sha,'owner_sha256':p['owner_sha256'],'new_Actor_calls':0,
  'new_native_head_calls':0,'new_DP_calls':0,'optimizer_calls':0,'calls':[],
  'quality_test_repeated':False,'production_pointer_modified':False,
  'forced_gate_failure_is_model_quality_failure':False}
 write(root/'RUN_STARTED.json',{'protocol_sha256':protocol_sha,'pid':os.getpid(),'unix_time':time.time()})
 state=root/'owner-state';config_path=root/'runtime-config.json'
 config={'state_dir':str(state),'controller_workspace_roots':[p['input_root']],
  'hosts':{'offline-artifact':{'ssh_target':'unused-never-contacted','remote_state_dir':str(root/'unused-host-state'),
   'allow_execute':False,'allow_write':False}}}
 write(config_path,config)
 command=[p['owner_path'],str(config_path),p['profile_path'],p['profile_sha256'],p['kernel_path']]
 source=p['inputs']['source'];target=p['inputs']['target']
 source_raw=pin(source['path'],source['sha256']);target_raw=pin(target['path'],target['sha256'])
 def key(label):return sha(('typed-gzip-f64-actual-r1:'+protocol_sha+':'+label).encode())
 def records(name):
  d=state/'weight-cohort-journal-v1';return sorted(str(f.relative_to(state)) for f in d.glob('*/'+name)) if d.exists() else []
 def call(label,request):
  assert len(result['calls'])<4 and time.monotonic()-start<95,'fixed owner-call/wall budget'
  raw=encoded(request);write(root/'calls'/(label+'.request.json'),raw)
  before=records('native.returned.json');t=time.monotonic();u=resource.getrusage(resource.RUSAGE_CHILDREN)
  row={'label':label,'request_sha256':sha(raw),'attempted':True,'started':False,'pid':None,
   'status':'ATTEMPTED','before_native_returns':before,'response_valid_envelope':False}
  result['calls'].append(row)
  write(root/'calls'/(label+'.attempted.json'),dict(row))
  proc=None;stdout=b'';stderr=b'';failure=None
  try:
   proc=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
   row.update(started=True,pid=proc.pid,status='STARTED')
   write(root/'calls'/(label+'.started.json'),dict(row))
   stdout,stderr=proc.communicate(input=raw,timeout=20)
   row['status']='RETURNED'
  except BaseException as error:
   failure=repr(error);row['invocation_error']=failure
   row['status']='TIMEOUT_PROCESS_KILLED' if isinstance(error,subprocess.TimeoutExpired) else ('OWNER_IO_ERROR' if proc is not None else 'FAILED_TO_START')
   if proc is not None:
    try:
     if proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL)
     stdout,stderr=proc.communicate(timeout=5)
    except BaseException as cleanup_error:
     row['cleanup_error']=repr(cleanup_error)
     stdout=getattr(cleanup_error,'stdout',None) or getattr(error,'stdout',None) or stdout
     stderr=getattr(cleanup_error,'stderr',None) or getattr(error,'stderr',None) or stderr
  v=resource.getrusage(resource.RUSAGE_CHILDREN)
  row.update(exit_code=None if proc is None else proc.poll(),wall_seconds=time.monotonic()-t,
   CPU_seconds=v.ru_utime+v.ru_stime-u.ru_utime-u.ru_stime,stdout_sha256=sha(stdout),
   stderr_sha256=sha(stderr),stdout_bytes=len(stdout),stderr_bytes=len(stderr),
   after_native_returns=records('native.returned.json'),after_native_intents=records('native.intent.json'))
  write(root/'calls'/(label+'.stdout'),stdout);write(root/'calls'/(label+'.stderr'),stderr)
  response=None
  if not stdout:
   row['response_status']='MISSING';failure=failure or 'owner returned no response bytes'
  else:
   try:response=json.loads(stdout)
   except (ValueError,UnicodeError) as parse_error:
    row['response_status']='INVALID_JSON';row['response_parse_error']=repr(parse_error)
    failure=failure or 'owner response JSON is invalid or truncated'
   else:
    row['response']=response
    if not isinstance(response,dict):
     row['response_status']='NOT_OBJECT';failure=failure or 'owner response JSON is not an object'
    elif response.get('ok') is not True or not isinstance(response.get('result'),dict):
     row['response_status']='UNEXPECTED_ENVELOPE';failure=failure or 'owner response envelope failed'
    else:
     row['response_status']='VALID_OBJECT';row['response_valid_envelope']=True
  if row['exit_code']!=0:failure=failure or 'owner process did not complete with exit0'
  row['native_completion_may_be_unknown']=row['started'] and (row['status']!='RETURNED' or not row['response_valid_envelope'])
  if failure is not None:row['failure']=failure
  write(root/'calls'/(label+'.receipt.json'),row)
  if failure is not None:raise RuntimeError(label+': '+failure)
  assert len(records('native.intent.json'))<=2 and len(records('native.returned.json'))<=2
  assert pin(source['path'],source['sha256'])==source_raw and pin(target['path'],target['sha256'])==target_raw
  return response['result']
 try:
  params={'request_id':key('forward'),'source_path':source['path'],'target_path':target['path'],
   'expected_source_sha256':source['sha256'],'expected_target_sha256':target['sha256'],
   'expected_source_head_sha256':p['source_head_sha256'],'expected_target_head_sha256':p['target_head_sha256'],
   'problem_sha256':p['problem_sha256'],'protocol_sha256':protocol_sha,'squared_q_step':p['squared_q_step']}
  gate={'kind':'saved_policy_identity','receipt_path':p['inputs']['worker']['path'],
   'receipt_sha256':p['inputs']['worker']['sha256'],'owner_receipt_path':p['inputs']['supervisor']['path'],
   'owner_receipt_sha256':p['inputs']['supervisor']['sha256'],
   'execution_receipt_path':p['inputs']['outer_execution']['path'],
   'execution_receipt_sha256':p['inputs']['outer_execution']['sha256'],
   'protocol_sha256':p['original_native_protocol_sha256'],
   'expected_actions_sha256':p['expected_actions_sha256'],'hidden_sha256':p['hidden_sha256'],'masks_sha256':p['masks_sha256']}
  write(root/'REQUEST_PLAN_FROZEN.json',{'forward':params,'acceptance_gate':gate,
   'maximum_native_patch_calls':2,'maximum_owner_calls':4,
   'second_gate_predeclared_expected_actions_sha256':'00'*32,
   'second_gate_failure_scope':'deliberately incorrect cached-evidence binding; not observed model-quality loss'})
  forward=call('01_forward',{'op':'patch','params':params})
  assert forward['actual_native_patch_calls_this_invocation']==1
  subject=forward['subject'];assert Path(subject['artifact_path']).read_bytes()==target_raw
  accepted=call('02_original_saved_policy_gate',{'op':'validate','params':{
   'request_id':key('accept-original'),'artifact_id':subject['artifact_id'],'gate':gate}})
  assert accepted['actual_native_patch_calls_this_invocation']==0
  assert accepted['outcome']['accepted_research_evidence'] is True
  assert accepted['outcome']['gate']['evidence']['saved_all_state_policy_identity'] is True
  bad=dict(gate);bad['expected_actions_sha256']='00'*32
  rejection_request={'op':'validate','params':{'request_id':key('forced-binding-reject'),
   'artifact_id':subject['artifact_id'],'gate':bad}}
  rejected=call('03_forced_binding_reject_auto_inverse',rejection_request)
  out=rejected['outcome'];assert rejected['actual_native_patch_calls_this_invocation']==1
  assert out['accepted_research_evidence'] is False and out['recovery_complete'] is True
  assert 'saved native receipt does not bind' in out['gate']['error']
  assert out['rejected_artifact_preserved'] is True and out['incumbent_pointer_modified'] is False
  assert Path(out['restored_subject']['artifact_path']).read_bytes()==source_raw
  assert Path(subject['artifact_path']).read_bytes()==target_raw
  repeated=call('04_retained_rejection_reconcile',rejection_request)
  assert repeated['actual_native_patch_calls_this_invocation']==0 and repeated['outcome']==out
  assert len(records('native.returned.json'))==2 and len(records('native.intent.json'))==2
  for path,h in immutable:pin(path,h)
  result.update(passed=True,source_model_sha256=source['sha256'],target_model_sha256=target['sha256'],
   original_saved_policy_gate_accepted=True,deliberate_binding_rejection_preserved=True,
   exact_original_gzip_restored=True,candidate_gzip_preserved=True,
   all_immutable_inputs_unchanged=True,source_centered_budget_rechecked=True,
   original_parent_radius4_recomputed=False,new_quality_or_global_NDU_claim=False)
 except BaseException as e:
  result['error']=repr(e);result['traceback']=traceback.format_exc()
 finally:
  u=resource.getrusage(resource.RUSAGE_CHILDREN);v=resource.getrusage(resource.RUSAGE_SELF)
  nr=records('native.returned.json');ni=records('native.intent.json')
  result.update(owner_calls=len(result['calls']),owner_calls_attempted=sum(c.get('attempted',False) for c in result['calls']),
   owner_processes_started=sum(c.get('started',False) for c in result['calls']),
   owner_processes_completed=sum(c.get('started',False) and c.get('exit_code') is not None for c in result['calls']),
   owner_started_without_valid_response=sum(c.get('started',False) and not c.get('response_valid_envelope',False) for c in result['calls']),
   actual_native_patch_returns=len(nr),native_intents=len(ni),
   native_completion_unknown=len(ni)>len(nr) or any(c.get('native_completion_may_be_unknown',False) for c in result['calls']),
   missing_response_is_not_zero_owner_invocations=True,wall_seconds=time.monotonic()-start,
   reaped_children_CPU_seconds=u.ru_utime+u.ru_stime,own_CPU_seconds=v.ru_utime+v.ru_stime,
   maximum_child_RSS_KiB=u.ru_maxrss)
  write(root/'RESULT.json',result);print(json.dumps({k:v for k,v in result.items() if k!='calls'},sort_keys=True))
 return 0 if result['passed'] else 2

if __name__=='__main__':sys.exit(main())
