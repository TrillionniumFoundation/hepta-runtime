#!/usr/bin/env python3
"""One byte-pinned actual196 F64 two-tensor MCP edit, scientific reject and restore."""
from pathlib import Path
import fcntl,hashlib,json,os,re,signal,struct,time,traceback
from mcp_client import Mcp,ROOT,sha,encoded,exclusive,regular,journal,cas_replace,strict_loads
BASE=ROOT.parent
CONFIG=BASE/'runtime-config.json'
STATE=BASE/'controller-state'
def save(name,o):exclusive(ROOT/name,encoded(o))
def hdr(raw):
 n=8+int.from_bytes(raw[:8],'little')
 return strict_loads(raw[8:n]),n
def saved_sign(s):
 assert isinstance(s,str) and len(s)<=100001 and re.fullmatch(r'-?[0-9]+(?:/[0-9]+)?',s)
 parts=s.split('/')
 assert len(parts)==1 or parts[1].strip('0')
 v=parts[0]
 if not v.lstrip('-').strip('0'):return 0
 return -1 if v.startswith('-') else 1
def main():
 wall,cpu=time.monotonic_ns(),time.process_time_ns()
 exclusive(ROOT/'RUN_ONCE.lock',b'one frozen actual196 F64 two-tensor event\n')
 lock=os.open(ROOT/'RUN_ONCE.lock',os.O_RDWR|os.O_NOFOLLOW)
 fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 p=strict_loads(regular(ROOT/'PROTOCOL.json'))
 for item in p['files']:
  b=regular(ROOT/item['path']);assert len(b)==item['bytes'] and sha(b)==item['sha256'],item['path']
 for item in p['external_inputs']:
  b=regular(Path(item['path']));assert len(b)==item['bytes'] and sha(b)==item['sha256'],item['path']
 config=regular(CONFIG);assert sha(config)==p['config_sha256']
 cfg=strict_loads(config);assert cfg['state_dir']==str(STATE) and cfg['controller_workspace_roots']==[str(BASE)]
 plan=strict_loads(regular(ROOT/'DERIVATION_AND_PATCH_PLAN.json'))
 parent=regular(ROOT/'inputs/PARENT_HEAD_VIEW.safetensors')
 candidate=regular(ROOT/'inputs/EXPECTED_JOINT_HEAD_VIEW.safetensors')
 mid=regular(ROOT/'inputs/EXPECTED_AFTER_W2.safetensors')
 original_parent=regular(ROOT/'inputs/PARENT_ORIGINAL.safetensors')
 original_joint=regular(ROOT/'inputs/JOINT_ORIGINAL.safetensors')
 ph,pe=hdr(parent);jh,je=hdr(candidate);oph,ope=hdr(original_parent);ojh,oje=hdr(original_joint)
 assert pe==je==472 and ope==oje==400 and len(parent)==len(candidate)==2040
 assert ph==jh and parent[pe:]==original_parent[ope:] and candidate[je:]==original_joint[oje:]
 assert sha(parent)==plan['parent_derived_sha256'] and sha(candidate)==plan['joint_derived_sha256']
 assert [x['tensor_name'] for x in plan['patches']]==['network.w2','network.b2']
 expected=[parent,mid,candidate]
 for j,part in enumerate(plan['patches']):
  assert part['source_sha256']==sha(expected[j]) and part['target_sha256']==sha(expected[j+1])
  changed=bytearray(expected[j]);seen=set()
  for edit in part['edits']:
   pos=edit['absolute_offset'];assert edit['index'] not in seen;seen.add(edit['index'])
   assert changed[pos:pos+8].hex()==edit['expected_hex'] and len(edit['replacement_hex'])==16
   changed[pos:pos+8]=bytes.fromhex(edit['replacement_hex'])
  assert bytes(changed)==expected[j+1]
 quality=strict_loads(regular(Path(p['quality']['path'])))
 assert quality['completed'] and quality['worlds']==305 and quality['all_worlds_previously_exposed'] is True
 assert quality['production_NDU_qualified'] is False
 joint_quality=quality['aggregate']['all']['arms']['direct_joint196']['laws']
 quality_signs={}
 for law in ('learned','independent'):
  value=joint_quality[law]['legacy']['e6']['mean_root_gain']['exact']
  calls=joint_quality[law]['cost']['mean_call_delta']['e6']['exact']
  assert saved_sign(value)<0 and saved_sign(calls)>0
  quality_signs[law]=dict(mean_value_delta_exact=value,mean_call_delta_exact=calls,negative_mean_value=True,positive_mean_calls=True)
 audit=strict_loads(regular(Path(p['hia_audit']['path'])))
 assert audit['complete'] and audit['actual_original_196_parameter_words_matched'] and audit['original_native_calls']==audit['original_vm_calls']==784
 assert audit['native_transaction_executed'] is False
 smokes=strict_loads(regular(Path(p['release_smokes']['path'])))
 assert smokes['completed'] and smokes['all_passed'] and smokes['binary']['sha256']==p['runtime']['sha256']
 active=ROOT/'ISOLATED_ACTIVE.safetensors';exclusive(active,parent)
 fd=os.open(p['runtime']['executable'],os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256()
 while True:
  b=os.read(fd,1024*1024)
  if not b:break
  h.update(b)
 assert h.hexdigest()==p['runtime']['sha256'] and os.fstat(fd).st_size==p['runtime']['bytes']
 os.lseek(fd,0,os.SEEK_SET)
 server=None;generation='0';patches=[];inverses=[];attempted_inverse=set();counts={}
 out=dict(schema='hepta.wsp.actual196-f64-mcp-roundtrip.v2',passed=False,protocol_sha256=sha(regular(ROOT/'PROTOCOL.json')),
  runtime=p['runtime'],quality_evidence=p['quality'],parent_sha256=sha(parent),candidate_sha256=sha(candidate),
  original_parent_sha256=sha(original_parent),original_joint_sha256=sha(original_joint),
  recovered_v2_header_is_new_derivation=True,old_local_v1_native_transaction_unstarted=True,
  original_parameter_payloads_preserved=True,model_forward_calls=0,Actor_calls=0,DP_calls=0,fit_steps=0,new_hia_evaluate_calls=0,
  production_admission=False,production_services_modified=False,automatic_retry=False,
  python_orchestrator_and_host_staging_used=True,whole_runtime_hia_proved=False)
 def call(tool,args,name):
  counts[tool]=counts.get(tool,0)+1
  value=server.call(tool,args);save(name,value);return value
 def artifact(receipt,wanted):
  path=Path(receipt['artifact_path']);path.resolve().relative_to(STATE.resolve())
  b=regular(path);assert b==wanted and receipt['sha256']==sha(wanted)
  return path,b
 def inspect(path,raw,label):
  h,end=hdr(raw)
  ins=call('rea_inspect_model',{'path':str(path),'collection':'tensors','hash':'full','offset':0,'limit':64},label+'_INSPECT.json')
  assert ins['source']['full_sha256']==sha(raw) and ins['source']['size_bytes']==len(raw) and ins['result']['total']==2
  for name,count,shape in [('network.w2',192,['4','48']),('network.b2',4,['4'])]:
   row=next(x for x in ins['result']['rows'] if x['name']==name)
   assert row['dtype']=='F64' and row['shape']==shape and row['elements']==str(count) and row['byte_length']==count*8
   read=call('rea_read_model',{'path':str(path),'expected_version':ins['source']['observed_version'],
    'expected_header_sha256':ins['source']['header_sha256'],'expected_full_sha256':sha(raw),'tensor_name':name,'offset':0,'length':count*8},
    label+'_'+name.replace('.','_')+'_READ.json')
   lo,hi=h[name]['data_offsets'];want=raw[end+lo:end+hi]
   assert read['result']['bytes_hex']==want.hex() and read['result']['sha256']==sha(want)
  return ins
 journal('prepared',generation=generation,parent_sha256=sha(parent),candidate_sha256=sha(candidate))
 try:
  server=Mcp(fd,CONFIG)
  server.request('initialize',{'protocolVersion':'2026-07-28','capabilities':{},'clientInfo':{'name':'wsp-actual196-f64-native-0b80','version':'2'}})
  server.send({'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
  listed=server.request('tools/list',{});wanted=strict_loads(regular(ROOT/'EXISTING_TOOL_CONTRACTS.json'));names={x['name'] for x in wanted}
  got=[x for x in listed['tools'] if x['name'] in names]
  assert {x['name']:x for x in got}=={x['name']:x for x in wanted}
  save('ACTUAL_TOOL_CONTRACTS.json',got)
  parent_ins=inspect(ROOT/'inputs/PARENT_HEAD_VIEW.safetensors',parent,'PARENT')
  session=call('rea_model_session_open',{'path':str(ROOT/'inputs/PARENT_HEAD_VIEW.safetensors'),'expected_sha256':sha(parent)},'SESSION_OPEN.json')
  sid=session['session_id']
  assert session['snapshot_sha256']==sha(parent) and session['byte_length']==2040 and session['tensor_count']==2
  assert session['snapshot'] is True and session['source_modified'] is False
  query=call('rea_model_session_query',{'session_id':sid,'collection':'tensors','offset':0,'limit':64},'SESSION_QUERY.json')
  assert query['snapshot_sha256']==sha(parent) and query['directory_parse_count']==0 and query['snapshot_payload_bytes_read']==0
  assert query['result']['rows']==parent_ins['result']['rows'] and query['result']['total']==2
  snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':2040},'SESSION_FULL_BEFORE.json')
  assert bytes.fromhex(snap['bytes_hex'])==parent and snap['sha256']==sha(parent)
  for j,part in enumerate(plan['patches']):
   path=ROOT/('inputs/PARENT_HEAD_VIEW.safetensors' if j==0 else 'NATIVE_AFTER_W2.safetensors')
   assert regular(path)==expected[j]
   request=dict(path=str(path),expected_sha256=part['source_sha256'],tensor_name=part['tensor_name'],
    edits=[{k:e[k] for k in ('index','expected_hex','replacement_hex')} for e in part['edits']])
   journal('native_patch_intent',tensor=part['tensor_name'],request=request)
   receipt=call('weight_artifact_patch',request,'PATCH_'+str(j)+'.json')
   patches.append(receipt)
   ap,b=artifact(receipt,expected[j+1])
   assert receipt['source_sha256']==sha(expected[j]) and receipt['production_eligible'] is False and receipt['behavior_evaluated'] is False
   exclusive(ROOT/('NATIVE_AFTER_W2.safetensors' if j==0 else 'NATIVE_CANDIDATE.safetensors'),b)
   journal('verified_native_patch_and_host_staging',tensor=part['tensor_name'],native_artifact_id=receipt['artifact_id'],sha256=sha(b))
  inspect(ROOT/'NATIVE_CANDIDATE.safetensors',candidate,'CANDIDATE')
  snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':2040},'SESSION_FULL_AFTER_TWO_PATCHES.json')
  assert bytes.fromhex(snap['bytes_hex'])==parent and snap['sha256']==sha(parent)
  assert regular(ROOT/'inputs/PARENT_HEAD_VIEW.safetensors')==parent and regular(CONFIG)==config
  cas_replace(active,sha(parent),candidate,'stage_candidate');generation='1'
  decision=dict(schema='hepta.wsp.actual196-saved-quality-rejection.v2',eligible_for_adoption=False,quality_qualified=False,
   candidate_sha256=sha(candidate),scientific_joint_original_sha256=sha(original_joint),scientific_parameter_payload_matches=True,
   scientific_scope='same fixed E6 core/W1 and original196 head payload; no claim about an unrelated adapter or full-model checkpoint',
   full_evaluation_sha256=p['quality']['sha256'],worlds=305,all_worlds_previously_exposed=True,
   reasons=['NEGATIVE_SAVED_MEAN_TASK_VALUE_UNDER_BOTH_LAWS','NDU_PRICING_UNAVAILABLE'],
   signs=quality_signs,new_model_calls=0,host_enforced_decision=True,runtime_server_enforced_quality_gate=False)
  save('DECISION.json',decision);journal('reject',decision_sha256=sha(regular(ROOT/'DECISION.json')),generation=generation)
  for j in (1,0):
   receipt=patches[j];ident=receipt['artifact_id'];attempted_inverse.add(ident)
   journal('native_inverse_intent',tensor=plan['patches'][j]['tensor_name'],artifact_id=ident)
   inverse=call('weight_artifact_restore',{'artifact_id':ident},'RESTORE_'+str(j)+'.json')
   _,b=artifact(inverse,expected[j]);inverses.append(inverse)
   exclusive(ROOT/('NATIVE_RESTORED_INTERMEDIATE.safetensors' if j else 'NATIVE_RESTORED_PARENT.safetensors'),b)
  restored_parent=regular(ROOT/'NATIVE_RESTORED_PARENT.safetensors');assert restored_parent==parent
  cas_replace(active,sha(candidate),restored_parent,'restore_parent_from_native_inverse');generation='2'
  assert regular(ROOT/'inputs/PARENT_HEAD_VIEW.safetensors')==parent and regular(ROOT/'inputs/EXPECTED_JOINT_HEAD_VIEW.safetensors')==candidate
  for j,r in enumerate(patches):artifact(r,expected[j+1])
  assert regular(CONFIG)==config
  out.update(passed=True,native_patch_confirmed=2,native_inverse_confirmed=2,session_id=sid,
   immutable_snapshot_unchanged_after_both_patches=True,exact_candidate_payload_matches_original_scientific_joint=True,
   changed_parameter_words=sum(e['expected_hex']!=e['replacement_hex'] for x in plan['patches'] for e in x['edits']),
   addressed_parameter_words=196,tensors=['network.w2','network.b2'],byte_exact_native_restore=True,
   active_generation_trace=['0','1','2'],host_gate_rejected=True,quality_qualified=False,source_unchanged=True)
  journal('complete',generation=generation,active_sha256=sha(regular(active)))
 except BaseException as ex:
  out['passed']=False
  out['failure']=dict(type=type(ex).__name__,message=str(ex),traceback=traceback.format_exc())
  try:journal('failure',type=type(ex).__name__,message=str(ex))
  except BaseException as je:out['failure_journal_error']=str(je)
 finally:
  if not out['passed'] and server is not None:
   for j in reversed(range(len(patches))):
    ident=patches[j]['artifact_id']
    if ident in attempted_inverse:continue
    attempted_inverse.add(ident)
    try:
     inv=call('weight_artifact_restore',{'artifact_id':ident},'FAILURE_RESTORE_'+str(j)+'.json')
     artifact(inv,expected[j]);out.setdefault('failure_inverses_confirmed',[]).append(ident)
    except BaseException as ex:
     out.setdefault('failure_inverse_errors',[]).append(dict(artifact_id=ident,error=str(ex)))
  try:
   active_now=regular(active)
   if active_now!=parent:
    assert sha(active_now)==sha(candidate)
    cas_replace(active,sha(candidate),parent,'emergency_host_restore');generation='2';out['emergency_host_restore']=True
  except BaseException as ex:
   out['passed']=False;out['active_or_emergency_restore_error']=str(ex)
  if server is not None:
   try:
    out['cleanup']=server.close()
    if out['cleanup']['exit_code']!=0 or out['cleanup']['forced_close'] is not None or not out['cleanup']['stdout_thread_joined']:
     out['passed']=False;out['cleanup_qualification_failed']=True
   except BaseException as ex:
    out['passed']=False;out['cleanup_error']=str(ex);out['owned_child_cleanup_confirmed']=False
  try:
   final_active=regular(active);out['final_active_sha256']=sha(final_active)
   if generation!='2' or final_active!=parent:out['passed']=False
  except BaseException as ex:
   out['passed']=False;out['final_active_read_error']=str(ex)
  try:
   after_config=regular(CONFIG);out['config_sha256_after']=sha(after_config)
   if after_config!=config:out['passed']=False;out['config_changed']=True
  except BaseException as ex:
   out['passed']=False;out['final_config_read_error']=str(ex)
  for name,opened in [('binary',fd),('lock',lock)]:
   try:os.close(opened)
   except OSError as ex:out['passed']=False;out[name+'_close_error']=str(ex)
  if 'failure' in out:out['passed']=False
  out.update(tool_requests=counts,final_generation=generation,cpu_ns=time.process_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall)
  save('RESULT.json',out)
 print(json.dumps({k:v for k,v in out.items() if k not in ('failure','quality_evidence')}),flush=True)
 if not out['passed']:raise SystemExit(1)
if __name__=='__main__':
 def interrupted(signum,frame):raise InterruptedError('own event signal '+str(signum))
 signal.signal(signal.SIGTERM,interrupted);main()
