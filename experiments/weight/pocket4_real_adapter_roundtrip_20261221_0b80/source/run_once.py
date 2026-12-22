# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen actual Pocket4 tensor transaction; no model forward or production adoption."""
from mcp_client import Mcp,ROOT,sha,encoded,exclusive,regular,journal,cas_replace,strict_loads
import fcntl,hashlib,json,os,signal,struct,time,traceback
BASE=ROOT.parent
CONFIG=BASE/'runtime-config.json'
STATE=BASE/'controller-state'
def save(name,value):exclusive(ROOT/name,encoded(value))
def header(raw):
 n=struct.unpack('<Q',raw[:8])[0]
 return strict_loads(raw[8:8+n]),8+n
def main():
 wall,cpu=time.monotonic_ns(),time.process_time_ns()
 exclusive(ROOT/'RUN_ONCE.lock',b'one frozen real 9988-byte adapter event\n')
 lock=os.open(ROOT/'RUN_ONCE.lock',os.O_RDWR|os.O_NOFOLLOW);fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 p=strict_loads(regular(ROOT/'PROTOCOL.json'))
 for item in p['files']:
  b=regular(ROOT/item['path']);assert len(b)==item['bytes'] and sha(b)==item['sha256'],item['path']
 config=regular(CONFIG);assert sha(config)==p['existing_config_sha256']
 cfg=strict_loads(config);assert str(BASE) in cfg['controller_workspace_roots'] and cfg['state_dir']==str(STATE)
 child=regular(ROOT/'inputs/CHILD.safetensors');parent=regular(ROOT/'inputs/LINEAGE_PARENT.safetensors')
 assert sha(child)==p['transaction_parent_sha256'] and sha(parent)==p['lineage_parent_sha256']
 request=p['patch'];name=request['tensor_name'];index=request['edits'][0]['index']
 ch,co=header(child);ph,po=header(parent)
 assert ch[name]['dtype']==ph[name]['dtype']=='F32' and ch[name]['shape']==ph[name]['shape']==[1,1]
 cp=co+ch[name]['data_offsets'][0]+4*index;pp=po+ph[name]['data_offsets'][0]+4*index
 old=child[cp:cp+4];new=parent[pp:pp+4]
 assert old.hex()==request['edits'][0]['expected_hex'] and new.hex()==request['edits'][0]['replacement_hex']
 expected=child[:cp]+new+child[cp+4:];assert sha(expected)==p['expected_candidate_sha256']
 active=ROOT/'ISOLATED_ACTIVE.safetensors';exclusive(active,child)
 fd=os.open(p['runtime']['executable'],os.O_RDONLY|os.O_NOFOLLOW);h=hashlib.sha256()
 while True:
  b=os.read(fd,1024*1024)
  if not b:break
  h.update(b)
 assert h.hexdigest()==p['runtime']['sha256'] and os.fstat(fd).st_size==p['runtime']['bytes']
 os.lseek(fd,0,os.SEEK_SET)
 server=None;patched=None;restored=None;restore_attempted=False;generation='0'
 out={'schema':'hepta.wsp.actual-pocket4-mcp-roundtrip-result.v1','protocol_sha256':sha(regular(ROOT/'PROTOCOL.json')),
      'passed':False,'runtime':p['runtime'],'production_admission':False,'model_forward_calls':0,'Actor_calls':0,'DP_calls':0,'fit_steps':0,'hia_evaluate_calls':0,
      'transaction_parent_sha256':sha(child),'lineage_parent_sha256':sha(parent),'candidate_sha256':sha(expected),
      'source_bytes':len(child),'lineage_parent_bytes':len(parent),'whole_lineage_parent_reconstruction_claimed':False,
      'runtime_config_modified':False,'automatic_retry':False}
 def call(tool,args,file):
  value=server.call(tool,args);save(file,value);return value
 journal('prepared',generation=generation,parent_sha256=sha(child),candidate_sha256=sha(expected))
 try:
  server=Mcp(fd,CONFIG)
  server.request('initialize',{'protocolVersion':'2026-07-28','capabilities':{},'clientInfo':{'name':'wsp-pocket4-real-adapter-roundtrip-0b80','version':'1'}})
  server.send({'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
  listed=server.request('tools/list',{});wanted=strict_loads(regular(ROOT/'EXISTING_TOOL_CONTRACTS.json'))
  names={x['name'] for x in wanted};got=[x for x in listed['tools'] if x['name'] in names]
  assert {x['name']:x for x in got}=={x['name']:x for x in wanted},'formal contracts changed'
  save('ACTUAL_TOOL_CONTRACTS.json',got)
  inspections={}
  for label,raw in [('CHILD',child),('LINEAGE_PARENT',parent)]:
   path=ROOT/'inputs'/(label+'.safetensors')
   ins=call('rea_inspect_model',{'path':str(path),'collection':'tensors','hash':'full','offset':0,'limit':64},label+'_INSPECT.json')
   assert ins['source']['full_sha256']==sha(raw) and ins['source']['size_bytes']==len(raw)
   row=next(x for x in ins['result']['rows'] if x['name']==name)
   assert row['dtype']=='F32' and row['shape']==['1','1'] and row['elements']=='1' and row['byte_length']==4
   word=call('rea_read_model',{'path':str(path),'expected_version':ins['source']['observed_version'],
        'expected_header_sha256':ins['source']['header_sha256'],'expected_full_sha256':sha(raw),'tensor_name':name,'offset':0,'length':4},label+'_W3_READ.json')
   value=old if label=='CHILD' else new
   assert word['result']['bytes_hex']==value.hex() and word['result']['sha256']==sha(value)
   inspections[label]=ins
  session=call('rea_model_session_open',{'path':str(ROOT/'inputs/CHILD.safetensors'),'expected_sha256':sha(child)},'SESSION_OPEN.json')
  sid=session['session_id']
  assert session['snapshot_sha256']==sha(child) and session['byte_length']==9988 and session['tensor_count']==6
  assert session['snapshot'] is True and session['source_modified'] is False
  query=call('rea_model_session_query',{'session_id':sid,'collection':'tensors','offset':0,'limit':64},'SESSION_QUERY.json')
  assert query['snapshot_sha256']==sha(child) and query['directory_parse_count']==0 and query['snapshot_payload_bytes_read']==0
  assert query['result']['rows']==inspections['CHILD']['result']['rows'] and query['result']['total']==6
  word=call('rea_model_session_read',{'session_id':sid,'tensor_name':name,'offset':0,'length':4},'SESSION_WORD.json')
  assert word['bytes_hex']==old.hex() and word['sha256']==sha(old)
  snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':len(child)},'SESSION_FULL_BEFORE.json')
  assert bytes.fromhex(snap['bytes_hex'])==child and snap['sha256']==sha(child)
  journal('native_patch_intent',request=request)
  patched=call('weight_artifact_patch',request,'PATCH_RECEIPT.json')
  artifact=__import__('pathlib').Path(patched['artifact_path']);artifact.resolve().relative_to(STATE.resolve());actual=regular(artifact)
  assert actual==expected and patched['sha256']==sha(expected) and patched['source_sha256']==sha(child)
  assert patched['production_eligible'] is False and patched['behavior_evaluated'] is False
  assert regular(ROOT/'inputs/CHILD.safetensors')==child and regular(ROOT/'inputs/LINEAGE_PARENT.safetensors')==parent
  exclusive(ROOT/'NATIVE_PATCHED.safetensors',actual)
  snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':len(child)},'SESSION_FULL_AFTER_PATCH.json')
  assert bytes.fromhex(snap['bytes_hex'])==child and snap['sha256']==sha(child)
  cas_replace(active,sha(child),actual,'stage_candidate');generation='1'
  decision={'schema':'hepta.wsp.mechanism-only-refusal.v1','candidate_sha256':sha(expected),'transaction_parent_sha256':sha(child),
            'generation':generation,'epoch':p['epoch'],'quality_qualified':False,'eligible_for_adoption':False,
            'reasons':['MECHANISM_ONLY_NO_SCIENTIFIC_QUALIFICATION','NDU_PRICING_UNAVAILABLE'],
            'model_forward_calls':0,'scientific_evidence_reused_as_adapter_evidence':False}
  save('DECISION.json',decision);journal('reject',**decision)
  restore_attempted=True;journal('native_restore_intent',artifact_id=patched['artifact_id'])
  restored=call('weight_artifact_restore',{'artifact_id':patched['artifact_id']},'RESTORE_RECEIPT.json')
  path=__import__('pathlib').Path(restored['artifact_path']);path.resolve().relative_to(STATE.resolve());b=regular(path)
  assert b==child and restored['sha256']==sha(child)
  exclusive(ROOT/'NATIVE_RESTORED.safetensors',b)
  cas_replace(active,sha(expected),b,'restore_transaction_parent');generation='2'
  assert regular(ROOT/'inputs/CHILD.safetensors')==child and regular(ROOT/'inputs/LINEAGE_PARENT.safetensors')==parent
  assert regular(artifact)==expected and regular(CONFIG)==config
  out.update(passed=True,session_id=sid,session_native_snapshot_readback=True,snapshot_source_unchanged_after_patch=True,
       native_patch_artifact=patched['artifact_id'],native_restore_artifact=restored['artifact_id'],native_patch_calls=1,native_restore_calls=1,
       selected_tensor=name,element_index=index,expected_hex=old.hex(),replacement_hex=new.hex(),file_offset=cp,
       changed_bytes=sum(x!=y for x,y in zip(child,expected)),nonselected_bytes_preserved=True,source_unchanged=True,lineage_parent_unchanged=True,
       byte_exact_restore=True,decision=decision,staged_generation='1',restored_generation='2',server_enforced_quality_gate=False)
  journal('complete',generation=generation,active_sha256=sha(regular(active)))
 except BaseException as e:
  out['failure']={'type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc()};journal('failure',type=type(e).__name__,message=str(e))
 finally:
  if patched is not None and restored is None and not restore_attempted and server is not None:
   try:
    restore_attempted=True
    inv=call('weight_artifact_restore',{'artifact_id':patched['artifact_id']},'FAILURE_NATIVE_RESTORE.json')
    path=__import__('pathlib').Path(inv['artifact_path']);path.resolve().relative_to(STATE.resolve());assert regular(path)==child
    out['failure_native_inverse_confirmed']=True
   except BaseException as e:out['failure_native_inverse_error']=str(e)
  if regular(active)!=child:
   try:
    assert sha(regular(active))==sha(expected);cas_replace(active,sha(expected),child,'emergency_host_restore');out['emergency_host_restore']=True;generation='2'
   except BaseException as e:out['emergency_host_restore_error']=str(e)
  if server is not None:out['server_cleanup']=server.close()
  os.close(fd);os.close(lock)
  out.update(final_generation=generation,final_active_sha256=sha(regular(active)),config_sha256_after=sha(regular(CONFIG)),
             cpu_ns=time.process_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall)
  save('RESULT.json',out)
 print(json.dumps(out,sort_keys=True))
 if not out['passed']:raise SystemExit(1)
if __name__=='__main__':
 def interrupted(signum,frame):raise InterruptedError('own frozen event signal '+str(signum))
 signal.signal(signal.SIGTERM,interrupted);main()
