"""Frozen complete-checkpoint transport only: R -> candidate03 -> R."""
from pathlib import Path
import copy,hashlib,json,os,sys,threading,time,traceback
from mcp_fixture_client import Mcp
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-fit53-latest-transport-20261217-v1')
NATIVE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1')
INSTALL=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1/kernels')
OUT=ROOT/'output-v1'
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda v:(json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+chr(10)).encode()
def write(name,v):
 p=OUT/name;b=v if isinstance(v,bytes) else canon(v)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def pin(path,digest):
 assert not path.is_symlink() and path.stat().st_nlink==1
 data=path.read_bytes();assert sha(data)==digest,(str(path),'pin');return data
def main():
 os.umask(0o077);OUT.mkdir(mode=0o700);beg=time.monotonic()
 calls=[];receipts=[];sessions=[];client=None;reader=None;result={'passed':False}
 try:
  protocol=json.loads((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
  for name,digest in protocol['input_and_source_pins'].items():pin(ROOT/name,digest)
  binary=Path(protocol['binary_path']);pin(binary,protocol['binary_sha256'])
  source_manifest=json.loads(pin(NATIVE/'SOURCE_MANIFEST_FROZEN.json',protocol['runtime_source_manifest_sha256']))
  for row in source_manifest['all_source_files']:
   data=pin(NATIVE/'runtime'/row['path'],row['sha256']);assert len(data)==row['bytes']
  parent=pin(ROOT/'inputs/robust_f32.safetensors',protocol['parent_sha256'])
  child=pin(ROOT/'inputs/candidate_f32.safetensors',protocol['candidate_sha256'])
  profile=INSTALL/'f32_patch_batch.profile.json';kernel=INSTALL/'f32_patch_batch.so'
  pin(profile,protocol['profile_sha256']);pin(kernel,protocol['kernel_sha256'])
  config={'state_dir':str(OUT/'state'),'controller_workspace_roots':[str(ROOT)],'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(OUT/'unused'),'allow_execute':False,'allow_write':False}},'weight_cohort_hia':{'profile_path':str(profile),'profile_sha256':protocol['profile_sha256'],'kernel_path':str(kernel)}}
  write('CONFIG.private.json',config)
  before=set(threading.enumerate());client=Mcp(binary,OUT/'CONFIG.private.json',OUT/'MCP.stderr')
  created=set(threading.enumerate())-before;assert len(created)==1;reader=created.pop()
  sessions.append({'pid':client.p.pid,'binary_sha256':protocol['binary_sha256'],'closed':False})
  catalog=client.request('tools/list',{});schemas={r['name']:r for r in catalog['tools'] if r['name'] in ['weight_cohort_patch','weight_cohort_restore','rea_inspect_model','rea_read_model']};assert len(schemas)==4
  assert all(x['inputSchema'].get('additionalProperties') is False for x in schemas.values());write('ACTUAL_SCHEMAS.json',schemas)
  def call(name,args):
   assert len(calls)<6
   seq=client.sequence+1;wire=json.dumps({'jsonrpc':'2.0','id':seq,'method':'tools/call','params':{'name':name,'arguments':args}},separators=(',',':'),allow_nan=False)+chr(10)
   answer=client.request('tools/call',{'name':name,'arguments':args})
   row={'name':name,'params':copy.deepcopy(args),'result':answer,'call_id':seq,'wire':wire,'wire_sha256':sha(wire.encode()),'result_sha256':sha(canon(answer)),'binary_sha256':protocol['binary_sha256'],'pid':client.p.pid,'response_id_checked_by_original_client':True}
   calls.append(row);write('CALL_'+str(len(calls))+'.private.json',row)
   assert client.sequence==seq and not answer.get('isError'),answer
   parsed=json.loads(answer['content'][0]['text'])
   if name.startswith('weight_cohort_'):receipts.append(parsed)
   return parsed
  def verify(receipt,expected):
   assert receipt['sha256']==sha(expected) and Path(receipt['artifact_path']).read_bytes()==expected
   assert receipt['source_modified'] is False and receipt['incumbent_pointer_modified'] is False and receipt['production_eligible'] is False
   assert receipt['hia_patch']['identity']['profile_sha256']==protocol['profile_sha256']
   assert receipt['hia_patch']['identity']['kernel_sha256']==protocol['kernel_sha256']
   manifest=json.loads(Path(receipt['manifest_path']).read_bytes());assert manifest['hia_patch']==receipt['hia_patch']
   inspected=call('rea_inspect_model',{'path':receipt['artifact_path'],'collection':'tensors','limit':4,'hash':'full'})
   assert inspected['tensor_count']==4 and inspected['source']['full_sha256']==sha(expected)
   s=inspected['source'];read=call('rea_read_model',{'path':receipt['artifact_path'],'expected_version':s['observed_version'],'expected_header_sha256':s['header_sha256'],'expected_full_sha256':sha(expected),'offset':0,'length':len(expected)})
   assert bytes.fromhex(read['result']['bytes_hex'])==expected and read['result']['sha256']==sha(expected)
  request=json.loads((ROOT/'PATCH_REQUEST.private.json').read_bytes())
  assert request['identity']==protocol['scientific_identity'] and request['maximum_update_l2_norm']==.02
  patched=call('weight_cohort_patch',request);verify(patched,child)
  restored=call('weight_cohort_restore',{'request_id':sha(canon({'restore':request['request_id'],'candidate':protocol['candidate_sha256']})),'artifact_id':patched['artifact_id']});verify(restored,parent)
  assert len(calls)==6 and len({r['artifact_id'] for r in receipts})==2
  pin(ROOT/'inputs/robust_f32.safetensors',protocol['parent_sha256']);pin(ROOT/'inputs/candidate_f32.safetensors',protocol['candidate_sha256'])
  pin(binary,protocol['binary_sha256']);pin(profile,protocol['profile_sha256']);pin(kernel,protocol['kernel_sha256'])
  assert not any(k=='numpy' or k=='torch' or k.startswith('weight_runtime') for k in sys.modules)
  result={'passed':True,'software_transport_qualified':True,'mcp_tool_calls':6,'complete_tensors':4,'complete_words':4324,'complete_bytes':17592,'edited_words':147,'mathematical_radius':'1/50','exact_squared_update_norm':protocol['exact_squared_update_norm'],'candidate_sha256':sha(child),'restored_parent_sha256':sha(parent),'scientific_identity':protocol['scientific_identity'],'old_ridge_response_reused':False,'native_kernel_calls_inferred_from_paths':2,'new_actor_calls':0,'new_worlds':0,'new_quality_episodes':0,'new_planner_calls':0,'new_gate_calls':0,'new_statistical_slots':0,'original_source_unchanged':True,'production_installed':False,'model_admission':False}
 except BaseException as error:
  result={'passed':False,'error':repr(error),'traceback':traceback.format_exc(),'mcp_tool_calls':len(calls),'new_actor_calls':0,'new_quality_episodes':0,'model_admission':False}
 finally:
  if client is not None:
   try:
    client.close()
    if reader is not None:reader.join(timeout=3)
    assert client.p.poll() is not None and reader is not None and not reader.is_alive()
    sessions[-1].update(closed=True,reader_joined=True,exit_code=client.p.returncode)
   except BaseException as error:
    result.update(passed=False,close_error=repr(error),close_traceback=traceback.format_exc())
  result['wall_seconds']=time.monotonic()-beg
  write('MCP_CALLS.private.json',calls);write('OWNER_RECEIPTS.json',receipts);write('MCP_SESSIONS.json',sessions);write('RESULT.json',result)
 print(json.dumps(result,sort_keys=True),flush=True);return 0 if result['passed'] else 3
if __name__=='__main__':raise SystemExit(main())
