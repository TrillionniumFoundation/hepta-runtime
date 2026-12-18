"""Actual MCP owner routing on frozen complete checkpoint bytes; no policy execution."""
from pathlib import Path
import ast,copy,hashlib,json,os,sys,threading,time,traceback
from mcp_fixture_client import Mcp

BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1')
ROUTE=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1')
OLD=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-mcp-hia-agent-chain-20261217-v2')
PROVIDER=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-fit53-t6-provider-20261217-v1')
OUT=ROUTE/'qualification-v1'
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def write(p,v):
 b=v if isinstance(v,bytes) else canonical(v)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def pin(p,expected):
 assert not p.is_symlink() and p.stat().st_nlink==1
 b=p.read_bytes();assert sha(b)==expected,(str(p),'pin mismatch');return b
def key(label):return sha(('hepta.wsp2a7.native-mcp-hia-route-v1:'+label).encode())
def snapshot():
 rows={}
 for label in ['weight-artifacts-v1','weight-cohort-journal-v1']:
  p=OUT/'state'/label
  if p.exists():
   for f in sorted(p.rglob('*')):
    assert not f.is_symlink()
    rows[str(f.relative_to(OUT/'state'))]=sha(f.read_bytes()) if f.is_file() else 'directory'
 return rows

def main():
 os.umask(0o077);OUT.mkdir(mode=0o700,exist_ok=False);start=time.monotonic()
 frozen=json.loads((ROUTE/'EXECUTION_FROZEN.json').read_bytes())
 protocol=json.loads(pin(ROUTE/'ROUTE_PROTOCOL_FROZEN.json',frozen['protocol_sha256']))
 for name,digest in frozen['driver_sources'].items():pin(ROUTE/name,digest)
 manifest=json.loads(pin(ROUTE/'SOURCE_MANIFEST_FROZEN.json',protocol['source_manifest_sha256']))
 for row in manifest['all_source_files']:
  b=pin(ROUTE/'runtime'/row['path'],row['sha256']);assert len(b)==row['bytes']
 binary=Path(frozen['binary_path']);pin(binary,frozen['binary_sha256'])
 parent=pin(PROVIDER/'inputs/parent_f32.safetensors',protocol['baseline_sha256'])
 child=pin(OLD/'output/CANDIDATE_FROZEN.safetensors',protocol['candidate_sha256'])
 assert len(parent)==len(child)==17592
 write(OUT/'parent_f32.safetensors',parent);write(OUT/'candidate_expected.safetensors',child)
 profile_path=BASE/'kernels/f32_patch_batch.profile.json';kernel_path=BASE/'kernels/f32_patch_batch.so'
 profile=pin(profile_path,protocol['profile_sha256']);kernel=pin(kernel_path,protocol['kernel_sha256'])
 changed=json.loads(profile);changed['compiler_closure_sha256']=key('unqualified-identity-conflict-fixture')
 altered=canonical(changed);write(OUT/'counterfactual-profile.json',altered)
 broken=bytearray(kernel);broken[-1]^=1;write(OUT/'corrupt-kernel.so',bytes(broken))
 install={'profile_path':str(profile_path),'profile_sha256':protocol['profile_sha256'],'kernel_path':str(kernel_path)}
 baseconfig={'state_dir':str(OUT/'state'),'controller_workspace_roots':[str(OUT)],'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(OUT/'unused'),'allow_execute':False,'allow_write':False}}}
 configs={}
 variants={'hia':install,'rust':None,'bad-pin':dict(install,profile_sha256='0'*64),'changed-identity':dict(install,profile_path=str(OUT/'counterfactual-profile.json'),profile_sha256=sha(altered)),'bad-kernel':dict(install,kernel_path=str(OUT/'corrupt-kernel.so'))}
 for name,installation in variants.items():
  config=copy.deepcopy(baseconfig)
  if installation is not None:config['weight_cohort_hia']=installation
  p=OUT/('config-'+name+'.json');write(p,config);configs[name]=p
 request_raw=pin(OLD/'output/PATCH_REQUEST.json',frozen['patch_request_sha256'])
 request=json.loads(request_raw)['params'];request['path']=str(OUT/'parent_f32.safetensors');request['request_id']=key('hia-patch')
 assert request['expected_sha256']==sha(parent) and request['maximum_update_l2_norm']==.25
 assert sum(len(x['edits']) for x in request['members'])==98
 write(OUT/'HIA_PATCH_REQUEST.private.json',request)
 calls=[];sessions=[];refusals=[];receipts=[];client=None;reader=None
 old_schemas=json.loads(pin(OLD/'ACTUAL_TOOL_SCHEMAS.json',frozen['old_schemas_sha256']))
 required=['weight_cohort_patch','weight_cohort_restore','rea_inspect_model','rea_read_model']
 def open_session(name):
  nonlocal client,reader
  assert client is None and reader is None
  pin(binary,frozen['binary_sha256']);before=set(threading.enumerate())
  client=Mcp(binary,configs[name],OUT/(str(len(sessions)+1)+'-'+name+'.stderr'))
  created=set(threading.enumerate())-before;assert len(created)==1;reader=created.pop()
  sessions.append({'number':len(sessions)+1,'configuration':name,'pid':client.p.pid,'config_sha256':sha(configs[name].read_bytes()),'binary_sha256':frozen['binary_sha256'],'closed':False})
  catalog=client.request('tools/list',{});assert catalog.get('nextCursor') is None
  chosen={t['name']:t for t in catalog['tools'] if t['name'] in required};assert set(chosen)==set(required)
  for name in required:assert chosen[name]['inputSchema']==old_schemas[name]['inputSchema']
  assert chosen['weight_cohort_patch']['inputSchema']['additionalProperties'] is False
  if len(sessions)==1:write(OUT/'ACTUAL_TOOL_SCHEMAS.json',chosen)
 def close_session():
  nonlocal client,reader
  if client is None:return
  c,t=client,reader;c.close();t.join(timeout=3);assert c.p.poll() is not None and not t.is_alive()
  pin(binary,frozen['binary_sha256']);sessions[-1].update(closed=True,reader_joined=True,exit_code=c.p.returncode)
  for s in (c.p.stdin,c.p.stdout):s.close()
  client,reader=None,None
 def call(name,params,refusal=None):
  assert client is not None and len(calls)<protocol['maximum_mcp_tool_calls']
  before=snapshot() if refusal is not None else None;seq=client.sequence+1
  wire=json.dumps({'jsonrpc':'2.0','id':seq,'method':'tools/call','params':{'name':name,'arguments':params}},separators=(',',':'),allow_nan=False)+'\n'
  try:result=client.request('tools/call',{'name':name,'arguments':params})
  except RuntimeError as error:
   parsed=ast.literal_eval(str(error));assert refusal is not None and type(parsed) is dict and parsed.get('code')==-32602
   result={'isError':True,'jsonrpc_invalid_params':parsed}
  assert client.sequence==seq
  calls.append({'tool':name,'params':copy.deepcopy(params),'result':result,'session':len(sessions),'call_id':seq,'pid':client.p.pid,'wire':wire,'wire_sha256':sha(wire.encode()),'result_sha256':sha(canonical(result)),'binary_sha256':frozen['binary_sha256'],'matching_response_id_verified_by_original_client':True})
  if refusal is not None:
   assert result.get('isError') is True and refusal in json.dumps(result),(name,refusal,result)
   after=snapshot();assert before==after
   refusals.append({'tool':name,'configuration':sessions[-1]['configuration'],'expected_error_fragment':refusal,'artifact_and_journal_unchanged':True,'snapshot_sha256':sha(canonical(after))});return result
  assert not result.get('isError'),result
  parsed=json.loads(result['content'][0]['text'])
  if name.startswith('weight_cohort_'):receipts.append(parsed)
  return parsed
 def check_artifact(receipt,expected,hia):
  assert receipt['source_modified'] is False and receipt['incumbent_pointer_modified'] is False and receipt['production_eligible'] is False
  assert receipt['sha256']==sha(expected) and Path(receipt['artifact_path']).read_bytes()==expected
  manifest=json.loads(Path(receipt['manifest_path']).read_bytes())
  if hia:
   assert receipt['hia_patch']['identity']['profile_sha256']==protocol['profile_sha256']
   assert receipt['hia_patch']['identity']['kernel_sha256']==protocol['kernel_sha256']
   assert manifest['hia_patch']==receipt['hia_patch']
  else:assert receipt['hia_patch'] is None and 'hia_patch' not in manifest
  return receipt['artifact_id']
 def native_read(receipt,expected):
  inspected=call('rea_inspect_model',{'path':receipt['artifact_path'],'collection':'tensors','limit':4,'hash':'full'})
  source=inspected['source'];assert source['full_sha256']==sha(expected) and inspected['tensor_count']==4
  read=call('rea_read_model',{'path':receipt['artifact_path'],'expected_version':source['observed_version'],'expected_header_sha256':source['header_sha256'],'expected_full_sha256':sha(expected),'offset':0,'length':len(expected)})
  assert bytes.fromhex(read['result']['bytes_hex'])==expected and read['result']['sha256']==sha(expected)
 try:
  open_session('hia');patched=call('weight_cohort_patch',request);hid=check_artifact(patched,child,True);native_read(patched,child)
  repeated=call('weight_cohort_patch',request);assert repeated['artifact_id']==hid and repeated['reused'] is True
  restore={'request_id':key('hia-restore'),'artifact_id':hid};restored=call('weight_cohort_restore',restore);hrid=check_artifact(restored,parent,True);native_read(restored,parent)
  repeated=call('weight_cohort_restore',restore);assert repeated['artifact_id']==hrid and repeated['reused'] is True
  call('weight_cohort_patch',dict(request,kernel_path=str(kernel_path)),'unknown field')
  call('weight_cohort_patch',dict(request,backend='rust'),'unknown field');close_session()
  open_session('rust');call('weight_cohort_patch',request,'cohort immutable record conflicts');call('weight_cohort_restore',restore,'restore requires the original HIA')
  rust_request=dict(request,request_id=key('rust-patch'));rust=call('weight_cohort_patch',rust_request);rid=check_artifact(rust,child,False);assert rid!=hid;close_session()
  open_session('bad-pin');call('weight_cohort_patch',request,'HIA profile SHA256 mismatch');call('weight_cohort_restore',restore,'HIA profile SHA256 mismatch');close_session()
  open_session('changed-identity');call('weight_cohort_patch',request,'cohort immutable record conflicts');call('weight_cohort_restore',restore,'restore requires the original HIA');close_session()
  open_session('bad-kernel');call('weight_cohort_patch',request,'HIA native artifact SHA256 mismatch');close_session()
  rust_restore={'request_id':key('rust-restore'),'artifact_id':rid}
  open_session('hia');rr=call('weight_cohort_restore',rust_restore);rrid=check_artifact(rr,parent,False);close_session()
  open_session('rust');again=call('weight_cohort_restore',rust_restore);assert again['artifact_id']==rrid and again['reused'] is True;check_artifact(again,parent,False);close_session()
  assert len({r['artifact_id'] for r in receipts})==protocol['maximum_published_artifacts']==4
  assert len(calls)==20 and len(refusals)==9 and all(s['closed'] and s['reader_joined'] for s in sessions)
  assert (OUT/'parent_f32.safetensors').read_bytes()==parent
  pin(profile_path,protocol['profile_sha256']);pin(kernel_path,protocol['kernel_sha256']);pin(PROVIDER/'inputs/parent_f32.safetensors',protocol['baseline_sha256'])
  assert not any(n=='numpy' or n=='torch' or n.startswith('weight_runtime') for n in sys.modules)
  result={'passed':True,'software_route_qualified':True,'mcp_tool_calls':len(calls),'sessions':len(sessions),'negative_refusals':len(refusals),'complete_model_bytes':17592,'complete_model_words':4324,'edited_words':98,'published_artifacts':4,'expected_kernel_invocations_from_executed_paths':5,'native_readback_calls':4,'new_actor_calls':0,'new_quality_episodes':0,'new_planner_calls':0,'new_gate_calls':0,'new_statistical_slots':0,'new_entropy_calls':0,'exact_hia_and_rust_restoration':True,'same_id_backend_or_identity_reinterpretation_refused':True,'legacy_rust_manifest_preserved':True,'original_source_and_installs_unchanged':True,'production_installed':False,'model_admission':False,'full_release_gates':False,'source_manifest_sha256':protocol['source_manifest_sha256'],'binary_sha256':frozen['binary_sha256'],'wall_seconds':time.monotonic()-start}
 except BaseException as error:
  result={'passed':False,'error':type(error).__name__+':'+str(error),'traceback':traceback.format_exc(),'mcp_tool_calls':len(calls),'negative_refusals':len(refusals),'new_actor_calls':0,'new_quality_episodes':0,'new_gate_calls':0,'production_installed':False,'wall_seconds':time.monotonic()-start}
 finally:
  close_session();write(OUT/'MCP_CALLS.private.json',calls);write(OUT/'MCP_SESSIONS.json',sessions);write(OUT/'REFUSALS.json',refusals);write(OUT/'OWNER_RECEIPTS.json',receipts);write(OUT/'FINAL_STORE_SNAPSHOT.json',snapshot())
 write(OUT/'RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return 0 if result['passed'] else 3
if __name__=='__main__':raise SystemExit(main())
