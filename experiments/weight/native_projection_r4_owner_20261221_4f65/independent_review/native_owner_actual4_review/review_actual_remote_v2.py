"""Independent saved-byte posterior. No author imports, native, model or norm calls."""
import hashlib,json,os,stat,struct,sys,time,traceback
from pathlib import Path
BASE=Path('/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1')
F=BASE/'frozen'; E=BASE/'execution_v1'; W=E/'worker'; OUT=BASE/'independent_posterior_v2'
KEY='wsp4f65-independent-e6-owner-posterior-20261221-v2'
PS='e1c52821ac3b34e58d77057ccecda09379746d14bb660493fbf44a18db1d5d3f'
MS='a2862f872d8ea0f9f8bd8341988348809a9de2ee2aa77697cfca4201788c36be'
seen={};checks={};start=time.monotonic();cpu=time.process_time()
def sha(x):return hashlib.sha256(x).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def eq(a,b):assert canon(a)==canon(b)
def read(p):
 p=Path(p);a=p.lstat();assert stat.S_ISREG(a.st_mode) and not p.is_symlink();b=p.read_bytes();z=p.stat()
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns)
 pin={'bytes':len(b),'sha256':sha(b)}
 if str(p) in seen:assert seen[str(p)]==pin
 seen[str(p)]=pin;return b
def obj(p):return json.loads(read(p))
def save(n,v):
 with (OUT/n).open('xb') as f:f.write(canon(v)+b'\n');f.flush();os.fsync(f.fileno())
def pin(p,x):
 b=read(p);assert len(b)==x['bytes'] and sha(b)==x['sha256'];return b
def main():
 protocol=read(F/'PROTOCOL_FROZEN.json');assert sha(protocol)==PS;p=json.loads(protocol)
 m=read(BASE/'ACTUAL_EXECUTION_EVIDENCE_MANIFEST.json');assert sha(m)==MS;m=json.loads(m)
 assert m['file_count']==len(m['files'])==90
 for x in m['files']:pin(BASE/x['path'],x)
 assert len(p['files'])==84
 for x in p['files']:pin(F/x['path'],x)
 checks.update(frozen_files=84,archived_originals=90)
 parent=obj(E/'LAUNCH_RESULT.json');r=obj(W/'RESULT.json');claim=obj(E/'ONCE_CLAIM.json')
 assert sha(read(W/'RESULT.json'))=='8d4763a61aa0217f300f72ec12404d77c3df464a2b3a30148e51dc44c682851a'
 assert sha(read(E/'LAUNCH_RESULT.json'))=='e44a5a8961a839ef64488f720f3af8fdece9e9126eb90010f6eb8adebb420cd2'
 for z in [parent,r,claim]:assert z['execution_key']==p['execution_key'] and z['protocol_sha256']==PS
 for k in ['passed','reaped']:assert parent[k] is True
 for k in ['timed_out','group_remaining_at_exit','adopted_children_unreaped']:assert parent[k] is False
 for k in ['parent_error','parse_error']:assert parent[k] is None
 assert parent['adopted_children']==[] and parent['adopted_CPU_not_in_worker_wait4']==0
 assert type(parent['child_exit_code']) is int and parent['child_exit_code']==0
 assert parent['forks']==1 and parent['retry_count']==0 and parent['work_accounting']=='complete'
 assert r['passed'] is True and r['error'] is None and r['MCP_close_error'] is None and r['retry_count']==0
 eq(r['scope'],p['scope']);eq(r['counts'],p['counter_caps'])
 for k,v in p['expected_transaction_scalars'].items():eq(r['transaction'][k],v)
 eq(parent['worker_result'],seen[str(W/'RESULT.json')]);assert parent['worker_status']==r['status']
 assert claim['retry_forbidden'] is True
 shared=read(F/'inputs/SHARED_PARAMETERS.f64le');q32=read(F/'inputs/E6_Q147.f32le');q64=read(F/'inputs/E6_Q147.f64le')
 heads=[read(F/'actual_inputs/R3_HEAD196.f64le'),read(F/'actual_inputs/E6_HEAD196.f64le')]
 ref=read(F/'actual_inputs/ORIGINAL_R196.f64le')
 assert len(shared)==5488 and heads[0]==shared[:1176]+shared[3528:3920]
 assert ref==shared[3920:5488] and ref[1176:]!=shared[3528:3920]
 assert heads[1]==q64+shared[3528:3920] and heads[0][1176:]==heads[1][1176:]
 native=[]
 for c in p['cases']:
  name=c['id'];expected=pin(F/c['expected']['path'],c['expected']);raw=read(W/(name+'.output.bin'))
  for part,spec in [('wire',c['wire']),('header',c['header']),('output',None)]:
   before=read(W/(name+'.'+part+'.before.bin'));after=read(W/(name+'.'+part+'.after.bin'))
   for a in [before,after]:assert a[:32]==b'\xd3'*32 and a[-32:]==b'\x7b'*32
   if spec:assert before==after and before[32:-32]==pin(F/spec['path'],spec)
   else:
    assert after[32:-32]==raw
    sentinel=b'\xa5'*c['output_bytes'] if c['sentinel']=='a5' else bytes((37*i+165)&255 for i in range(c['output_bytes']))
    assert before[32:-32]==sentinel
  ret=obj(W/(name+'.native_return.json'));acc=obj(W/(name+'.accepted.json'))
  assert ret['status']==0 and ret['output_sha256']==sha(raw)
  for k in ['input_unchanged','canaries_unchanged','controls_equal']:assert ret[k] is True
  env=[bytes.fromhex(x) for x in ret['fenv_hex']];assert len(env)==3 and all(len(x)==32 for x in env)
  assert all((x[:2],x[28:32])==(env[0][:2],env[0][28:32]) for x in env)
  assert acc['passed'] is True and acc['output_contract_pass'] is True
  for k,v in ret.items():eq(acc[k],v)
  if c['kernel']=='box':
   steps=struct.unpack_from('<Q',raw,232)[0];assert steps==14112
   normalized=raw[:232]+b'\0'*8+raw[240:];assert normalized==expected
   stored=b''.join(struct.pack('<I',struct.unpack_from('<Q',raw,3008+96*i+40)[0]) for i in range(147))
   assert stored==q32
   lifted=b''.join(struct.pack('<d',struct.unpack_from('<f',stored,4*i)[0]) for i in range(147));assert lifted==q64
  else:
   assert raw==expected and struct.unpack_from('<Q',raw,16)[0]==196 and struct.unpack_from('<Q',raw,40)[0]==1
   wire=pin(F/c['wire']['path'],c['wire']);rows=b''.join(struct.pack('<Q',i)+ref[8*i:8*i+8]+heads[1][8*i:8*i+8]+b'\0'*8 for i in range(196))
   commits=[p['problem_sha256'],sha(shared),sha(ref),p['e6_gzip_sha256'],sha(heads[1]),sha(rows)]
   assert wire[64:256]==b''.join(bytes.fromhex(x) for x in commits) and wire[256:]==rows
  native.append({'case':name,'output_sha256':sha(raw),'all_FENV_bytes_equal':env[0]==env[1]==env[2]})
 checks.update(native_saved_outputs=2,complete_guarded_buffers=12,F32_lift_words=147,new_norms=0,native=native)
 gzip=[read(F/'inputs/R3_MODEL.json.gz'),read(F/'inputs/E6_MODEL.json.gz')]
 owner=sha(canon({'schema':'hepta.weight.gzip-f64-owner.v1','state':p['state_dir'],'implementation':p['core8_sha256'],'kernel':p['patch_kernel_identity']}))
 ids=[r['transaction']['candidate_artifact_id'],r['transaction']['restored_artifact_id']]
 forward={'request_id':p['patch_request_id'],'source_path':p['frozen_root']+'/inputs/R3_MODEL.json.gz','target_path':p['frozen_root']+'/inputs/E6_MODEL.json.gz','expected_source_sha256':sha(gzip[0]),'expected_target_sha256':sha(gzip[1]),'expected_source_head_sha256':sha(heads[0]),'expected_target_head_sha256':sha(heads[1]),'problem_sha256':p['problem_sha256'],'protocol_sha256':PS,'squared_q_step':p['transport_squared_budget']}
 inverse=dict(forward);inverse.update(request_id=p['restore_request_id'],source_path=p['state_dir']+'/weight-artifacts-v1/'+ids[0]+'/model.json.gz',target_path=forward['source_path'],expected_source_sha256=sha(gzip[1]),expected_target_sha256=sha(gzip[0]),expected_source_head_sha256=sha(heads[1]),expected_target_head_sha256=sha(heads[0]))
 eq(obj(W/'ACTUAL_PATCH_REQUEST.json'),forward);eq(obj(W/'ACTUAL_INVERSE_PATCH_REQUEST.json'),inverse)
 route={'adapter_source_sha256':p['adapter_source_sha256'],'research_MCP_route_installed':True,'original_primitive_profile_owner_MCP_route_installed':False,'original_profile_is_qualification_snapshot':True,'fixed_operator_installation':True,'kernel':p['patch_kernel_identity'],'production_eligible':False,'new_model_quality_evaluation':False}
 def unwrap(i):
  response=obj(W/f'MCP_RESPONSE_{i:02}.json');assert response['isError'] is False
  assert len(response['content'])==1 and response['content'][0]['type']=='text';v=json.loads(response['content'][0]['text'])
  assert set(v)=={'schema','route','result'} and v['schema']=='hepta.weight.gzip-f64-mcp-response.research.v1';eq(v['route'],route);return v['result']
 owner_results=[]
 for direction,request in enumerate([forward,inverse]):
  s,t=direction,1-direction;aid=ids[direction];parent_id=ids[0] if direction else None
  operation={'request':request,'parent_artifact_id':parent_id,'generation':direction,'direction':direction,'original_r3_sha256':p['r3_gzip_sha256']}
  binding={'schema':'hepta.weight.gzip-f64-request.v1','operation':operation,'roots':p['controller_workspace_roots'] if not direction else [p['state_dir']+'/weight-artifacts-v1'],'state':p['state_dir'],'owner':owner,'implementation':p['core8_sha256'],'kernel':p['patch_kernel_identity']}
  digest=sha(canon(binding));words=[struct.unpack('<196Q',h) for h in heads]
  edits=[(i,8*i,words[s][i],words[t][i]) for i in range(147) if words[s][i]!=words[t][i]]
  header=bytearray(384)
  for at,v in [(0,int.from_bytes(b'HQ64PT01','little')),(8,1),(16,len(edits)),(24,32),(32,8),(40,1568),(48,0),(56,147),(256,direction),(264,direction+1),(272,direction),(280,1)]:struct.pack_into('<Q',header,at,v)
  for at,v in [(64,owner),(96,sha(gzip[s])),(128,sha(gzip[t])),(160,sha(heads[s])),(192,sha(heads[t])),(224,p['problem_sha256']),(288,digest),(320,PS),(352,p['r3_gzip_sha256'])]:header[at:at+32]=bytes.fromhex(v)
  wire=bytes(header)+b''.join(struct.pack('<4Q',*e) for e in edits)
  actualwire=read(W/('ACTUAL_OWNER_INVERSE_REQUEST.bin' if direction else 'ACTUAL_OWNER_PATCH_REQUEST.bin'));assert actualwire==wire
  if not direction:assert read(W/'PLANNED_OWNER_PATCH_REQUEST.bin')==wire;eq(obj(W/'OWNER_REQUEST_BINDING.json'),binding)
  d=E/'state/weight-artifacts-v1'/aid;assert sorted(x.name for x in d.iterdir())==['manifest.json','model.json.gz']
  assert read(d/'model.json.gz')==gzip[t];manifest_raw=read(d/'manifest.json');m=json.loads(manifest_raw)
  noid=dict(m);assert noid.pop('artifact_id')==aid;assert 'wg64_'+sha(canon(noid))==aid
  receipt={'status':0,'snapshot_sha256':sha(heads[s]),'request_sha256':sha(wire),'expected_header_sha256':sha(header),'output_sha256':sha(heads[t]),'input_unchanged':True,'canaries_unchanged':True,'rejected_output_unchanged':None,'passed':True,'actual_patch_calls':1}
  nr={'schema':'hepta.weight.gzip-f64-native-return.v1','request_digest':digest,'output_hex':heads[t].hex(),'receipt':receipt}
  step={'sum_grid_squared_hex':p['cached_source_step_grid_hex'],'grid_squared_denominator_power_of_two':2148,'checked_parameters':147,'budget':p['transport_squared_budget'],'within_budget':True,'original_parent_radius4_recomputed':False}
  nonq=m['non_q_raw_commitment_sha256'];assert len(bytes.fromhex(nonq))==32
  expected={'schema':'hepta.weight.native-gzip-f64.v1','artifact_id':aid,'operation':operation,'owner_sha256':owner,'implementation_sha256':p['core8_sha256'],'kernel':p['patch_kernel_identity'],'request_digest':digest,'source_bytes':len(gzip[s]),'target_bytes':len(gzip[t]),'non_q_raw_commitment_sha256':nonq,'source_gzip_hex':gzip[s].hex(),'complete_head_hex':heads[t].hex(),'step':step,'native':nr};eq(m,expected)
  absolute=p['state_dir']+'/weight-artifacts-v1/'+aid
  subject={'schema':'hepta.weight.gzip-f64-evaluation-subject.v1','artifact_id':aid,'artifact_path':absolute+'/model.json.gz','manifest_path':absolute+'/manifest.json','source_sha256':sha(gzip[s]),'target_sha256':sha(gzip[t]),'head196_sha256':sha(heads[t]),'byte_length':len(gzip[t]),'generation':1+direction,'restoration_of':parent_id,'original_r3_sha256':p['r3_gzip_sha256'],'kernel':p['patch_kernel_identity'],'owner_sha256':owner,'all_non_q_raw_values_unchanged':True,'complete_head_verified':True,'source_modified':False,'incumbent_pointer_modified':False,'production_eligible':False,'behavior_evaluated_by_owner':False}
  eq(unwrap(4+2*direction),subject)
  eq(unwrap(3+2*direction),{'subject':subject,'reused':False,'actual_native_patch_calls_this_invocation':1,'retained_native_patch_calls':1,'journal_path':p['state_dir']+'/weight-cohort-journal-v1/'+request['request_id'],'production_eligible':False})
  journal={'request.json':binding,'source.snapshot.json':{'gzip_hex':gzip[s].hex(),'sha256':sha(gzip[s])},'target.snapshot.json':{'gzip_hex':gzip[t].hex(),'sha256':sha(gzip[t])},'native.intent.json':{'schema':'hepta.weight.gzip-f64-native-intent.v1','request_digest':digest,'source_head_sha256':sha(heads[s]),'request_sha256':sha(wire),'expected_header_sha256':sha(header),'expected_complete_output_sha256':sha(heads[t]),'kernel':p['patch_kernel_identity']},'native.returned.json':nr,'publication.intent.json':{'request_digest':digest,'artifact_id':aid,'manifest_sha256':sha(manifest_raw),'target_sha256':sha(gzip[t])},'outcome.json':{'schema':'hepta.weight.gzip-f64-outcome.v1','request_digest':digest,'artifact_id':aid,'target_sha256':sha(gzip[t]),'original_gzip_bytes_preserved':True,'retained_native_patch_calls':1}}
  jdir=E/'state/weight-cohort-journal-v1'/request['request_id'];assert {x.name for x in jdir.iterdir()}==set(journal)
  for name,value in journal.items():eq(obj(jdir/name),value)
  saved=obj(W/('RESTORED_COMPLETE.json' if direction else 'CANDIDATE_COMPLETE.json'))
  for k,v in {'artifact_id':aid,'subject':subject,'manifest_sha256':sha(manifest_raw),'whole_gzip_sha256':sha(gzip[t]),'head196_sha256':sha(heads[t]),'native_request_sha256':sha(wire),'native_header_sha256':sha(header),'request_digest':digest,'request_records':len(edits),'non_q_raw_commitment_sha256':nonq}.items():eq(saved[k],v)
  owner_results.append({'artifact_id':aid,'request_digest':digest,'wire_sha256':sha(wire),'records':len(edits),'whole_gzip_sha256':sha(gzip[t]),'non_q_commitment':nonq})
 assert owner_results[0]['non_q_commitment']==owner_results[1]['non_q_commitment']
 checks.update(owner_artifacts=owner_results,independent_owner_wire_reconstructions=2,full_subjects=2,journal_records=14)
 expected_requests={3:{'name':'weight_gzip_f64_patch','arguments':forward},4:{'name':'weight_gzip_f64_subject','arguments':{'artifact_id':ids[0]}},5:{'name':'weight_gzip_f64_restore','arguments':{'artifact_id':ids[0],'request_id':p['restore_request_id']}},6:{'name':'weight_gzip_f64_subject','arguments':{'artifact_id':ids[1]}}}
 for i in range(1,7):
  req=obj(W/f'MCP_REQUEST_{i:02}.json');assert req['expected_id']==i
  if i>=3:assert req['method']=='tools/call';eq(req['params'],expected_requests[i])
  n=i if i==1 else i+1;wire=obj(W/f'MCP_WIRE_SEND_{n:02}.json')
  eq(wire,{'jsonrpc':'2.0','id':i,'method':req['method'],'params':req['params']})
 eq(obj(W/'MCP_WIRE_SEND_02.json'),{'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
 eq(obj(W/'MCP_EOF_RESULT.json'),{'graceful_exit':True,'process_returncode':0,'reader_joined':True,'signal_fallback_used':False,'stdin_closed':True})
 assert read(W/'MCP.stderr')==b'' and read(E/'worker.stderr')==b''
 events=[json.loads(x) for x in read(W/'ATTEMPTS.jsonl').splitlines()];last={k:0 for k in p['counter_caps']}
 for event in events:
  c=event['counts'];assert set(c)==set(last)
  for k,v in c.items():assert type(v) is int and last[k]<=v<=p['counter_caps'][k]
  last=c
 eq(last,r['counts']);phases=[e['phase'] for e in events]
 for name,n in [('native_intent',2),('native_return',2),('MCP_request_intent',6),('MCP_request_return',6),('MCP_wire_send_intent',7),('MCP_wire_send_return',7),('owner_patch_intent',1),('owner_restore_intent',1),('MCP_EOF_intent',1),('MCP_EOF_return',1)]:assert phases.count(name)==n
 assert phases.index('candidate_entire_gzip_equals_old_e6')<phases.index('owner_restore_intent')<phases.index('restored_entire_gzip_equals_original_R3')<phases.index('MCP_EOF_intent')
 quality=obj(W/'CACHED_QUALITY_REJECTION.json');cached=obj(W/'CACHED_VALUE_BINDING.json');historical=obj(F/'inputs/E6_ORIGINAL_RESULT.json')
 gates=historical['stratified_summary']['full177_retention_vs_each_saved_endpoint']['reference_r3']
 expected_gates={k:gates[k] for k in ['all177_roots_nondecreasing','all177_states_nondecreasing']};assert all(x is False for x in expected_gates.values())
 eq(quality['gate'],expected_gates);eq(cached['cached_full177_reference_r3'],expected_gates)
 assert quality['artifact_id']==ids[0] and quality['complete_candidate_gzip_sha256']==sha(gzip[1])
 assert quality['cached_result_sha256']==sha(read(F/'inputs/E6_ORIGINAL_RESULT.json'))==p['cached_quality_result_sha256']
 assert quality['admitted'] is False and quality['new_quality_forwards']==0 and quality['next_action']=='explicit_original_R3_byte_restore'
 assert quality['not_owner_internal_atomic_NDU_transaction'] is True and quality['original46686_passed'] is True and quality['original49_passed'] is True
 for name,x in cached['input_pins'].items():pin(F/'inputs'/name,x)
 assert cached['model_JSON_decompressions']==0 and cached['new_Actor_or_forward_calls']==cached['new_DP_calls']==cached['new_norms']==0
 eq(cached['executed_protocol'],seen[str(F/'inputs/E6_EXECUTED_PROTOCOL.json')]);assert cached['cached_quality_admitted'] is False
 assert obj(F/'inputs/UPSTREAM_ORIGINAL46686.json')['passed'] is True
 assert obj(F/'inputs/E6_ORIGINAL_TERMINAL.json')['success'] is True
 old_parent=obj(F/'inputs/E6_ORIGINAL_PROCESS_RECEIPT.json');assert old_parent['scientific_completed'] is True and old_parent['success'] is True and old_parent['child_exit_code']==0
 assert historical['scientific_completed'] is True and historical['support_cases']==177 and historical['support_states']==76984
 assert type(historical['completed_cases']) is list and len(historical['completed_cases'])==len(set(historical['completed_cases']))==177
 checks.update(MCP_requests=6,MCP_wire_writes=7,normal_EOF=True,cached_quality_rejection_retained=True,exact_R3_restoration=True,new_quality_calls=0,source_derived_Rust_parses=14,source_derived_Rust_Q_norms=7,source_derived_Rust_square_terms=1029)
 save('VERIFIED_INPUT_PINS.json',seen)
 for path,x in list(seen.items()):pin(Path(path),x)
 return {'review_status':'PASS','execution_key':p['execution_key'],'protocol_sha256':PS,'worker_result_sha256':sha(read(W/'RESULT.json')),'archive_manifest_sha256':MS,'checks':checks,'original_cost':{'parent_after_claim_CPU_seconds':parent['parent_CPU_seconds_after_claim'],'wait4_worker_and_MCP_CPU_seconds':parent['wait4_cpu_seconds'],'adopted_CPU_seconds':parent['adopted_CPU_not_in_worker_wait4'],'parent_plus_reaped_CPU_seconds':parent['parent_CPU_seconds_after_claim']+parent['wait4_cpu_seconds']+parent['adopted_CPU_not_in_worker_wait4'],'parent_wall_seconds':parent['wall_seconds'],'worker_CPU_is_in_wait4':True,'MCP_CPU_is_in_wait4':True,'preclaim_hash_CPU_unmeasured':True},'limits':['Reuses prior exposed fixed177 rejection; zero new model quality evidence.','Existing e6 reused, zero new parameter candidate; R3 restored as identity, not newly admitted.','The unchanged owner enforces literal/non-Q gates; reviewer compares saved complete bytes and does not decompress models.','Source-derived 14 model parses / 7 Q norms / 1029 squares are not newly instrumented.','Outer controller explicit rollback; not owner-internal atomic NDU transaction.','Host binary identity was bound by original frozen execution; reviewer does not rehash the 122MB runtime or load it.'],'reviewer_calls':{'native':0,'MCP':0,'model_JSON_parses':0,'forward':0,'DP':0,'norm_recomputation':0,'solver':0,'training':0,'candidate':0,'author_module_imports':0}}

if __name__=='__main__':
 OUT.mkdir(exist_ok=False)
 save('CLAIM.json',{'review_key':KEY,'protocol_sha256':PS,'source_sha256':sha(Path(__file__).read_bytes()),'read_only_scientific_inputs':True,'native_replay':False,'unix_ns':time.time_ns()})
 failure=None
 try:result=main()
 except BaseException as exc:
  failure=exc;result={'review_status':'FAIL','error':type(exc).__name__+': '+str(exc),'traceback':traceback.format_exc(),'checks_completed':checks,'native_calls':0,'model_calls':0}
 result.update(review_key=KEY,reviewer_CPU_seconds=time.process_time()-cpu,reviewer_wall_seconds=time.monotonic()-start)
 save('INDEPENDENT_EXECUTION_REVIEW.json',result);print(json.dumps(result,sort_keys=True),flush=True)
 if failure:raise SystemExit(1)
