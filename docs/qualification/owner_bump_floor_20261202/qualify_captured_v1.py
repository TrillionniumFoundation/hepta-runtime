"""Replay retained 803-state bytes through the extracted shipping owner branch.

This is a consistency/admission test with a synthetic outer worker frame, not
new auth, seccomp, live owner storage, hidden/head evaluation or graph DP.
"""
import copy,hashlib,json,os,pathlib,resource,subprocess,sys,time
ROOT=pathlib.Path(sys.argv[1]);PROTOCOL=json.loads((ROOT/'REPLAY_PROTOCOL_v1.json').read_bytes())
OLD=pathlib.Path(PROTOCOL['retained_evidence_root']);BINARY=ROOT/'owner_bump_floor_replay_v1';OUT=ROOT/'replay_v1';OUT.mkdir(exist_ok=False)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(p):b=p.read_bytes();return {'bytes':len(b),'sha256':sha(b)}
def dump(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def framed(domain,parts):
 d=domain.encode();b=len(d).to_bytes(8,'little')+d+len(parts).to_bytes(8,'little')
 for part in parts:b+=len(part).to_bytes(8,'little')+part
 return sha(b)
def bind(r):
 fields=['feature_profile','head_profile','floor_profile','mask_profile','baseline_checkpoint_sha256','original_anchor_checkpoint_sha256',
 'fixed_noneditable_model_semantics_sha256','graph_sha256','state_order_sha256','feature_sha256','z_sha256','numeric_profile_sha256']
 r['feature_binding_sha256']=framed('hepta.weight.native-bump-floor.x85-models-z.v1',[r[f].encode() for f in fields]+[r['states'].to_bytes(8,'little')])
def seal(r):
 r.pop('complete_result_payload_sha256',None);r['complete_result_payload_sha256']=sha(canonical(r))
request=OLD/'actual_inputs_v1/ACTUAL.request.private.json';report=OLD/'actual_v1/ACTUAL_803.stdout.json'
assert pin(BINARY)==PROTOCOL['owner_harness_binary'];assert pin(request)==PROTOCOL['original_request'];assert pin(report)==PROTOCOL['original_native_response']
raw=report.read_bytes();original=json.loads(raw);unsigned=copy.deepcopy(original);del unsigned['complete_result_payload_sha256']
assert sha(canonical(unsigned))==original['complete_result_payload_sha256']
assert original['states']==803 and original['named_source_binding_sha256']==PROTOCOL['original_native_core_manifest_sha256']
assert pin(ROOT/'FROZEN_SOURCE_v1.json')==PROTOCOL['frozen_owner_source']
RESULT={'schema':'hepta.weight.bump-floor.owner-captured-replay-result.v1','status':'RUNNING',
 'protocol_sha256':sha((ROOT/'REPLAY_PROTOCOL_v1.json').read_bytes()),'original_request':pin(request),'original_native_response':pin(report),
 'owner_harness_binary':pin(BINARY),'cases':[],'new_nn_calls':0,'new_dp_calls':0,'synthetic_outer_worker_frame':True,
 'actual_auth_or_worker_isolation_executed':False,'full_runtime_or_durable_owner_executed':False,'new_model_quality_evidence':False}
start=time.perf_counter();self0=resource.getrusage(resource.RUSAGE_SELF);child0=resource.getrusage(resource.RUSAGE_CHILDREN)
def invoke(name,rfile,qfile,expected_error=None):
 t=time.perf_counter();u=resource.getrusage(resource.RUSAGE_CHILDREN)
 with (OUT/(name+'.stdout.private.json')).open('wb') as stdout,(OUT/(name+'.stderr')).open('wb') as stderr:
  p=subprocess.run([str(BINARY),str(qfile),str(rfile)],stdout=stdout,stderr=stderr,timeout=15,env=dict(os.environ,OMP_NUM_THREADS='1'))
 c=resource.getrusage(resource.RUSAGE_CHILDREN);err=(OUT/(name+'.stderr')).read_text()
 rec={'name':name,'exit_code':p.returncode,'cpu_seconds':c.ru_utime+c.ru_stime-u.ru_utime-u.ru_stime,'wall_seconds':time.perf_counter()-t,
      'report_input':pin(rfile),'captured_request_input':pin(qfile),'stdout':pin(OUT/(name+'.stdout.private.json')),'stderr':pin(OUT/(name+'.stderr'))}
 if expected_error is None:
  assert p.returncode==0,err
  value=json.loads((OUT/(name+'.stdout.private.json')).read_bytes());s=value['summary']
  assert value['status']=='COMPLETED_CERTIFICATE' and value['final_checkpoint'] is None
  assert value['synthetic_outer_worker_frame'] is True and value['authentication_or_seccomp_executed'] is False
  assert value['durable_owner_storage_executed'] is False and value['new_hidden_or_head_calls']==value['new_dp_calls']==0
  assert s['states']==803 and s['captured_request_binding_verified'] is True and s['owner_exact_bump_and_margin_relations_checked'] is True
  assert s['sufficient_action_witness_exists'] is True and s['raw_empty_states']==s['fixed_b_empty_states']==0
  for field in ['program_accepted','shared_q147_realizability_proved','full_value_floor_family_no_go','candidate_quality_verified',
      'feature_origin_authenticated_here','graph_generation_or_law_proved_here','owner_independently_recomputed_graph_dp']:
   assert s[field] is False,field
  for field in ['baseline_checkpoint_sha256','original_anchor_checkpoint_sha256','graph_sha256','state_order_sha256',
      'feature_binding_sha256','z_sha256','numeric_profile_sha256','native_hidden_f64_le_sha256']:
   assert s[field]==original[field],field
  assert value['core_source_binding_sha256']==PROTOCOL['original_native_core_manifest_sha256']
  assert s['work']==original['work'] # Historical native work, not new owner replay work.
  rec['result']='retained_original_accepted_as_read_only_certificate';rec['states']=803
 else:
  assert p.returncode!=0 and expected_error in err,(name,p.returncode,err,expected_error)
  rec['result']='rejected_at_expected_boundary';rec['expected_error']=expected_error
 RESULT['cases'].append(rec);dump(OUT/'RESULTS.json',RESULT)
 if sum(c['cpu_seconds'] for c in RESULT['cases'])>PROTOCOL['maximum_child_cpu_seconds']:raise RuntimeError('replay budget exceeded')
try:
 invoke('ORIGINAL_803',report,request)
 for control in PROTOCOL['negative_controls']:
  name=control['name'];r=copy.deepcopy(original);q=json.loads(request.read_bytes());custom_request=False
  if name=='scope_no_go':r['full_value_floor_family_no_go']=True
  elif name=='empty_index_coverage':r['fixed_b_empty_state_indices']=[0]
  elif name=='z_exact_relation':
   z=bytearray.fromhex(r['z_f64_le_hex']);z[:8]=(0x3ff0000000000000).to_bytes(8,'little');r['z_f64_le_hex']=z.hex();r['z_sha256']=sha(z);bind(r)
  elif name=='z_signed_zero_detached':
   z=bytearray.fromhex(r['z_f64_le_hex']);assert z[:8]==bytes(8);z[:8]=(1<<63).to_bytes(8,'little');r['z_f64_le_hex']=z.hex();r['z_sha256']=sha(z);bind(r)
  elif name=='ql_minus_l_relation':r['action_margins'][0][0]={'coefficient_hex':'1','exponent':0}
  elif name=='teacher_injection':r['teacher_actions']=None
  elif name=='short_hidden':r['native_hidden_f64_le_hex']='00';r['native_hidden_f64_le_sha256']=sha(bytes(1))
  elif name=='state_limit':r['states']=4097
  elif name=='numeric_control':r['numeric_profile']['mxcsr_control']|=0x8000
  elif name=='native_source_pin':r['named_source_binding_sha256']=sha(b'different native core')
  elif name=='partial_cli':del r['implementation']
  elif name=='terminal_tie':r['fixed_terminal_winners'][0]=next(a for a in [0,4,5] if a!=r['fixed_terminal_winners'][0])
  elif name=='witness':r['witness_action_by_state'][0]=(r['witness_action_by_state'][0]+1)%6
  elif name=='raw_safe_mask':r['safe_action_masks'][0]^=1
  elif name=='graph_detached':r['graph_sha256']=sha(b'detached graph');bind(r)
  elif name=='anchor_detached':r['original_anchor_checkpoint_sha256']=sha(b'detached original anchor');bind(r)
  elif name=='baseline_detached':r['baseline_checkpoint_sha256']=sha(b'detached parent floor');bind(r)
  elif name=='input_teacher':q['teacher_actions']=[0];custom_request=True
  elif name=='input_blob':q['baseline']['bytes_hex']='00';custom_request=True
  else:raise RuntimeError('unimplemented frozen control '+name)
  qfile=request
  if custom_request:
   qfile=OUT/(name+'.request.private.json');qfile.write_bytes(canonical(q)+b'\n');r['request_sha256']=sha(qfile.read_bytes())
  seal(r);rfile=OUT/(name+'.report.private.json');rfile.write_bytes(canonical(r)+b'\n')
  invoke(name,rfile,qfile,control['expected_error'])
 assert len(RESULT['cases'])==1+len(PROTOCOL['negative_controls'])
 RESULT['status']='PASS'
except Exception as e:RESULT['status']='FAILED';RESULT['error']=str(e)
finally:
 s=resource.getrusage(resource.RUSAGE_SELF);c=resource.getrusage(resource.RUSAGE_CHILDREN)
 RESULT['harness_internal_cpu_seconds']=s.ru_utime+s.ru_stime-self0.ru_utime-self0.ru_stime+c.ru_utime+c.ru_stime-child0.ru_utime-child0.ru_stime
 RESULT['harness_internal_wall_seconds']=time.perf_counter()-start
 RESULT['cost_scope']='Internal Python construction/rehash, all owner replay processes, comparisons and evidence writes. Original native NN/DP work is historical, not rerun.'
 dump(OUT/'RESULTS.json',RESULT);print(json.dumps(RESULT),flush=True)
sys.exit(0 if RESULT['status']=='PASS' else 1)
