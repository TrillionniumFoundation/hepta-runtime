# Public replay harness for the frozen one-world native certificate qualification.
import copy,hashlib,json,os,pathlib,resource,struct,subprocess,sys,time
ROOT=pathlib.Path(sys.argv[1]);BINARY=ROOT/'native_bump_floor_v1';INPUT=ROOT/'actual_inputs_v1';OUT=ROOT/'actual_v1'
PINS={'binary':'a2fa648b368a3a91e0ae4c04d4f44a6d2a1f70ab3b64c2d1ccccf9ce1e6e8cf2','request':'9b4afe9a190f10403edf39bd32b87c02835a8755fdeb9602254ebade46e70b48','reference':'163662437b3e04b161c7a88bcfa4f49e05b5728ec725a2bb7b9f04b88546e3c4','hidden':'62beba51a2c89a122d36d933379ec842816f71a1e73e1ed1ffc18740a625b652','core_manifest':'4ba03981a7d65c50e2b2c0c4e04d7b52157a83e1e3a5be4dcb7bb9971aec6ecd'}
START=time.perf_counter();SELF0=resource.getrusage(resource.RUSAGE_SELF);CHILD0=resource.getrusage(resource.RUSAGE_CHILDREN)
RESULT={'schema':'hepta.weight.bump-floor.actual-qualification.v1','status':'STARTED','invocations':[],'successful_complete_graph_invocations':0,'negative_controls_passed':0,'new_worlds':0,'gradient_steps':0,'optimizer_steps':0,'candidate_materializations':0,'source_parameter_writes':0}
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def encode(v):return canonical(v)+b'\n'
def pin(p):return {'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())}
def same(a,b):return canonical(a)==canonical(b)
def framed(domain,parts):
 d=domain.encode();b=struct.pack('<Q',len(d))+d+struct.pack('<Q',len(parts))
 for p in parts:b+=struct.pack('<Q',len(p))+p
 return sha(b)
def rebind(request):
 e=request['evidence'];parts=['hepta.renewal.bound-supplied-x85.native-hidden.v1','hepta.renewal.sum49-separated.native-exp.first-index.v1','hepta.renewal.exact-dyadic-baseline-plus-z.v1',e['mask_profile'],request['baseline']['sha256'],request['anchor']['sha256'],'b29cbe29a5783ef86bd8370ad72b3e9f295b048e2f51593ec1fa389b8ab0076d',e['graph_sha256'],e['state_order_sha256'],e['feature_sha256'],e['z_sha256'],e['numeric_profile_sha256']]
 e['feature_binding_sha256']=framed('hepta.weight.native-bump-floor.x85-models-z.v1',[x.encode() for x in parts]+[struct.pack('<Q',len(e['state_ids']))])
def set_z(request,b):
 request['evidence']['z_f64_le_hex']=b.hex();request['evidence']['z_sha256']=sha(b);rebind(request)
def invoke(name,payload):
 (OUT/f'{name}.request.private.json').write_bytes(payload)
 before=resource.getrusage(resource.RUSAGE_CHILDREN);wall=time.perf_counter()
 p=subprocess.run([str(BINARY)],input=payload,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
 elapsed=time.perf_counter()-wall;after=resource.getrusage(resource.RUSAGE_CHILDREN)
 (OUT/f'{name}.stdout.json').write_bytes(p.stdout);(OUT/f'{name}.stderr').write_bytes(p.stderr)
 rec={'name':name,'exit_code':p.returncode,'cpu_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,'wall_seconds':elapsed,'request_bytes':len(payload),'request_sha256':sha(payload),'stdout_bytes':len(p.stdout),'stdout_sha256':sha(p.stdout),'stderr_bytes':len(p.stderr),'stderr_sha256':sha(p.stderr)}
 RESULT['invocations'].append(rec);(OUT/f'{name}.cost.json').write_bytes(encode(rec));(OUT/'RESULTS.json').write_bytes(encode(RESULT))
 assert len(p.stdout)<=16*1024*1024+1 and not p.stderr,name+' output bounds'
 assert sum(x['cpu_seconds'] for x in RESULT['invocations'])<=10,'native CPU budget exceeded'
 return p.returncode,json.loads(p.stdout)
try:
 assert sha(BINARY.read_bytes())==PINS['binary'];assert sha((ROOT/'source/crates/weight-program-native/SOURCE_BINDING.json').read_bytes())==PINS['core_manifest']
 protocol=json.loads((INPUT/'ACTUAL_PROTOCOL_v1.json').read_bytes());assert sha(pathlib.Path(__file__).read_bytes())==protocol['harness_sha256'];assert protocol['pins']==PINS
 payload=(INPUT/'ACTUAL.request.private.json').read_bytes();assert sha(payload)==PINS['request'];request=json.loads(payload)
 ref_raw=(INPUT/'REFERENCE.private.json').read_bytes();assert sha(ref_raw)==PINS['reference'];expected=json.loads(ref_raw)
 original_h=(INPUT/'ORIGINAL_H.f64le').read_bytes();assert sha(original_h)==PINS['hidden']
 OUT.mkdir(exist_ok=False)
 (OUT/'ACTUAL_STARTED.json').write_bytes(encode({'schema':'hepta.weight.bump-floor.actual-started.v1','protocol_sha256':sha((INPUT/'ACTUAL_PROTOCOL_v1.json').read_bytes()),'pins':PINS,'successful_actual_limit':1,'negative_control_limit':9}))
 code,actual=invoke('ACTUAL_803',payload);assert code==0
 RESULT['successful_complete_graph_invocations']=1
 assert actual['schema']=='hepta.weight.native-bump-floor-certificate.v1' and actual['status']=='SUFFICIENT_ACTION_CERTIFICATE_COMPUTED'
 digest=actual['complete_result_payload_sha256'];unsigned={k:v for k,v in actual.items() if k!='complete_result_payload_sha256'};assert sha(canonical(unsigned))==digest,'complete semantic result hash'
 assert actual['request_sha256']==PINS['request'] and actual['named_source_binding_sha256']==PINS['core_manifest']
 compared=[]
 for key,value in expected.items():assert same(actual[key],value),'independent exact reference '+key;compared.append(key)
 assert bytes.fromhex(actual['native_hidden_f64_le_hex'])==original_h,'every original hidden byte'
 assert actual['states']==803 and actual['initial_state_index']==struct.unpack_from('<I',bytes.fromhex(request['evidence']['graph_wire_hex']),12)[0]
 for field in ['graph_sha256','feature_sha256','state_order_sha256','numeric_profile_sha256','z_f64_le_hex','z_sha256','mask_profile','feature_binding_sha256']:assert same(actual[field],request['evidence'][field]),field
 assert same(actual['state_ids'],request['evidence']['state_ids'])
 assert actual['baseline_checkpoint_sha256']==actual['original_anchor_checkpoint_sha256']==request['baseline']['sha256']
 assert actual['original_anchor_head_f64_le_sha256']==expected['baseline_head_f64_le_sha256']
 assert actual['baseline_budget']['head_budget_pass'] is True and actual['baseline_budget']['structure_budget_pass'] is True
 for key in ['fixed_original_anchor_B49_verified','sufficient_action_witness_exists','all_state_floor_abstract_policy_certified']:assert actual[key] is True,key
 for key in ['shared_q147_realizability_proved','full_value_floor_family_no_go','feature_origin_authenticated_here','graph_generation_or_law_proved_here','independent_new_world_evidence','candidate_quality_verified','accepted','source_modified','automatic_rollback_executed','durable_receipt','live_pointer_changed','production_eligible']:assert actual[key] is False,key
 assert actual['source_parameter_writes']==0 and actual['raw_empty_state_indices']==actual['fixed_b_empty_state_indices']==[]
 scalar_count=len(expected['baseline_values'])+len(expected['floor_values'])+sum(x is not None for rows in [expected['action_values'],expected['action_margins']] for row in rows for x in row);assert scalar_count==7592
 RESULT.update({'exact_scalar_comparisons':scalar_count,'entire_original_hidden_bytes_equal':True,'compared_reference_fields':compared,'retained_original_head_trace_equal':True,'source_and_input_bindings_equal':True,'actual_work':actual['work'],'positive_bumps':1,'all_safe_fixed_b_rows_nonempty':True,'response_complete_semantic_hash_verified':True,'actual_status':actual['status']})
 cases=[]
 v=copy.deepcopy(request);v['evidence']['floor_values']=[];cases.append(('CALLER_INTERMEDIATE',v,'unknown field'))
 v=copy.deepcopy(request);v['baseline']['sha256']='0'*64;cases.append(('WRONG_CHECKPOINT_SHA',v,'complete SHA-256 binding mismatch'))
 v=copy.deepcopy(request);v['evidence']['z_sha256']='0'*64;cases.append(('WRONG_Z_SHA',v,'complete SHA-256 binding mismatch'))
 v=copy.deepcopy(request);set_z(v,bytes.fromhex(v['evidence']['z_f64_le_hex'])[:-8]);cases.append(('SHORT_Z',v,'complete bound z words'))
 for name,word,error in [('NEGATIVE_Z',0xbfc0000000000000,'bump outside interface zero through four'),('NAN_Z',0x7ff8000000000000,'nonfinite binary64 word'),('ABOVE_FOUR_Z',0x4010000000000001,'bump outside interface zero through four')]:
  v=copy.deepcopy(request);b=bytearray.fromhex(v['evidence']['z_f64_le_hex']);b[:8]=struct.pack('<Q',word);set_z(v,bytes(b));cases.append((name,v,error))
 v=copy.deepcopy(request);v['evidence']['mask_profile']='all_actions_unchecked';cases.append(('UNSUPPORTED_MASK_PROFILE',v,'unknown variant'))
 v=copy.deepcopy(request);b=bytearray.fromhex(v['evidence']['graph_wire_hex']);b[20+4*803+1]|=128;v['evidence']['graph_wire_hex']=b.hex();v['evidence']['graph_sha256']=sha(b);rebind(v);cases.append(('ILLEGAL_GRAPH_MASK',v,'tick or terminal action mask'))
 assert len(cases)==9
 for name,v,error in cases:
  code,rejected=invoke(name,encode(v));assert code==2,name
  assert rejected['schema']=='hepta.weight.native-owner-rejection.v1' and error in rejected['error'],(name,rejected)
  for key in ['accepted','source_modified','durable_receipt','production_eligible']:assert rejected[key] is False,(name,key)
  assert 'work' not in rejected and 'native_hidden_f64_le_hex' not in rejected
  RESULT['negative_controls_passed']+=1
 RESULT['negative_admission_stage_scope']='Error branch and frozen source control flow confirm rejection before hidden/head/DP; failure reports do not fabricate per-stage counters.'
 RESULT['status']='PASS'
except Exception as error:
 RESULT['status']='FAILED';RESULT['error']=repr(error);raise
finally:
 a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
 RESULT['process_cpu_seconds']=a.ru_utime+a.ru_stime-SELF0.ru_utime-SELF0.ru_stime+b.ru_utime+b.ru_stime-CHILD0.ru_utime-CHILD0.ru_stime
 RESULT['process_wall_seconds']=time.perf_counter()-START;RESULT['native_child_cpu_seconds']=sum(x['cpu_seconds'] for x in RESULT['invocations'])
 RESULT['timing_boundary']='Per native invocation includes process spawn, stdin transfer, native parse/compute/serialize and stdout transfer; excludes request construction and evidence file writes. Harness total includes construction/comparison/writes; do not add child time twice.'
 if OUT.exists():(OUT/'RESULTS.json').write_bytes(encode(RESULT))
 else:(ROOT/'ACTUAL_PREPARATION_FAILURE.json').write_bytes(encode(RESULT))
 print(json.dumps(RESULT,sort_keys=True))
