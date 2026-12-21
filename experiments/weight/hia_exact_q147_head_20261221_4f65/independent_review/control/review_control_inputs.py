"""Independent source/pin/ABI/control review of synthetic exact Q147/H49 native qualification.
Does not import author source, execute reference heads, assemble, load ELF, or call a model.
"""
from pathlib import Path
import ast,datetime,hashlib,json,os,shutil,struct,time,difflib
B=Path('/workspace/scratch/4f65de059a71')
S=B/'native_exact_q147_head_preparation'
R=B/'pocket4_audit/native_q147_head_review'
O=R/'control_input_v1'
KEY='wsp4f65-q147-native-independent-control-input-20261221-v1'
SHA='b0f3a6d087e6029d472d42a739311a9504791639f3d73c6a5050d095d80f5a35'
def need(x,m):
 if not x:raise RuntimeError(m)
def read(p):return json.loads(p.read_bytes())
def pin(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def save(p,d):
 raw=(json.dumps(d,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode()
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 try:
  with os.fdopen(fd,'wb')as f:f.write(raw);f.flush();os.fsync(f.fileno())
 except:raise
def copy(p,n):
 q=O/'snapshot'/n;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
def tree(p):
 a=ast.parse(p.read_text());return {n.name:ast.dump(n,include_attributes=False)for n in a.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
c=time.process_time();w=time.monotonic();O.mkdir(parents=True);save(O/'CLAIM.json',{'key':KEY,'created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'native_model_reference_calls':0})
need(pin(S/'PROTOCOL_FROZEN.json')['sha256']==SHA,'exact frozen protocol')
p=read(S/'PROTOCOL_FROZEN.json')
need(not (S/'native_execution_v1').exists() and not (S/'REQUEST_FROZEN.json').exists(),'native key not yet created')
verified=[];group_counts={}
for group,root in [('source_files',S/'source'),('driver_files',S),('compiler_files',Path(p['compiler_root'])),('input_files',Path(p['input_root']))]:
 group_counts[group]=len(p[group]);seen=set()
 for x in p[group]:
  need(x['path']not in seen,'unique '+group+' pin');seen.add(x['path'])
  q=root/x['path'];need(not Path(x['path']).is_absolute() and '..'not in Path(x['path']).parts,'contained pin')
  a=pin(q);need((a['bytes'],a['sha256'])==(x['bytes'],x['sha256']),'full bytes '+str(q));verified.append({'group':group,**a})
  if q.suffix=='.py':ast.parse(q.read_text(),filename=str(q))
for name,x in p['host_files'].items():
 a=pin(Path(x['path']));need((a['bytes'],a['sha256'])==(x['bytes'],x['sha256']),'host '+name);verified.append({'group':'host_files','name':name,**a})
group_counts['host_files']=len(p['host_files'])
need(group_counts=={'source_files':12,'driver_files':54,'compiler_files':52,'input_files':420,'host_files':6},'declared closure counts')
oldp=read(B/'native_exact_r4_preparation/PROTOCOL_FROZEN.json')
need(p['compiler_files']==oldp['compiler_files'],'same qualified compiler closure')
need((S/'io_support.py').read_bytes()==(B/'native_exact_r4_preparation/io_support.py').read_bytes(),'unchanged I/O helper')
old=tree(B/'native_exact_r4_preparation/launch_once.py');new=tree(S/'launch_once.py')
lh=['save','append','immutable_check','proc_snapshot','sample_tree','kill_tree','rusage_dict']
need(all(old[n]==new[n]for n in lh),'unchanged seven launcher helpers')
oldw=tree(B/'native_exact_r4_preparation/qualify_r4.py');neww=tree(S/'qualify_head.py')
wh=['save','save_bytes','log','check_closure','FloatEnvironment']
need(all(oldw[n]==neww[n]for n in wh),'unchanged five worker helpers')
m=read(S/p['input_manifest']['path']);oldm=read(S/'NATIVE_INPUT_MANIFEST.json')
need([q['index']for q in m['cases']]==list(range(105)),'105 ordered unique cases')
need(m['actual_model_inputs']==0 and m['old104_preserved_without_replay']is True,'synthetic-only historical reuse')
case_fields=['wire','expected_header','initial_output','expected_output']
decl={q['path']:q for q in p['input_files']};case_pins=[];rows=0;compares=0;valid=0;refused=0;cases_out=[]
for i,q in enumerate(m['cases']):
 for k in case_fields:
  need(decl[q[k]['path']]==q[k],'case input must have exact manifest pin')
  case_pins.append(q[k]['path'])
 if i<104:
  a=oldm['cases'][i]
  need({k:v for k,v in q.items()if k not in case_fields+['preparation_protocol_sha256']}=={k:v for k,v in a.items()if k not in case_fields},'original104 case metadata retained')
  for k in case_fields:
   need(q[k]['bytes']==a[k]['bytes'] and q[k]['sha256']==a[k]['sha256'] and q[k]['path']=='host_qualification_v1/'+a[k]['path'],'original104 bytes retained')
 wire=(S/q['wire']['path']).read_bytes();head=(S/q['expected_header']['path']).read_bytes()
 init=(S/q['initial_output']['path']).read_bytes();expected=(S/q['expected_output']['path']).read_bytes()
 need(len(init)==len(expected)==q['output_bytes'],'output exact length')
 if q['kind']=='rejected':
  refused+=1;need(type(q['expected_native_status'])is int and q['expected_native_status']in range(1,7),'prevalidation refusal range')
  need(expected==init,'full refused sentinel expectation')
 else:
  valid+=1;n=q['valid_rows'];rows+=n
  need(q['kind']=='valid' and type(n)is int and 1<=n<=256 and q['expected_native_status']==0,'valid bounded synthetic case')
  need(len(wire)==1432+448*n and len(expected)==1408+592*n and head==wire[:256]and len(head)==256,'three complete buffer ABI sizes')
  fields=struct.unpack('<32Q',head)
  need(list(fields[:12])==[int.from_bytes(b'HQSH0001','little'),1,n,147,49,448,592,1223,22,1,256,0],'fixed header')
  digests=[hashlib.sha256(wire[256:1432]).digest(),hashlib.sha256(wire[1432:]).digest(),hashlib.sha256(('synthetic-group-masks:'+q['name']).encode()).digest(),bytes.fromhex(p['upstream_semantics_sha256']),bytes.fromhex(q['preparation_protocol_sha256'])]
  need(q['preparation_protocol_sha256']in p['allowed_preparation_protocol_sha256s']and head[96:]==b''.join(digests),'five source/payload bindings')
  out=struct.unpack_from('<16Q',expected);safe=[]
  fixed={0:int.from_bytes(b'QSH_DONE','little'),1:1,2:n,3:1223,4:22,5:592,7:n,8:147,9:49*n,10:2*n,11:147*n,12:294*n,15:n}
  need(all(out[k]==v for k,v in fixed.items()) and expected[128:256]==bytes(128) and expected[256:512]==head and expected[512+592*n:]==bytes(896),'complete output header echo/scratch')
  nc=0
  for j in range(n):
   meta=struct.unpack_from('<8Q',expected,512+592*j);inp=struct.unpack_from('<4Q',wire,1432+448*j)
   need(meta[:4]==inp and inp[0]==j and 1<=inp[2]<=63 and inp[3]<=63,'row identity/masks')
   need(meta[4]<6 and (inp[2]>>meta[4])&1 and meta[5]==((inp[3]>>meta[4])&1) and meta[6]==inp[2].bit_count()-1 and meta[7]==0,'selected legal action and safe membership')
   safe.append(meta[5]);nc+=meta[6]
  need(out[6]==int(all(safe)) and out[13]==nc and out[14]==n-sum(safe),'full completed row aggregates')
  compares+=nc
 cases_out.append({'index':i,'name':q['name'],'kind':q['kind'],'expected_native_status':q['expected_native_status'],'valid_rows':q['valid_rows'],'full_payload_and_output_pins':{k:q[k]for k in case_fields}})
need(set(case_pins)==set(decl)and len(case_pins)==420,'all420 input identities exhaust case list')
need((valid,refused,rows,compares)==(43,62,361,818),'exact final planned dimensions')
qual=read(S/'terminal_control_v2/RESULT.json');table=read(S/'TERMINAL_CONTROL_CASES_V2.json')
need(qual['passed']is True and qual['case_checks']==52 and qual['parent_checks']==12 and qual['new_native_or_math_or_model_calls']==0,'saved control terminal')
need(len(qual['observations'])==len(table['cases'])==52,'52 actual saved schema observations')
for t,o in zip(table['cases'],qual['observations']):
 need(t['name']==o['name'] and o['terminal']['schema_valid']is t['expected_schema_valid']and o['terminal']['complete']is t['expected_complete'],'stored schema expected/observed')
 if t['raw'] is not None:
  raw=(S/'terminal_control_v2'/(t['name']+'.json')).read_bytes()
  need(raw==t['raw'].encode(),'saved fixture raw bytes')
  r=o['terminal']['raw_pin'];need(r['bytes']==len(raw)and r['sha256']==hashlib.sha256(raw).hexdigest(),'saved terminal fixture pin')
 else:need(o['terminal']['raw_pin']is None,'missing fixture unknown')
need(len(qual['parents'])==12 and all(x['admitted']is x['expected']for x in qual['parents']),'twelve parent gate outcomes')
up=read(S/'host_qualification_v1/RESULT.json');carry=read(S/'host_carry_supplement_v1/RESULT.json')
need(up['passed']is True and up['counts']['case_completed']==104 and up['counts']['native_calls']==0,'historical104 host terminal')
need(carry['passed']is True and carry['counts']['old_host_cases_replayed']==0 and carry['counts']['native_or_model_calls']==0,'one carry supplement terminal')
need(carry['reference_counts']['Fraction_products']==147 and up['reference_counts']['Fraction_products']==52920,'separate saved host reference counts')
snapshot_files=['PROTOCOL_FROZEN.json','REQUEST_TEMPLATE.json','launch_once.py','qualify_head.py','native_binding_v2.py','terminal_validation_v2.py','io_support.py','MATH_ABI_AND_SCOPE_ZH.md','NATIVE105_PREEXECUTION_DELTA_ZH.md','NATIVE_INPUT_MANIFEST_V2.json','NATIVE_DRIVER_ORIGINS.json','terminal_control_v2/RESULT.json']
for n in snapshot_files:copy(S/n,n)
save(O/'HASH_VERIFICATION.json',{'protocol_sha256':SHA,'groups':group_counts,'entries':verified})
save(O/'INPUT_STRUCTURE_REVIEW.json',{'cases':cases_out,'complete_rows':rows,'legal_comparison_count_from_masks':compares,'no_Q_products_recomputed':True})
report={'schema':'wsp.independent.q147-native.control-input-review.v1','review_status':'PASS_CONTROL_INPUT_PENDING_MATH_AUXILIARY','execution_key':p['execution_key'],'protocol_sha256':SHA,
'generated_source_sha256':p['generated_source']['sha256'],'qualification_scope':'Only the new synthetic native 105-call key; not actual checkpoints or model-quality admission.',
'checks':{'pin_files':len(verified),'pin_groups':group_counts,'old_compiler_file_pins_equal':52,'unchanged_launcher_helpers':lh,'unchanged_worker_helpers':wh,
'original104_input_bytes_preserved':True,'new_carry_frame_index':104,'native_case_frames':105,'valid_batches':valid,'rejected_cases':refused,'complete_H49_rows':rows,'legal_comparisons_from_masks':compares,'saved_terminal_schema_cases':52,'saved_parent_admission_cases':12},
'control_assessment':['Exact protocol/request/independent-review binds precede the unique fork. Create-only claim prevents silent key replay.',
'Full payload hash and five header identities checked by host; kernel header equality alone is not payload authentication.',
'Valid completion requires exact complete frozen output, row identity/mask checks, all canaries and observed MXCSR/x87 controls. Refusals1..6 require full untouched output sentinel.',
'Every native call is preceded by durable attempt intent; actual return is counted separately. Signals or traps remain process failure/unknown, never normal status7.',
'Strict ordinary integer counters, complete closed field set, exact executed protocol SHA, paired returned counts and normal wait4 are all required.',
'Parent per-process and sampled group limits remain distinct. Parent hard CPU10 applies after fork; child CPU30/AS1GiB inherited correctly. No cgroup aggregate or unseen descendant completeness claim.',
'Functional all_safe=false cases may PASS qualification but are not safe-mask admission. No NDU/quality/owner/model admission.'],
'mathematical_review_scope':'Read method and kernel prevalidation/linear/argmax source; final admission awaits independent auxiliary arithmetic/source/frozen-reference review. No Q/H products or reference head recomputed here.',
'known_historical_document_scope':'NATIVE_DRIVER_ORIGINS/COUNT_AND_FAILURE_SCOPE retain old104 preparation identity; current105 protocol, launcher and terminal_v2 are authoritative and NATIVE105 supplement documents the change.',
'state_at_review':{'native_execution_v1_exists':False,'REQUEST_FROZEN_exists':False},
'cost':{'CPU_seconds':time.process_time()-c,'wall_seconds':time.monotonic()-w,'author_imports':0,'head_references':0,'host_qualification_replays':0,'assembler_compiler_ELF_native_calls':0,'model_Actor_DP_training_candidate_calls':0,'unmeasured_interactive_review_not_zero':True},
'remaining_gate':'Bind the independent math auxiliary report and exact final review before root creates the one request. No worker or native execution performed.'}
save(O/'INDEPENDENT_CONTROL_INPUT_REVIEW.json',report)
print(json.dumps({'result':pin(O/'INDEPENDENT_CONTROL_INPUT_REVIEW.json'),'CPU_seconds':report['cost']['CPU_seconds'],'files':len(verified)},sort_keys=True))

