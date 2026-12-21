"""Read-only posterior of105 retained native outputs; no kernel/reference invocation."""
from pathlib import Path
import ast,hashlib,json,math,os,struct,time
B=Path('/workspace/scratch/4f65de059a71');S=B/'native_exact_q147_head_preparation';E=S/'native_execution_v1';W=E/'worker';R=B/'pocket4_audit/native_q147_head_review';O=R/'postexecution_v1'
SHA='b0f3a6d087e6029d472d42a739311a9504791639f3d73c6a5050d095d80f5a35'
def need(x,m):
 if not x:raise RuntimeError(m)
def read(p):return json.loads(p.read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def verify(x,base):
 p=base/x['path'];b=p.read_bytes();need(len(b)==x['bytes']and sha(b)==x['sha256'],'pin '+str(p));return b
def save(p,d):
 with p.open('x')as f:json.dump(d,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
c=time.process_time();w=time.monotonic();O.mkdir();save(O/'CLAIM.json',{'review_key':'wsp4f65-q147-native-saved105-independent-20261221-v1','native_reference_calls':0})
need(pin(S/'PROTOCOL_FROZEN.json')['sha256']==SHA,'protocol unchanged');p=read(S/'PROTOCOL_FROZEN.json')
pins=[]
for group,base in [('source_files',S/'source'),('driver_files',S),('compiler_files',Path(p['compiler_root'])),('input_files',Path(p['input_root']))]:
 for x in p[group]:verify(x,base);pins.append({'group':group,**pin(base/x['path'])})
for name,x in p['host_files'].items():
 a=pin(Path(x['path']));need(a['bytes']==x['bytes']and a['sha256']==x['sha256'],'host unchanged '+name);pins.append({'group':'host_files',**a})
need(len(pins)==544,'544 frozen pins')
parent=read(E/'LAUNCH_RESULT.json');result=read(W/'RESULT.json');request=read(S/'REQUEST_FROZEN.json');retained=read(E/'REQUEST_AND_INPUTS.json');claim=read(E/'CLAIM.json')
need(pin(W/'RESULT.json')['sha256']=='4a61c2e072150c9fa0f65476128b6a835b83ed9813a22e5a4504a22f2ccef76f','original worker result')
need(parent['passed']is True and parent['child_returncode']==0 and type(parent['child_returncode'])is int and parent['raw_wait_status']==0 and parent['unique_fork_started']==1,'normal unique child')
need(parent['failure']is None and parent['stop_reason']is None and parent['worker_result_parse_error']is None and parent['worker_result_schema_valid']is True and parent['worker_terminal_complete']is True,'complete strict terminal')
need(parent['work_accounting']=='complete_result_and_paired_counters'and parent['immutable_inputs_verified_after_terminal']is True,'complete final accounting')
need(parent['protocol_sha256']==result['protocol_sha256']==request['protocol_sha256']==claim['expected_protocol_sha256']==SHA,'complete execution binding')
need(parent['execution_key']==result['execution_key']==request['execution_key']==p['execution_key'],'one native key')
need(retained['request']==request and retained['request_sha256']==pin(S/'REQUEST_FROZEN.json')['sha256'],'actual request readback')
need(verify(request['independent_review'],S)==(R/'final_admission/INDEPENDENT_REVIEW.json').read_bytes(),'original independent admission used')
verify(request['root_authorization'],S)
need(retained['free_bytes_before']>=32<<20,'original disk floor')
tree=ast.parse((S/'terminal_validation_v2.py').read_text());literal={}
for x in tree.body:
 if isinstance(x,ast.Assign)and len(x.targets)==1 and isinstance(x.targets[0],ast.Name)and x.targets[0].id in ['COUNTER_LIMITS','SOURCE_COUNTS']:literal[x.targets[0].id]=ast.literal_eval(x.value)
counters=literal['COUNTER_LIMITS']
nodes={x.targets[0].id:x.value for x in tree.body if isinstance(x,ast.Assign)and len(x.targets)==1 and isinstance(x.targets[0],ast.Name)}
known=set(counters)|ast.literal_eval(nodes['BASE_FIELDS'].right)|ast.literal_eval(nodes['COMPLETE_FIELDS'])
need(set(result)==known,'closed complete worker result namespace')
need(parent['worker_counters']==counters and all(type(result[k])is int and result[k]==v for k,v in counters.items()),'complete105 fixed counts')
need(result['passed']is True and result['failure']is None and result['source_defined_valid_arithmetic_counts']==literal['SOURCE_COUNTS'],'complete source counts')
for name in ['NDU_quality_admission','production_admission','automatic_retry','checkpoint_or_quality_qualification']:need(result[name]is False,'no widened claim '+name)
need(result['synthetic_inputs_only']is True and result['exact_real_not_floating_Actor_equivalence']is True,'synthetic stored-real scope')
need(parent['wait4_usage']['CPU_seconds']<=30 and parent['worker_reported_self_plus_reaped_children_CPU_seconds']<=30 and parent['child_group_wall_seconds']<=45,'observed resource limits')
build=read(W/'BUILD_RECEIPT.json');commands=read(W/'COMMAND_LOG.json')
kernel=W/'exact_f32_q147_f64_h49_safe_argmax.so';kp=pin(kernel)
need(kp['bytes']==result['kernel_bytes']==build['artifact_bytes']and kp['sha256']==result['kernel_sha256']==build['artifact_sha256'],'actual ELF bytes')
need(build['implementation_sha256']==p['compiler_implementation_sha256']and build['exports']==[p['native_export']],'original qualified compiler')
need(len(commands)==2 and commands[0]['argv']==[p['host_files']['linker']['path'],'--version']and '-shared'in commands[1]['argv'],'one identity and one link')
need(all(type(x['returncode'])is int and x['returncode']==0 and x['status']=='completed'and x['stdout_complete']is True and x['stderr_complete']is True for x in commands),'normal complete linker receipts')
cases=read(S/p['input_manifest']['path'])['cases'];calls=read(W/'CALL_RESULTS.json');need(len(cases)==len(calls)==105,'all cases')
per=[];valid=refused=rows=compares=guarded_bytes=0;safe_batches=unsafe_batches=0
for q,z in zip(cases,calls):
 i=q['index'];need(z==read(W/('case%03d.json'%i)),'per-case retained equality')
 need(z['index']==i and z['name']==q['name']and z['kind']==q['kind'],'exact planned case')
 need(type(z['return_word'])is int and z['return_word']==z['expected_return']==q['expected_native_status']and z['passed']is True,'actual normal status')
 expected=verify(q['expected_output'],S);initial=verify(q['initial_output'],S);wire=verify(q['wire'],S);header=verify(q['expected_header'],S);raw=verify(z['output'],W);need(raw==expected,'full actual output equals frozen')
 guards={}
 need(set(z['guarded_buffers'])=={a+'_'+b for a in ['input','binding','output']for b in ['before','after']},'all six buffers')
 for name,v in z['guarded_buffers'].items():
  b=verify(v,W);guarded_bytes+=len(b);need(b[:32]==b'\xd3'*32 and b[-32:]==b'\x7b'*32,'complete guard canaries');guards[name]=b
 for name,value in [('input',wire),('binding',header),('output',initial)]:need(guards[name+'_before']==b'\xd3'*32+value+b'\x7b'*32,'full preimage '+name)
 need(guards['input_after']==guards['input_before']and guards['binding_after']==guards['binding_before'],'input/header immutability')
 need(guards['output_after']==b'\xd3'*32+raw+b'\x7b'*32,'complete output postimage')
 snapshots=[bytes.fromhex(z['fenv_'+name+'_hex'])for name in ['before','after','restored']]
 need(all(len(b)==32 for b in snapshots),'full FENV snapshots')
 ctrl=[{'mxcsr':struct.unpack_from('<I',b,28)[0],'x87_control_word':struct.unpack_from('<H',b,0)[0]}for b in snapshots]
 need(ctrl==z['control_states']and ctrl[0]==ctrl[1]==ctrl[2]and z['controls_unchanged']is True,'observed FENV controls')
 if q['kind']=='valid':
  valid+=1;n=q['valid_rows'];rows+=n;h=struct.unpack_from('<16Q',raw)
  fixed={0:int.from_bytes(b'QSH_DONE','little'),1:1,2:n,3:1223,4:22,5:592,7:n,8:147,9:49*n,10:2*n,11:147*n,12:294*n,15:n}
  need(all(h[k]==v for k,v in fixed.items())and raw[128:256]==bytes(128)and raw[256:512]==header and raw[512+592*n:]==bytes(896),'actual complete header/scratch')
  safes=[];nc=0
  for j in range(n):
   a=struct.unpack_from('<8Q',raw,512+592*j);src=struct.unpack_from('<4Q',wire,1432+448*j)
   need(a[:4]==src and a[4]<6 and (src[2]>>a[4])&1 and a[5]==((src[3]>>a[4])&1)and a[6]==src[2].bit_count()-1 and a[7]==0,'actual row selected legal/safe')
   safes.append(a[5]);nc+=a[6]
  need(h[6]==int(all(safes))and h[13]==nc and h[14]==n-sum(safes),'actual aggregate')
  summary={'rows':n,'all_safe':h[6],'unsafe_rows':h[14],'legal_comparisons':nc,'Q49_scores':3*n}
  need(z['head_summary']==summary and z['complete_head_output']is True and z['safe_mask_gate_admitted']is bool(h[6]),'functional and safe gates separate')
  compares+=nc;safe_batches+=h[6];unsafe_batches+=1-h[6]
 else:
  refused+=1;need(raw==initial and guards['output_after']==guards['output_before']and z['complete_output_unchanged']is True and z['safe_mask_gate_admitted']is False,'refused full sentinel unchanged')
 need(z['owner_or_model_quality_admitted']is False and z['all_canaries_unchanged']is True and z['input_and_binding_unchanged']is True,'no admission and bytes intact')
 per.append({'case':i,'name':q['name'],'kind':q['kind'],'status':z['return_word'],'full_expected_equal':True,'six_buffers_verified':True,'control_state':ctrl[0]})
need((valid,refused,rows,compares)==(43,62,361,818),'exact final scope')
events=[json.loads(x)for x in(W/'ATTEMPTS.jsonl').read_bytes().splitlines()];starts=[x for x in events if x['phase']=='before_target_call'];returns=[x for x in events if x['phase']=='target_return']
need([x['case']for x in starts]==[x['case']for x in returns]==list(range(105)),'complete durable intent/return case sequence')
for i,(a,b)in enumerate(zip(starts,returns)):
 need(a['next_intent']==i+1 and a['target_call_intents']==i and a['target_calls_returned']==i and b['target_call_intents']==b['target_calls_returned']==i+1 and b['passed']is True,'monotone paired durable actual calls')
need(sum(x['phase']=='before_ELF_load'for x in events)==sum(x['phase']=='before_assembly'for x in events)==1,'unique build/load intent')
cost=parent['wait4_usage']['CPU_seconds']+parent['launcher_own_usage']['CPU_seconds']
report=dict(schema='wsp.independent.q147-native.posterior.v1',review_status='PASS_SAVED_105_NATIVE_OUTPUTS',protocol_sha256=SHA,author_parent=pin(E/'LAUNCH_RESULT.json'),author_worker=pin(W/'RESULT.json'),qualified_kernel=kp,
checks=dict(frozen_pins_reverified=544,actual_native_calls=105,valid_batches=valid,prevalidation_refusals=refused,complete_H49_rows=rows,Q49_scores=3*rows,legal_comparisons=compares,full_guarded_buffers=630,guarded_bytes_verified=guarded_bytes,FENV_full_snapshots=315,FENV_restores=105,functional_safe_batches=safe_batches,functional_unsafe_batches=unsafe_batches,durable_native_pairs=105,ELF_loads=1,normal_linker_receipts=2,normal_reap=True),
author_cost=dict(wait4_CPU_seconds=parent['wait4_usage']['CPU_seconds'],launcher_CPU_seconds=parent['launcher_own_usage']['CPU_seconds'],total_CPU_seconds=cost,fork_wall_seconds=parent['child_group_wall_seconds'],launcher_wall_seconds=parent['launcher_total_wall_seconds'],worker_CPU_included_not_added=parent['worker_reported_self_plus_reaped_children_CPU_seconds']),
scope=['Full frozen expected bytes and six guarded before/after images verified for every case, not sampled.','FENV scope is observed MXCSR and x87 control equality, not all possible environments.','Source-defined valid arithmetic counts exclude uninstrumented refusal prefixes and are not hardware instruction counts.','Pure synthetic head ABI functionality only, no actual checkpoint, floating Actor equivalence, NDU or owner/model quality qualification.'],
review_cost=dict(CPU_seconds=time.process_time()-c,wall_seconds=time.monotonic()-w,new_native_ELF_assembler_compiler_reference_model_Actor_DP_training_candidate_calls=0,unmeasured_interactive_reads_not_zero=True))
save(O/'INDEPENDENT_EXECUTION_REVIEW.json',report);save(O/'CASE_BYTE_REVIEW.json',per);save(O/'FROZEN_PIN_REVIEW.json',pins)
print(json.dumps({'review':pin(O/'INDEPENDENT_EXECUTION_REVIEW.json'),'CPU_seconds':report['review_cost']['CPU_seconds'],'author_CPU_seconds':cost,'safe_batches':safe_batches,'unsafe_batches':unsafe_batches},sort_keys=True))

