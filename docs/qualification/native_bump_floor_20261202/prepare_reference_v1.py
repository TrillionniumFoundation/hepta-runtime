# Independent Fraction qualification for one previously consumed graph.
# No neural forward, optimizer, native binary call, new world, or private path assumption.
import hashlib,io,json,math,pathlib,resource,struct,sys,tarfile,time,zipfile
from fractions import Fraction as F
Q=pathlib.Path(sys.argv[1]); OUTER=pathlib.Path(sys.argv[2]); OLD=pathlib.Path(sys.argv[3])
PLAN_SHA='af16ace56811b01d6d007666187c166efc6e72d1714e6d07f65ecaf4ba276971'
INNER_SHA='0cb89f44ea24b30ee5ec83d1b396c3a5a70e470cdb3ffb83f9e0623aaa3c7c48'
OLD_SHA='6b0e0379893d00e580a254671e02396fcebe7df4da771fb0a35db62b7e410102'
OLD_REQUEST_SHA='576026899d6d51d0d0ce1cded1bc8183aa327f8d6051cf666e5f5178bb28b205'
FEATURE='hepta.renewal.bound-supplied-x85.native-hidden.v1';HEAD='hepta.renewal.sum49-separated.native-exp.first-index.v1'
FLOOR='hepta.renewal.exact-dyadic-baseline-plus-z.v1';MASK='fixed_b_whole_q_cover_v1'
BINDING='hepta.weight.native-bump-floor.x85-models-z.v1';NUMERIC='hepta.weight.native-bump-floor.numeric-profile.v1'
START=time.perf_counter();CPU=time.process_time();RESULT={'schema':'hepta.weight.bump-floor.fraction-reference.v1','status':'STARTED','native_calls':0,'neural_forward_calls':0,'new_worlds':0,'reference_baseline_dp':0,'complete_action_sweeps':0}
def sha(b):return hashlib.sha256(b).hexdigest()
def encode(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def framed(domain,parts):
 d=domain.encode();b=struct.pack('<Q',len(d))+d+struct.pack('<Q',len(parts))
 for p in parts:b+=struct.pack('<Q',len(p))+p
 return sha(b)
def canonical(x):
 if x==0:return {'coefficient_hex':'0','exponent':0}
 n=x.numerator;d=x.denominator;assert d&(d-1)==0
 low=(abs(n)&-abs(n)).bit_length()-1
 return {'coefficient_hex':('-' if n<0 else '')+format(abs(n)>>low,'x'),'exponent':low-(d.bit_length()-1)}
def parse_wire(raw):
 pos=0
 def take(n):
  nonlocal pos
  b=raw[pos:pos+n];assert len(b)==n;pos+=n;return b
 def u32():return struct.unpack('<I',take(4))[0]
 def fraction():return F.from_float(struct.unpack('<d',take(8))[0])
 assert take(8)==b'HNDAG001';n=u32();initial=u32();policies=take(1)[0];assert take(3)==b'\0'*3 and policies==1
 order=[u32() for _ in range(n)];assert sorted(order)==list(range(n))
 nodes=[]
 for i in range(n):
  tick,mask=take(2);assert take(2)==b'\0'*2
  terminal=[fraction() for _ in range(6)];edges=[]
  for _ in range(3):
   count=take(1)[0];assert take(3)==b'\0'*3
   edges.append([(fraction(),u32(),fraction()) for _ in range(count)])
  nodes.append({'tick':tick,'mask':mask,'terminal':terminal,'edges':edges})
 actions=list(take(n));assert pos==len(raw)
 return nodes,order,initial,actions
def action_value(nodes,i,a,values):
 if a in (0,4,5):return nodes[i]['terminal'][a]
 return sum((p*(values[j]-fee) for p,j,fee in nodes[i]['edges'][a-1]),F(0))
def exact_rows(rows):return [[None if x is None else canonical(x) for x in row] for row in rows]
def first_argmax(row,mask):
 selected=0
 for a in range(1,6):
  if mask>>a&1 and row[a]>row[selected]:selected=a
 return selected
try:
 assert sha((Q/'PLAN_v1.json').read_bytes())==PLAN_SHA
 assert sha(OLD.read_bytes())==OLD_SHA
 with tarfile.open(OLD) as t:
  original_request=t.extractfile('actual_v1/KEEP_NOOP.request.json').read();assert sha(original_request)==OLD_REQUEST_SHA
  request=json.loads(original_request);prior=json.load(t.extractfile('actual_v1/KEEP_NOOP_01_candidate.stdout.json'))
 checkpoint=bytes.fromhex(request['parent']['bytes_hex']);assert sha(checkpoint)==request['parent']['sha256']=='cce6d9e9a1b9a2f17c2fbe3668fedccdaba6de3499d32bb3bd737c656efd9c1b'
 assert request['parent']==request['anchor'];gate=request['gate'];raw=bytes.fromhex(gate['graph_wire_hex'])
 assert sha(raw)==gate['graph_sha256']=='107d4bb31420d757c37bf62a70c540acf436e6edd8525fe235d9657ec6ac2e27'
 with zipfile.ZipFile(OUTER) as z:inner=z.read('original/09_IID_000.zip')
 assert sha(inner)==INNER_SHA
 with zipfile.ZipFile(io.BytesIO(inner)) as z:
  pins=json.loads(z.read('MEMBER_SHA256.json'));needed=['ORIGINAL_H.f64le','ORIGINAL_KEEP_actions.i64le','ORIGINAL_KEEP_logits.f64le','ORIGINAL_KEEP_scores.f64le','X.f64le'];members={}
  for name in needed:
   b=z.read(name);assert sha(b)==pins[name]['sha256'] and len(b)==pins[name]['bytes'];members[name]=b
 nodes,order,initial,policy=parse_wire(raw);n=len(nodes);assert n==803
 assert sum(len(e) for node in nodes for e in node['edges'])==858
 assert bytes.fromhex(gate['feature_f64_le_hex'])==members['X.f64le']
 assert policy==list(struct.unpack('<'+'q'*n,members['ORIGINAL_KEEP_actions.i64le']))
 assert prior['gate']['parent_actions']==policy
 scores=list(struct.iter_unpack('<6d',members['ORIGINAL_KEEP_scores.f64le']))
 terminal=[first_argmax(row,0x31) for row in scores]
 assert [first_argmax(row,node['mask']) for row,node in zip(scores,nodes)]==policy
 covers=[(node['mask']&14)|(1<<a) for node,a in zip(nodes,terminal)]
 assert all(cover>>a&1 for cover,a in zip(covers,policy))
 # Independent exact arithmetic: Python Fraction decoding + multiplication/sums.
 baseline=[F(0)]*n
 for i in reversed(order):baseline[i]=action_value(nodes,i,policy[i],baseline)
 RESULT['reference_baseline_dp']=1
 keep_q=[[action_value(nodes,i,a,baseline) if node['mask']>>a&1 else None for a in range(6)] for i,node in enumerate(nodes)]
 RESULT['complete_action_sweeps']=1
 selected=None
 for i in order:
  for a in range(6):
   if covers[i]>>a&1 and keep_q[i][a]>baseline[i]:selected=(i,a,keep_q[i][a]-baseline[i]);break
  if selected is not None:break
 assert selected is not None,'predeclared first positive fixed-B advantage absent'
 i,a,advantage=selected;half=advantage/2;z_float=float(half)
 if F.from_float(z_float)>half:z_float=math.nextafter(z_float,-math.inf)
 z_value=F.from_float(z_float);assert 0<z_value<=half and z_value<=4,'predeclared first bump does not fit; no replacement selection'
 z_raw=b''.join(struct.pack('<d',z_float if j==i else 0.) for j in range(n))
 z=[F(0)]*n;z[i]=z_value;floor=[v+b for v,b in zip(baseline,z)]
 ql=[[action_value(nodes,j,a,floor) if node['mask']>>a&1 else None for a in range(6)] for j,node in enumerate(nodes)]
 RESULT['complete_action_sweeps']=2
 margins=[[None if v is None else v-floor[j] for v in row] for j,row in enumerate(ql)]
 safe=[sum(1<<a for a,v in enumerate(row) if v is not None and v>=0) for row in margins]
 fixed=[x&c for x,c in zip(safe,covers)];assert all(fixed),'nonzero predeclared floor lacks sufficient action witness'
 witness=[(m&-m).bit_length()-1 for m in fixed]
 numeric=prior['numeric_profile'];numeric_sha=framed(NUMERIC,[struct.pack('<Q',numeric['mxcsr_control'])]+[struct.pack('<Q',int(numeric[k],16)) for k in ['separated_word','fused_word','underflow_word','tiny_add_word']])
 e={k:gate[k] for k in ['graph_wire_hex','graph_sha256','feature_f64_le_hex','feature_sha256','state_ids','state_order_sha256']}
 assert e['state_order_sha256']==framed('hepta.weight.state-sequence.v1',[x.encode() for x in e['state_ids']])
 e.update({'numeric_profile_sha256':numeric_sha,'z_f64_le_hex':z_raw.hex(),'z_sha256':sha(z_raw),'mask_profile':MASK})
 protected=prior['fixed_noneditable_model_semantics_sha256'];assert protected=='b29cbe29a5783ef86bd8370ad72b3e9f295b048e2f51593ec1fa389b8ab0076d'
 e['feature_binding_sha256']=framed(BINDING,[x.encode() for x in [FEATURE,HEAD,FLOOR,MASK,request['parent']['sha256'],request['anchor']['sha256'],protected,e['graph_sha256'],e['state_order_sha256'],e['feature_sha256'],e['z_sha256'],numeric_sha]]+[struct.pack('<Q',n)])
 new={'operation':'compile_neuron_charge244_bump_floor','baseline':request['parent'],'anchor':request['anchor'],'evidence':e}
 trace=b''.join(members['ORIGINAL_KEEP_logits.f64le'][j*32:(j+1)*32]+members['ORIGINAL_KEEP_scores.f64le'][j*48:(j+1)*48] for j in range(n))
 trace_sha=framed('hepta.weight.frozen-hidden.logits4-scores6.f64-le.v1',[trace]);assert trace_sha==prior['gate']['parent_logit_score_trace_sha256']
 assert sha(members['ORIGINAL_H.f64le'])==prior['gate']['parent_hidden_f64_le_sha256']
 model=json.loads(checkpoint)['network'];trunk=struct.pack('<'+'d'*(48*85+48),*[x for row in model['w1'] for x in row],*model['b1'])
 head=struct.pack('<'+'d'*196,*[x for row,b in zip(model['w2'],model['b2']) for x in [*row,b]])
 expected={'baseline_values':[canonical(v) for v in baseline],'floor_values':[canonical(v) for v in floor],'action_values':exact_rows(ql),'action_margins':exact_rows(margins),'legal_action_masks':[x['mask'] for x in nodes],'safe_action_masks':safe,'fixed_b_whole_q_action_cover':covers,'safe_fixed_b_action_masks':fixed,'baseline_actions':policy,'witness_action_by_state':witness,'fixed_terminal_winners':terminal,
  'terminal_score_words_order_0_4_5':[[f'{struct.unpack_from("<Q",members["ORIGINAL_KEEP_scores.f64le"],j*48+a*8)[0]:016x}' for a in [0,4,5]] for j in range(n)],
  'belief_logit_words':[f'{struct.unpack_from("<Q",members["ORIGINAL_KEEP_logits.f64le"],j*32+24)[0]:016x}' for j in range(n)],'native_hidden_f64_le_sha256':sha(members['ORIGINAL_H.f64le']),'baseline_logit_score_trace_sha256':trace_sha,'baseline_complete_trunk_f64_le_sha256':sha(trunk),'baseline_head_f64_le_sha256':sha(head),'fixed_b49_f64_le_sha256':sha(head[147*8:]),
  'work':{'hidden_forward_rows':n,'head_forward_rows':n,'exact_policy_evaluations':1,'policy_selected_action_rows':n,'policy_selected_edge_terms':sum(len(nodes[j]['edges'][a-1]) for j,a in enumerate(policy) if a in [1,2,3]),'exact_bump_additions':n,'safe_action_rows':sum(x['mask'].bit_count() for x in nodes),'safe_edge_terms':858,'gradient_steps':0,'optimizer_steps':0,'new_worlds':0,'candidate_materializations':0}}
 for name,b in [('ACTUAL.request.private.json',encode(new)),('REFERENCE.private.json',encode(expected)),('ORIGINAL_H.f64le',members['ORIGINAL_H.f64le'])]:(Q/name).write_bytes(b)
 RESULT.update({'status':'PASS','states':n,'edges':858,'selection_state_index':i,'selection_action':a,'selected_z_word':f'{struct.unpack("<Q",struct.pack("<d",z_float))[0]:016x}','selected_advantage':canonical(advantage),'selected_z':canonical(z_value),'all_fixed_b_safe_masks_nonempty':True,'positive_bumps':1,'exact_scalar_comparisons_planned':2*n+2*expected['work']['safe_action_rows'],
 'request':{'bytes':(Q/'ACTUAL.request.private.json').stat().st_size,'sha256':sha((Q/'ACTUAL.request.private.json').read_bytes())},'reference':{'bytes':(Q/'REFERENCE.private.json').stat().st_size,'sha256':sha((Q/'REFERENCE.private.json').read_bytes())},'original_input_inner_zip_sha256':INNER_SHA,'retained_transaction_archive_sha256':OLD_SHA,'plan_sha256':PLAN_SHA,'native_quality_evaluations':0})
except Exception as ex:
 RESULT['status']='FAILED';RESULT['error']=str(ex);raise
finally:
 RESULT['cpu_seconds']=time.process_time()-CPU;RESULT['wall_seconds']=time.perf_counter()-START
 (Q/'REFERENCE_RESULT_v1.json').write_bytes(encode(RESULT));print(json.dumps(RESULT,sort_keys=True))
