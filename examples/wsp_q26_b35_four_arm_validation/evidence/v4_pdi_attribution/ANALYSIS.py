"""Single stored-evidence OOD attribution; no model or value-DP rerun."""
from pathlib import Path
from fractions import Fraction as F
import ast,datetime,gzip,hashlib,io,json,math,os,struct,sys,zipfile
P=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery')
O=P/'four_arm_v4_causal_attribution_20261214_v1'
NAMES=('STOP','WAIT','READ','REPAIR','SUBMIT_0','SUBMIT_1')
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)
def dig(x):return sha(canon(x).encode())
def dump(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def out(n,b):
 with (O/n).open('xb') as f:f.write(b)
def arc(p,s,h):
 b=p.read_bytes()
 if len(b)!=s or sha(b)!=h:raise ValueError('fixed archive identity')
 return zipfile.ZipFile(io.BytesIO(b))
def array(z,name,shape,dtype):
 r=z.read(name+'.npy')
 if r[:6]!=b'\x93NUMPY':raise ValueError('npy magic')
 if r[6:8]==b'\x01\x00':k=10;n=struct.unpack('<H',r[8:10])[0]
 elif r[6:8]==b'\x02\x00':k=12;n=struct.unpack('<I',r[8:12])[0]
 else:raise ValueError('npy version')
 h=ast.literal_eval(r[k:k+n].decode('latin1'));body=r[k+n:]
 if h!={'descr':dtype,'fortran_order':False,'shape':shape} or len(body)!=math.prod(shape)*8:raise ValueError('cached array schema')
 rows=list(struct.iter_unpack('<'+('d' if dtype=='<f8' else 'q')*shape[-1],body))
 if dtype=='<f8' and any(not math.isfinite(v) for row in rows for v in row):raise ValueError('finite words')
 return rows
def value(x):return {'exact':str(x),'rounded':float(x)}
def project(s):return {k:s[k] for k in ('tick','budget','broken','charges','elapsed','pending')}|{'history_count':len(s['history']),'observation_ticks':[x['observation_tick'] for x in s['history']]}
os.umask(0o077);O.mkdir(mode=0o700,parents=False,exist_ok=False)
source=sys.stdin.read();out('ANALYSIS.py',source.encode())
cost=dict(model_calls=0,hidden_audits=0,LP_calls=0,native_calls=0,new_value_DP_passes=0,new_policy_occupancy_passes=0,cached_scalar_arrays_decoded=0,cached_value_files_read=0,state_advantages_computed=0,PDI_identities_checked=0,candidate_writes=0)
try:
 z4=arc(P/'q26_b35_four_arm_science_attempt_v3/four_arm_evidence_private.zip',1188391,'0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2')
 z30=arc(Path('/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip'),440923,'3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f')
 z32=arc(P/'wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip',606632,'7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a')
 graph=json.loads(gzip.decompress(z30.read('private/GRAPH_1.json.gz')));states=graph['states'];legal=graph['action_map'];n=len(states)
 if n!=545 or any(ids!=sorted(set(ids)) for ids in legal):raise ValueError('fixed legal order')
 with zipfile.ZipFile(io.BytesIO(z30.read('private/WORLD_1.npz'))) as z:A=array(z,'scores',(545,6),'<f8')
 with zipfile.ZipFile(io.BytesIO(z32.read('private/CANDIDATE_FORWARD.npz'))) as z:Q=array(z,'scores',(1004,6),'<f8')[459:]
 with zipfile.ZipFile(io.BytesIO(z4.read('private/NEW_FORWARD.npz'))) as z:
  coords=array(z,'arm_world_state',(2008,3),'<i8');ns=array(z,'scores',(2008,6),'<f8')
 cost['cached_scalar_arrays_decoded']=4
 if coords!=[(a,w,i) for w,nw in ((0,459),(1,545)) for a in (0,1) for i in range(nw)]:raise ValueError('forward coordinate order')
 B=[r for c,r in zip(coords,ns) if c[:2]==(0,1)];QB=[r for c,r in zip(coords,ns) if c[:2]==(1,1)]
 scores={'A':A,'Q26':Q,'B35':B,'Q26_B35':QB}
 acts={a:[max(legal[i],key=lambda k:r[k]) for i,r in enumerate(rs)] for a,rs in scores.items()}
 for i in range(n):
  if A[i][:4]!=B[i][:4] or Q[i][:4]!=QB[i][:4] or A[i][4:]!=Q[i][4:] or B[i][4:]!=QB[i][4:]:raise ValueError('retained score components')
 def sr(i):
  answer={}
  for arm,rows in scores.items():
   r=rows[i];c=max((a for a in legal[i] if a<4),key=lambda a:r[a]);t=max((a for a in legal[i] if a>=4),key=lambda a:r[a])
   answer[arm]={'action':acts[arm][i],'action_name':NAMES[acts[arm][i]],'best_nonterminal_name':NAMES[c],'best_nonterminal_score':r[c],'best_terminal_name':NAMES[t],'best_terminal_score':r[t],'terminal_minus_nonterminal':value(F(r[t])-F(r[c])),'score_implied_belief':value((F(r[5])+1)/2),'stored_scores_hex':[x.hex() for x in r]}
  return answer
 report={'schema':'four-arm-v4-stored-evidence-PDI-v1','world_id':graph['world_id'],'states':545,'scope':'existing normalized finite laws and cached values/occupancy; no model/value DP rerun','action_names':NAMES,'action_source_sha256':'51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5','source_result_sha256':'c1c80fb34f90910fa391559322b8a4844577bfed452bac8137eb575ffbfb304e','root_state':project(states[0]),'root_scores':sr(0),'laws':{}}
 private={'states':states,'laws':{}}
 for law in ('learned','independent'):
  cache=json.loads(gzip.decompress(z4.read('private/VALUES_1_'+law+'.json.gz')));cost['cached_value_files_read']+=1
  pub=json.loads(z4.read('evidence/WORLD_1_'+law+'.json'))
  v={a:list(map(F,x)) for a,x in cache['values']['normalized'].items()};d={a:list(map(F,x)) for a,x in cache['occupancy'].items()}
  if cache['actions']!=acts:raise ValueError('cached actual policy')
  for a in scores:
   if len(v[a])!=545 or len(d[a])!=545 or dig([str(x) for x in v[a]])!=pub['arms'][a]['normalized_value']['exact_vector_sha256']:raise ValueError('cached value identity')
   if dig([str(x) for x in d[a]])!=pub['arms'][a]['occupancy']['candidate_occupancy_sha256']:raise ValueError('cached occupancy identity')
  if acts['B35'][0] not in (0,4,5) or d['B35'][0]!=1 or any(d['B35'][1:]):raise ValueError('B immediate termination')
  point=graph['graphs'][law]['normalized_point_graph'];raw=graph['graphs'][law]['raw_edges']
  incoming=[[] for _ in range(545)];rows=[];terms=[]
  for i,a in enumerate(acts['Q26_B35']):
   pa=point[i][legal[i].index(a)]
   if pa['reward_lower']!=pa['reward_upper']:raise ValueError('point reward')
   fee=F(0);following=F(0)
   if a in (0,4,5):adv=F(pa['reward_lower'])-v['Q26'][i]
   else:
    edges=[(F(float.fromhex(p)),int(j),F(float.fromhex(c))) for p,j,c in raw[i][a-1]];mass=sum((p for p,_,_ in edges),F(0))
    if mass<=0:raise ValueError('positive normalized row')
    for pp,j,c in edges:
     p=pp/mass
     if p<0 or not i<j<545:raise ValueError('topological edge')
     fee+=p*c;following+=p*v['Q26'][j]
     flow=d['Q26_B35'][i]*p
     if flow>0:incoming[j].append((flow,i,p,c))
    adv=following-fee-v['Q26'][i]
   term=d['Q26_B35'][i]*adv;terms.append(term)
   rows.append({'state_index':i,'action_before':acts['Q26'][i],'action_after':a,'occupancy':str(d['Q26_B35'][i]),'advantage':str(adv),'contribution':str(term),'baseline_value':str(v['Q26'][i]),'expected_baseline_next_value':str(following),'expected_immediate_fee':str(fee)})
   cost['state_advantages_computed']+=1
  delta=v['Q26_B35'][0]-v['Q26'][0]
  if sum(terms,F(0))!=delta:raise ValueError('exact PDI identity')
  cost['PDI_identities_checked']+=1
  def path(target):
   result=[];cur=target
   while cur:
    if not incoming[cur]:raise ValueError('positive-support path')
    flow,parent,p,c=max(incoming[cur],key=lambda x:(x[0],-x[1]))
    result.append({'from':parent,'to':cur,'action_name':NAMES[acts['Q26_B35'][parent]],'probability':value(p),'fee':value(c),'incoming_occupancy_flow':value(flow)});cur=parent
   return list(reversed(result))
  top=sorted((i for i,t in enumerate(terms) if t<0),key=lambda i:(terms[i],i))[:5];tops=[]
  for i in top:
   r=rows[i]
   tops.append({'state_index':i,'state_sha256':dig(states[i]),'state_projection':project(states[i]),'action_before_name':NAMES[r['action_before']],'action_after_name':NAMES[r['action_after']],**{k:value(F(r[k])) for k in ('occupancy','advantage','contribution','baseline_value','expected_baseline_next_value','expected_immediate_fee')},'scores':sr(i),'candidate_support_path':path(i)})
  oq=pub['arms']['Q26']['occupancy'];ob=pub['arms']['Q26_B35']['occupancy']
  dr=F(ob['expected_terminal_reward_exact'])-F(oq['expected_terminal_reward_exact']);df=F(ob['expected_stored_fee_exact'])-F(oq['expected_stored_fee_exact'])
  if dr-df!=delta:raise ValueError('reward-fee contrast')
  report['laws'][law]={'root_delta_QB_minus_Q':value(delta),'terminal_reward_change':value(dr),'stored_fee_change':value(df),'negative_PDI_sum':value(sum((x for x in terms if x<0),F(0))),'positive_PDI_sum':value(sum((x for x in terms if x>0),F(0))),'negative_PDI_states':sum(x<0 for x in terms),'positive_PDI_states':sum(x>0 for x in terms),'zero_PDI_states':sum(x==0 for x in terms),'top_negative':tops,'top_negative_sum':value(sum((terms[i] for i in top),F(0))),'all_contributions_sha256':dig([str(x) for x in terms]),'B_only_root_delta_from_A':value(v['B35'][0]-v['A'][0]),'B_only_root_action':NAMES[acts['B35'][0]],'B_only_root_occupancy_one_all_other_zero':True,'B_only_expected_fee':value(F(pub['arms']['B35']['occupancy']['expected_stored_fee_exact'])),'support_path_rule':'one positive-support path, recursively largest incoming occupancy flow then lowest parent index; not claimed globally most probable','all_545_states_retained':True,'no_new_value_or_occupancy_DP':True}
  private['laws'][law]={'rows':rows}
 report['cost']=cost
 if cost['state_advantages_computed']!=1090 or cost['cached_scalar_arrays_decoded']!=4:raise ValueError('fixed finite attribution budget')
 rb=dump(report);pb=gzip.compress(canon(private).encode(),mtime=0)
 out('PDI_ATTRIBUTION.json',rb);out('PRIVATE_PDI_ROWS.json.gz',pb)
 receipt={'status':'attribution_complete','public_bytes':len(rb),'public_sha256':sha(rb),'private_bytes':len(pb),'private_sha256':sha(pb),'source_sha256':sha(source.encode()),'cost':cost,'immutable_inputs':['0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2','3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f','7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a'],'parent_authorized_one_stored_evidence_analysis':True,'new_optimization':False}
 out('RECEIPT.json',dump(receipt));print(json.dumps({'directory':str(O),**receipt},sort_keys=True),flush=True)
except Exception as e:
 out('FAILURE.json',dump({'exception':type(e).__name__,'message':str(e),'cost':cost}));raise
