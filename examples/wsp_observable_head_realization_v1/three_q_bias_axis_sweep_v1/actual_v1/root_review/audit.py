"""Independent one-dimensional interval certificate; does not run the original event sweep."""
import collections,gzip,hashlib,json,os,resource,signal,struct,time
from fractions import Fraction as F
from pathlib import Path
R=Path('/dev/shm/wsp_q_bias_axis_inputs_5177_v1')
OUT=Path('/dev/shm/wsp_axis_interval_root_5177_v1')
checks=products=0
def need(v,k):
 global checks
 checks+=1
 if not v:raise AssertionError(k)
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def read(p,pin):
 b=p.read_bytes();need(ident(b)==pin,'input '+str(p));return b
def save(n,x):
 with (OUT/n).open('x') as f:json.dump(x,f,sort_keys=True,indent=2);f.write('\n')
class Interval:
 def __init__(self,lo,hi,lc=True,hc=True,lw='box',hw='box'):
  self.lo,self.hi,self.lc,self.hc,self.lw,self.hw=lo,hi,lc,hc,lw,hw
  self.constant_impossible=None
 def lower(self,x,closed,w):
  if x>self.lo:self.lo,self.lc,self.lw=x,closed,w
  elif x==self.lo and not closed:self.lc,self.lw=False,w
 def upper(self,x,closed,w):
  if x<self.hi:self.hi,self.hc,self.hw=x,closed,w
  elif x==self.hi and not closed:self.hc,self.hw=False,w
 def empty(self):return self.constant_impossible is not None or self.lo>self.hi or (self.lo==self.hi and not (self.lc and self.hc))
 def contains(self,x):return not self.empty() and (x>self.lo or x==self.lo and self.lc) and (x<self.hi or x==self.hi and self.hc)
 def copy(self):return Interval(self.lo,self.hi,self.lc,self.hc,self.lw,self.hw)
 def record(self):return {'lo':str(self.lo),'hi':str(self.hi),'lower_closed':self.lc,'upper_closed':self.hc,'lower_witness':self.lw,'upper_witness':self.hw,'constant_impossible':self.constant_impossible,'empty':self.empty()}
def first(q,legal):return max(legal,key=lambda a:q[a])
def enforce(B,q,legal,axis,b0,a,uid):
 for k in legal:
  if a==k:continue
  slope=int(a==axis)-int(k==axis)
  c=q[k]-q[a]+slope*b0
  w={'state':uid,'winner':a,'competitor':k,'constant':str(c),'slope':slope}
  closed=a<k
  if slope==1:B.lower(c,closed,w)
  elif slope==-1:B.upper(-c,closed,w)
  elif c>0 or c==0 and not closed:B.constant_impossible=w
def main():
 global products
 t=time.monotonic();cpu=time.process_time()
 resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2);resource.setrlimit(resource.RLIMIT_CPU,(45,45))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0)-{0})})
 signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError('root certificate 60s')));signal.alarm(60)
 save('STARTED.json',{'source':ident(Path(__file__).read_bytes()),'one_attempt':True,'new_model_DP_solver_native':0})
 pins=json.loads((OUT/'PINS.json').read_bytes())
 globals={}
 for k,filename in [('original_manifest','original_manifest.json'),('capture_manifest','capture_manifest.json'),('parent_gzip','fit_53_A.json.gz'),('targetfree_classes','CLASS_MAXIMA.jsonl.gz')]:
  globals[k]=read(R/'global'/filename,pins['global_roles'][k])
 M=json.loads(globals['original_manifest']);H=json.loads(globals['capture_manifest'])
 parent_raw=gzip.decompress(globals['parent_gzip']);A=json.loads(parent_raw)
 canon=json.dumps(A,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
 need(ident(canon)==pins['parent_canonical'],'parent canonical')
 W=[[F(x) for x in row] for row in A['network']['w2'][:3]];b=[F(x) for x in A['network']['b2'][:3]]
 classes=[json.loads(x) for x in gzip.decompress(globals['targetfree_classes']).splitlines()]
 need(len(classes)==3997,'all fixed T5 classes')
 projection_raw=read(OUT/'PROJECTION.json',{'bytes':16536,'sha256':'a15600c041d3cd77eae92ad525e9dc3494101c6c996b477148c0cc2799c59bd8'})
 projection=json.loads(projection_raw)
 members={};positive=[];all_gains_checked=0
 for ordinal,c in enumerate(classes):
  need(c['class_ordinal']==ordinal and c['tick']==5,'class index')
  need(c['common_safe_mask'][c['A_action']],'baseline safe')
  for a,g in enumerate(c['action_gains']):
   if g is None:continue
   need(g['action']==a and sum(map(F,g['unweighted_root_delta_exact'].values()),F(0))/64==F(g['equal64_delta_exact']),'equal64 decomposition')
   if c['common_safe_mask'][a]:
    need(all(F(v)>=0 for v in g['unweighted_root_delta_exact'].values()),'safe root contributions')
    if F(g['equal64_delta_exact'])>0:positive.append((c,a))
    if a==c['A_action']:need(F(g['equal64_delta_exact'])==0,'A gain zero')
   all_gains_checked+=1
  for m in c['members']:
   uid=m['world']+':'+str(m['state_index']);need(uid not in members,'unique T membership');members[uid]=c
 need(len(members)==4529,'all T members')
 wanted=set(members)
 for a in projection['axes']:
  for key in ('lower_witness','upper_witness'):
   if a['domain'][key]!='box':wanted.add(a['domain'][key])
 scores={};states={};masks={};baselines={};allT=set();readids={}
 for split in ('iid','ood'):
  for k in range(16):
   w=f'{split}_{k:02d}';wr=R/'roles'/w
   di=read(wr/'INPUTS.json',M['files']['private/'+w+'/INPUTS.json'])
   fi=read(wr/'FORWARD.json',M['files']['private/'+w+'/FORWARD.json'])
   hb=read(wr/'H49.f64',H['files']['private/'+w+'.H49.f64'])
   d=json.loads(di);f=json.loads(fi);n=len(d['states']);need(len(hb)==n*49*8,'H shape')
   readids[w]={'INPUTS':ident(di),'FORWARD':ident(fi),'H49':ident(hb)}
   for i,s in enumerate(d['states']):
    uid=w+':'+str(i)
    if s['tick']==5:allT.add(uid)
    if uid not in wanted:continue
    hs=struct.unpack_from('<49d',hb,i*49*8);need(hs[48]==1.0,'bias feature')
    hf=list(map(F,hs[:48]));q=[F(0)]
    for j in range(3):
     q.append(sum((W[j][k]*hf[k] for k in range(48)),F(0))+b[j]);products+=48
    q.extend([F(f['scores']['A'][i][4]),F(f['scores']['A'][i][5])])
    legal=[a for a in range(6) if d['masks'][i][a]]
    need(first(q,legal)==f['actions']['A'][i],'reference baseline selected rows')
    scores[uid]=q;states[uid]=s;masks[uid]=legal;baselines[uid]=f['actions']['A'][i]
    if uid in members:
     c=members[uid];need(c['A_action']==baselines[uid] and c['legal_mask']==d['masks'][i],'T class baseline/legality')
 need(allT==set(members) and wanted==set(scores),'complete T and outside witness identities')
 axes=[]
 for ax in projection['axes']:
  j=ax['axis'];b0=b[j-1];B=Interval(b0-F(1,16),b0+F(1,16))
  for side in ('lower','upper'):
   uid=ax['domain'][side+'_witness']
   if uid=='box':continue
   need(states[uid]['tick']!=5,'outside witness')
   enforce(B,scores[uid],masks[uid],j,b0,baselines[uid],uid)
  need(B.lo==F(ax['domain']['lower_exact']) and B.hi==F(ax['domain']['upper_exact']) and B.lc==ax['domain']['lower_closed'] and B.hc==ax['domain']['upper_closed'],'two outside witnesses reconstruct reported interval')
  outside=B.record()
  for uid,c in members.items():
   q=scores[uid];legal=masks[uid]
   if j not in legal:
    need(c['common_safe_mask'][first(q,legal)],'fixed safe action')
    continue
   k=first(q,[a for a in legal if a!=j])
   js,ks=c['common_safe_mask'][j],c['common_safe_mask'][k]
   need(js or ks,'baseline implies at least one possible safe action')
   beta=b0+q[k]-q[j]
   if not js:B.upper(beta,k<j,{'state':uid,'safe_winner':k,'unsafe_axis':j,'reason':'T_common_safe'})
   if not ks:B.lower(beta,j<k,{'state':uid,'safe_winner':j,'unsafe_competitor':k,'reason':'T_common_safe'})
  need(B.contains(b0),'A remains feasible after necessary safety constraints')
  proofs=[];unresolved=[]
  for c,a in positive:
   J=B.copy()
   for m in c['members']:
    uid=m['world']+':'+str(m['state_index'])
    enforce(J,scores[uid],masks[uid],j,b0,a,uid)
   record={'class':c['C_sha256'],'class_ordinal':c['class_ordinal'],'target_action':a,'gain':c['action_gains'][a]['equal64_delta_exact'],'member_count':len(c['members']),'necessary_interval':J.record()}
   proofs.append(record)
   if not J.empty():unresolved.append({'class':c['C_sha256'],'action':a})
  axes.append({'axis':j,'outside_necessary_interval':outside,'safe_necessary_interval':B.record(),'strict_positive_class_actions':len(positive),'excluded':len(positive)-len(unresolved),'unresolved':unresolved,'certificates':proofs})
 complete=all(not a['unresolved'] for a in axes)
 proof={'schema':'three-bias-independent-interval-exclusion-v1','axes':axes,'input_roles':readids,'scope':'fixed H and terminal, same R=1/16 and original allstateSafe/T-outside-A/common-C; no event sweep rerun','old_T5_value_and_occupancy_certificate_reused':True}
 save('PRIVATE_CERTIFICATE.json',proof)
 result={'schema':'three-bias-independent-interval-result-v1','status':'ZERO_GAIN_CERTIFIED' if complete else 'INTERVAL_RELAXATION_UNRESOLVED','all_3997_classes_scanned':True,'T_rows':len(members),'selected_score_rows':len(scores),'exact_head_products':products,'positive_class_actions':len(positive),'all_action_gain_records_checked':all_gains_checked,'axes':[{'axis':a['axis'],'excluded':a['excluded'],'unresolved_count':len(a['unresolved'])} for a in axes],'checks':checks,'new_model_DP_LP_native_gradient_calls':0,'original_sweep_rerun':False,'scope':'independent necessary interval proof; no claim outside this fixed reference family','source':ident(Path(__file__).read_bytes()),'certificate':ident((OUT/'PRIVATE_CERTIFICATE.json').read_bytes()),'wall_seconds':time.monotonic()-t,'CPU_seconds':time.process_time()-cpu}
 save('RESULTS.json',result);print(json.dumps(result))
if __name__=='__main__':main()
