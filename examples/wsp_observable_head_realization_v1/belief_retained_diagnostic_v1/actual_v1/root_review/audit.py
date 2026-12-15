"""Independent exact substitution of retained Belief certificates, without producer imports."""
import collections,gzip,hashlib,json,os,resource,signal,struct,time,zipfile
from fractions import Fraction as F
from pathlib import Path
ROOT=Path('/dev/shm/wsp_belief_root_review_5177_v1')
I=Path('/dev/shm/wsp_belief_diagnostic_inputs_5177_v1')
O=Path('/dev/shm/wsp_belief_diagnostic_execution_5177_v1')
checks=0
def need(v,k):
 global checks
 checks+=1
 if not v: raise AssertionError(k)
def digest(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def word(x):return struct.pack('<d',float(x)).hex()
def cb(p,s):
 return json.dumps(['fit53-nongru-belief-information-v1','a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2',6,[s['tick'],[[k,[word(v) for v in p[k]]] for k in ('duration','drive','reliability')],word(p['prior_distance']),[[t['observation_tick'],t['observation'],word(t['reliability'])] for t in s['history']]]],separators=(',',':'))
def terminal_action(d,f,i):
 legal=[a for a in range(6) if d['masks'][i][a]]
 a=max(legal,key=lambda a:f['scores']['A'][i][a])
 need(a==f['actions']['A'][i],'first-index action')
 return a
def loadmember(z,n,pin):
 b=z.read(n);need(digest(b)==pin,'member '+n);return json.loads(b)
def signed(v):return 'positive' if v>0 else 'negative' if v<0 else 'zero'
def main():
 start=time.monotonic();cpu=time.process_time()
 resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2);resource.setrlimit(resource.RLIMIT_CPU,(30,30))
 os.sched_setaffinity(0,{min(os.sched_getaffinity(0)-{0})})
 signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError('45s audit bound')))
 signal.alarm(45)
 source=digest(Path(__file__).read_bytes())
 pack=json.loads((ROOT/'PUBLIC.json').read_bytes())
 pub={}
 for row in pack['files']:
  need(digest(row['content'].encode())=={'bytes':row['bytes'],'sha256':row['sha256']},'public payload')
  n=row['path'].split('/actual_v1/',1)[1];need(n not in pub,'public unique')
  pub[n]=row['content']
 R=json.loads(pub['evidence/RESULTS.json'])
 need(digest(pub['evidence/RESULTS.json'].encode())=={'bytes':8224,'sha256':'43dd6b7dfac0842e664bfa2b43458964cc881e34249d8ecea8e81e0e31f46cf7'},'RESULTS pin')
 owner=json.loads(pub['owner/OWNER_RECEIPT.json'])
 need(owner['accepted'] and owner['child_exit_code']==0 and owner['child_reaped'] and owner['child_interval_seconds']<=60,'owner actual')
 need(owner['source_seal_sha256']=='7b77266ae9a06bcbdb545327bfbd0c981bc2b5ca48e6911d7a148df2a2b32ce3','source seal')
 for rec in owner['original_logs']:need(digest(pub['owner/'+rec['path']].encode())=={'bytes':rec['bytes'],'sha256':rec['sha256']},'owner log')
 manifest_raw=(I/'MANIFEST.json').read_bytes()
 need(digest(manifest_raw)=={'bytes':36040,'sha256':'037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30'},'original manifest')
 M=json.loads(manifest_raw)
 need(digest((I/'PRIVATE_ORIGINALS.zip').read_bytes())==M['archives']['PRIVATE_ORIGINALS.zip'],'original ZIP')
 newzip=O/'retention_v1/PRIVATE_ORIGINALS.zip'
 need(digest(newzip.read_bytes())=={'bytes':991402,'sha256':'f5e98c67ad05d360812456fcc8416a4b3e5b417f5093aa1be9974f7a50c7d15a'},'diagnostic ZIP')
 data={};forwards={};allmembers=set();eligible=set()
 metrics=('returned_belief','returned_logit','teacher_learned','teacher_independent')
 with zipfile.ZipFile(I/'PRIVATE_ORIGINALS.zip') as z:
  for split in ('iid','ood'):
   for k in range(16):
    w=f'{split}_{k:02d}'
    data[w]=loadmember(z,'private/'+w+'/INPUTS.json',M['files']['private/'+w+'/INPUTS.json'])
    forwards[w]=loadmember(z,'private/'+w+'/FORWARD.json',M['files']['private/'+w+'/FORWARD.json'])
    d=data[w]
    for i,s in enumerate(d['states']):
     allmembers.add((w,i))
     if s['tick']==5 and d['masks'][i][1] and d['masks'][i][3]:eligible.add((w,i))
 with zipfile.ZipFile(newzip) as z:
  need(len(z.infolist())==33 and len(set(z.namelist()))==33,'private exact33')
  raw=gzip.decompress(z.read('evidence/private/CLASS_DIAGNOSTICS.jsonl.gz'))
  need(digest(raw)=={'bytes':R['private_class_certificate']['logical_bytes'],'sha256':R['private_class_certificate']['logical_sha256']},'class logical digest')
  rows=[json.loads(x) for x in raw.splitlines()]
  need(rows.pop(0)['schema']=='retained-belief-class-diagnostics-v1','class header')
  seen=set();summary={k:collections.Counter() for k in metrics};ranges={k:F(0) for k in metrics};multi=0;largest=0
  for ordinal,row in enumerate(rows):
   need(row['ordinal']==ordinal and hashlib.sha256(row['CB'].encode()).hexdigest()==row['CB_sha256'],'class identity')
   members=[tuple(v) for v in row['members']]
   need(bool(members) and not (set(members)&seen) and len(set(members))==len(members),'class partition')
   seen.update(members);multi+=len(members)>1;largest=max(largest,len(members))
   values={k:[] for k in metrics}
   for w,i in members:
    d=data[w];f=forwards[w]
    need(cb(d['public'],d['states'][i])==row['CB'],'physical information binding')
    values['returned_belief'].append(f['returned_belief']['A'][i])
    values['returned_logit'].append(f['returned_logit']['A'][i])
    for law in ('learned','independent'):values['teacher_'+law].append(d['raw'][law]['posterior'][i])
   for k in metrics:
    v=values[k];q=list(map(F,v));lo=min(q);hi=max(q);t=row['metrics'][k];nw=len(set(map(word,v)))
    need(F(t['minimum_exact'])==lo and F(t['maximum_exact'])==hi and F(t['range_exact'])==hi-lo,'class exact extrema')
    need(t['distinct_F64_words']==nw,'class word cardinality')
    need(tuple(t['first_minimum_member'])==members[q.index(lo)] and tuple(t['first_maximum_member'])==members[q.index(hi)],'class witness')
    summary[k]['exact_value_invariant_classes']+=lo==hi;summary[k]['word_invariant_classes']+=nw==1
    summary[k]['varying_classes']+=hi>lo;ranges[k]=max(ranges[k],hi-lo)
  need(seen==allmembers and len(seen)==15066 and len(rows)==4986,'complete partition')
  need(multi==3432 and largest==21,'multiplicity')
  for k in metrics:
   for t,n in summary[k].items():need(R['information_classes']['metrics'][k][t]==n,'aggregate class '+k+t)
   need(F(R['information_classes']['metrics'][k]['maximum_range_exact'])==ranges[k],'aggregate range')
  pairseen=set();group={};positives=set();diffset=set();pair_total=0;edge_total=0
  for w,d in data.items():
   f=forwards[w];pr=gzip.decompress(z.read('evidence/private/PAIRS_'+w+'.jsonl.gz'))
   wr=json.loads(pub['evidence/worlds/'+w+'.json'])
   need(digest(pr)=={'bytes':wr['private_pair_certificate']['logical_bytes'],'sha256':wr['private_pair_certificate']['logical_sha256']},'pair logical digest')
   pairs=[json.loads(x) for x in pr.splitlines()]
   need(pairs.pop(0)['schema']=='retained-WAIT-REPAIR-last-step-pairs-v1','pair header')
   for r in pairs:
    i=r['state'];law=r['law_evaluator_only'];key=(w,i,law)
    need(key not in pairseen and (w,i) in eligible,'pair identity')
    pairseen.add(key);pair_total+=1;rawlaw=d['raw'][law]
    need(r['pair_status']=='PAIRED_COMMON_COMPLETION' and not r['reasons'],'resolved pairing')
    need(set(r['WAIT'])==set(r['REPAIR'])=={'none'},'actual observed completion is none')
    child=[];totals=[]
    for label,a in (('WAIT',1),('REPAIR',3)):
     row=r[label]['none'];edges=rawlaw['edges'][i][a-1]
     need(len(edges)==1,'one observed branch')
     prob,j,fee=edges[0];edge_total+=1
     need(prob>0 and F(row['raw_probability'])==F(prob) and F(row['p'])==1,'normalized mass')
     need(j==row['child'] and d['states'][j]['tick']==6,'terminal boundary')
     need(d['states'][j]['history']==d['states'][i]['history'] and d['states'][j]['pending'] is None,'no information gained')
     action=terminal_action(d,f,j);need(action==row['action'] and action in (0,4,5),'terminal action')
     p=F(rawlaw['posterior'][j]);reward=F(rawlaw['terminal_rewards'][j][action])
     p_float=rawlaw['posterior'][j]
     expected=F(0) if action==0 else F(1-2*p_float) if action==4 else F(2*p_float-1)
     need(reward==expected,'stored binary64 terminal reward')
     need(F(row['posterior'])==p and row['posterior_word']==word(p_float) and F(row['reward'])==reward and F(row['fee'])==F(fee),'pair raw values')
     eta=F(d['states'][j]['charges'])-F(d['states'][i]['charges'])-F(fee)
     need(F(row['charge_eta'])==eta,'charge rounding eta')
     totals.append((reward,F(fee)));child.append((j,action,p))
    need(cb(d['public'],d['states'][child[0][0]])==cb(d['public'],d['states'][child[1][0]]) and child[0][2]==child[1][2],'same information/posterior')
    dr=totals[1][0]-totals[0][0];df=totals[1][1]-totals[0][1];dv=dr-df
    need(F(r['REPAIR_minus_WAIT_reward_exact'])==dr and F(r['REPAIR_minus_WAIT_stored_fee_exact'])==df and F(r['REPAIR_minus_WAIT_primary_exact'])==dv,'value decomposition')
    gkey=w[:3]+'/'+law
    g=group.setdefault(gkey,{'parents':0,'delta_fee_signs':collections.Counter(),'delta_reward_signs':collections.Counter(),'delta_primary_signs':collections.Counter(),'different_submit_directions':0})
    g['parents']+=1
    for name,val in (('delta_fee_signs',df),('delta_reward_signs',dr),('delta_primary_signs',dv)):g[name][signed(val)]+=1
    g['different_submit_directions']+=child[0][1]!=child[1][1]
    if dv>0:positives.add((w,i))
    if child[0][1]!=child[1][1]:diffset.add((w,i))
  need(pairseen=={(w,i,law) for w,i in eligible for law in ('learned','independent')},'complete pair coverage')
  need(len(eligible)==1084 and pair_total==2168 and edge_total==4336,'pair counts')
  for k,g in group.items():
   target=R['last_step_groups'][k]
   for f,v in g.items():
    if isinstance(v,dict):need({s:v[s] for s in ('positive','negative','zero')}==target[f],'group sign counts')
    else:need(v==target[f],'group count')
  need(len(positives)==10 and len(diffset)==13,'unique physical positive and flipped parents')
 result={'schema':'retained-belief-independent-root-audit-v1','status':'PASS','checks':checks,'source':source,
 'classes':4986,'members':15066,'multi_member_classes':3432,'neural_varying_classes':2981,
 'teacher_learned_varying':0,'teacher_independent_varying':0,'paired_unique_parents':1084,
 'paired_law_records':2168,'raw_edge_checks':4336,'unique_positive_REPAIR_parents':10,'unique_terminal_flip_parents':13,
 'original_zip':M['archives']['PRIVATE_ORIGINALS.zip'],'actual_result_sha256':'43dd6b7dfac0842e664bfa2b43458964cc881e34249d8ecea8e81e0e31f46cf7',
 'new_model_forward_DP_solver_native_gradient_calls':0,
 'scope':'independent raw substitution and arithmetic validation, not rerunning diagnostic producer; no policy improvement/rank/bank claim',
 'wall_seconds':time.monotonic()-start,'CPU_seconds':time.process_time()-cpu}
 (ROOT/'RESULT.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps(result))
if __name__=='__main__':main()
