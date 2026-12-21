"""Restricted Bellman teacher, exact policy diagnostics and same-J head fit."""
from common import *
import copy

def first_legal(scores,mask):
 need(len(scores)==len(mask)==6 and any(mask),'action shape')
 winner=next(a for a in range(6) if mask[a])
 for a in range(winner+1,6):
  if mask[a] and scores[a]>scores[winner]:winner=a
 return winner
def terminal_best(scores,mask):return first_legal(scores,[bool(mask[a] and a in (0,4,5)) for a in range(6)])
def qvalue(law,i,a,values):
 return law['rewards'][i][a] if a in (0,4,5) else sum((p*(values[ch]-fee) for p,ch,fee in law['edges'][i][a]),F(0))
def optimal(law,terminals,restricted,counter):
 n=law['n'];values=[F(0)]*n;qs=[[None]*6 for _ in range(n)];ties=[None]*n
 for i in range(n-1,-1,-1):
  allowed=[a for a in range(6) if law['masks'][i][a] and (not restricted or a in (1,2,3) or a==terminals[i])]
  for a in allowed:qs[i][a]=qvalue(law,i,a,values)
  values[i]=max(qs[i][a] for a in allowed);ties[i]=[a for a in allowed if qs[i][a]==values[i]]
  counter['oracle_state_updates']+=1;counter['oracle_action_scores']+=len(allowed)
 counter['restricted_oracle_passes' if restricted else 'full_oracle_passes']+=1
 return {'v':values,'q':qs,'ties':ties}
def teacher(laws,forward,masks,counter):
 terminal=[terminal_best(row[:6],mask) for row,mask in zip(forward,masks)]
 out={'terminal':terminal,'laws':{}}
 for lawname,law in laws.items():
  restricted=optimal(law,terminal,True,counter);full=optimal(law,terminal,False,counter)
  need(all(x>=y for x,y in zip(full['v'],restricted['v'])),'full bounds restricted')
  raw=[];aligned=[]
  for i,a0 in enumerate(terminal):
   base=F(float(forward[i][a0]));reward=law['rewards'][i][a0]
   raw.append([restricted['q'][i][a] for a in (1,2,3)])
   aligned.append([None if v is None else base+v-reward for v in raw[-1]])
  out['laws'][lawname]={'restricted':restricted,'full':full,'raw':raw,'aligned':aligned}
 return out
def paths(law,actions,values,counter):
 n=law['n'];calls=[F(0)]*n;cont=[F(0)]*n;fees=[F(0)]*n
 for i in range(n-1,-1,-1):
  a=actions[i];calls[i]=F(1)
  if a in (1,2,3):
   calls[i]+=sum((p*calls[ch] for p,ch,f in law['edges'][i][a]),F(0))
   cont[i]=1+sum((p*cont[ch] for p,ch,f in law['edges'][i][a]),F(0))
   fees[i]=sum((p*(f+fees[ch]) for p,ch,f in law['edges'][i][a]),F(0))
  need(calls[i]-cont[i]==1,'proper terminal-call identity')
 counter['path_count_state_updates']+=n
 occ=[F(0)]*n;occ[0]=F(1);root_fee=F(0);root_terminal=F(0)
 for i in range(n):
  a=actions[i]
  if a in (1,2,3):
   for p,ch,f in law['edges'][i][a]:occ[ch]+=occ[i]*p;root_fee+=occ[i]*p*f
  else:root_terminal+=occ[i]*law['rewards'][i][a]
 need(sum(occ,F(0))==calls[0] and root_fee==fees[0] and root_terminal-root_fee==values[0],'independent root occupancy/fees/value')
 counter['root_occupancy_passes']+=1
 return {'calls':calls,'continuations':cont,'task_fees':fees,'root_occupancy':occ}
def independent_values(rawlaw,masks,actions):
 """Recursive oracle-independent check, rebuilt from raw F64 probability words."""
 from functools import lru_cache
 @lru_cache(None)
 def value(i):
  a=actions[i]
  if a in (0,4,5):return F(float(rawlaw['terminal_rewards'][i][a]))
  items=rawlaw['edges'][i][a-1];den=sum((F(float(r[0])) for r in items),F(0));need(den>0,'independent positive mass')
  return sum((F(float(p))/den*(value(ch)-F(float(fee))) for p,ch,fee in items),F(0))
 return [value(i) for i in range(len(masks))]
def residual_J(np,sets,theta0,delta,lam):
 data=0.0
 for a,d in enumerate(sets):
  r=d['phi']@(theta0[a]+delta[a])-d['y'];data+=0.5*float((d['weight']*r*r).sum())
 return data+0.5*lam*float((delta*delta).sum())
def build_sets(np,case_data,theta0,target):
 sets=[]
 for a in (1,2,3):
  eligible=[d for d in case_data if any(m[a] for m in d['world']['masks'])];worlds=len(eligible);need(worlds>0,'legal examples for each action')
  xx=[];yy=[];ww=[];origins=[]
  for data in eligible:
   ids=[i for i,m in enumerate(data['world']['masks']) if m[a]];n=len(ids)
   for law in LAWS:
    for i in ids:
     xx.append([*data['H'][i],1.0]);yy.append(float(data['teacher']['laws'][law][target][i][a-1]));ww.append(1.0/(2*worlds*n));origins.append([data['case']['ordinal'],law,i,a])
  sets.append({'phi':np.asarray(xx,dtype='<f8'),'y':np.asarray(yy,dtype='<f8'),'weight':np.asarray(ww,dtype='<f8'),'origins':origins,'worlds':worlds})
 return sets
def prepare_statistics(np,sets,lam,ledger):
 statistics=[]
 for data in sets:
  phi,w=data['phi'],data['weight'];raw=phi.T@(w[:,None]*phi);gram=0.5*(raw+raw.T);M=gram+lam*np.eye(49);L=np.linalg.cholesky(M)
  need(M.tobytes()==M.T.copy().tobytes(),'canonical Gram exact stored symmetry')
  ledger.counts['gram_49_constructions']+=1;ledger.counts['cholesky_49_factorizations']+=1
  statistics.append({'M':M,'L':L,'raw_gram':raw,'canonical_gram':gram,'raw_gram_max_antisymmetry':float(np.max(np.abs(raw-raw.T))),'raw_gram_sha256':pin(raw.tobytes())['sha256'],'canonical_gram_sha256':pin(gram.tobytes())['sha256'],'canonical_M_sha256':pin(M.tobytes())['sha256'],'condition2':float(np.linalg.cond(M)),'numeric_rank':int(np.linalg.matrix_rank(phi))})
 return statistics
def closed(np,sets,theta0,lam,ledger,statistics=None):
 if statistics is None:statistics=prepare_statistics(np,sets,lam,ledger)
 delta=np.empty((3,49),dtype='<f8');stats=[]
 for a,data in enumerate(sets):
  phi,w,y=data['phi'],data['weight'],data['y'];residual=y-phi@theta0[a]
  M=statistics[a]['M'];L=statistics[a]['L']
  g=phi.T@(w*residual);delta[a]=np.linalg.solve(L.T,np.linalg.solve(L,g))
  ledger.counts['closed_RHS_49']+=1;ledger.counts['numpy_solves_on_cholesky_factors_49']+=2
  err=M@delta[a]-g;scale=np.linalg.norm(M,ord=np.inf)*np.linalg.norm(delta[a],ord=np.inf)+np.linalg.norm(g,ord=np.inf)
  stats.append({**statistics[a],'g':g,'residual_inf':float(np.max(np.abs(err))),'scaled_backward_error':float(np.max(np.abs(err))/scale if scale else 0)})
 return delta,stats

def quadratic_diagnostics(np,sets,theta0,delta,lam,stats):
 explicit=residual_J(np,sets,theta0,delta,lam);quadratic=residual_J(np,sets,theta0,np.zeros_like(delta),lam);errors=[]
 for a,d in enumerate(sets):
  M,g=stats[a]['M'],stats[a]['g'];v=delta[a]
  quadratic+=0.5*float(v@M@v)-float(g@v)
  direct=d['phi'].T@(d['weight']*(d['phi']@(theta0[a]+v)-d['y']))+lam*v
  errors.append(float(np.max(np.abs(direct-(M@v-g)))))
 return {'explicit_F64_J':explicit,'canonical_quadratic_F64_J':quadratic,'J_path_difference':explicit-quadratic,'maximum_gradient_path_difference':max(errors),'bitwise_equivalent_float_paths_claimed':False}

def exact_alias_floor(sets):
 rows=[];total=F(0)
 for a,data in enumerate(sets,1):
  groups={}
  for phi,y,w in zip(data['phi'],data['y'],data['weight']):
   key=phi.tobytes();weight=F(float(w));label=F(float(y));g=groups.setdefault(key,[F(0),F(0),F(0),set(),0])
   g[0]+=weight;g[1]+=weight*label;g[2]+=weight*label*label;g[3].add(label);g[4]+=1
  floor=sum(((g[2]-g[1]*g[1]/g[0])/2 for g in groups.values()),F(0));need(floor>=0,'nonnegative exact within-alias variance')
  total+=floor;rows.append({'action':a,'rows':len(data['y']),'byte_exact_phi_groups':len(groups),'conflicting_label_groups':sum(len(g[3])>1 for g in groups.values()),'data_loss_lower_bound_exact':str(floor),'data_loss_lower_bound_display':float(floor)})
 return {'actions':rows,'total_exact':str(total),'target_and_weight_scope':'exact rationals of actual F64 training labels/weights','applies_to_any_deterministic_output_on_identical_phi':True,'common_optimal_action_or_shared_parameter_infeasibility_claimed':False,'signed_zero_key_separation_can_weaken_bound':True}
def adam(np,torch,sets,theta0,lam,ledger,steps=1000):
 data=[(torch.tensor(d['phi'],dtype=torch.float64),torch.tensor(d['y'],dtype=torch.float64),torch.tensor(d['weight'],dtype=torch.float64)) for d in sets]
 base=torch.tensor(theta0,dtype=torch.float64);delta=torch.nn.Parameter(torch.zeros_like(base));opt=torch.optim.Adam([delta],lr=.01,betas=(.9,.999),eps=1e-8,weight_decay=0)
 losses=[]
 for step in range(steps+1):
  opt.zero_grad(set_to_none=True);loss=0.5*lam*(delta*delta).sum()
  for a,(phi,y,w) in enumerate(data):
   r=phi@(base[a]+delta[a])-y;loss=loss+0.5*(w*r*r).sum()
  ledger.counts['Adam_head_objective_forwards']+=1;ledger.counts['Adam_legal_row_predictions']+=sum(len(y) for _,y,_ in data)
  need(torch.isfinite(loss).item(),'finite Adam objective');losses.append(float(loss.detach()))
  if step<steps:
   loss.backward();need(torch.isfinite(delta.grad).all().item(),'finite true head gradient');opt.step();ledger.counts['Adam_backward_steps']+=1;ledger.counts['Adam_parameter_updates']+=1
 return delta.detach().numpy().copy(),losses
