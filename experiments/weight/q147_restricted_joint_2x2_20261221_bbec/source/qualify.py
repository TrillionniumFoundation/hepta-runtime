"""Synthetic qualifications only. Does not open any real checkpoint or world."""
from common import *
from mathematics import *
from stages import model_from_delta
from actor_and_guard import ActorRuntime
from evaluate_stage import select_candidate
import copy

def qualification(np,torch,root):
 ledger=Ledger();tests=[];rng=np.random.Generator(np.random.PCG64(701));theta0=rng.normal(0,.01,(3,49)).astype('<f4').astype('<f8')
 sets=[]
 for a in range(3):
  phi=rng.normal(0,.2,(17,49));phi[:,-1]=1;w=np.full(17,1/17);y=phi@theta0[a]+rng.normal(0,.1,17)
  sets.append({'phi':phi,'weight':w,'y':y})
 delta,stats=closed(np,sets,theta0,.001,ledger)
 need(all(s['scaled_backward_error']<5e-13 and s['M'].tobytes()==s['M'].T.copy().tobytes() for s in stats),'symmetric normal equations')
 tests.append('49x49 canonical Gram, Cholesky stationarity and exact stored symmetry')
 trial=rng.normal(0,.01,(3,49));a,j=1,27;eps=1e-6;plus=trial.copy();minus=trial.copy();plus[a,j]+=eps;minus[a,j]-=eps
 fd=(residual_J(np,sets,theta0,plus,.001)-residual_J(np,sets,theta0,minus,.001))/(2*eps)
 d=sets[a];grad=d['phi'].T@(d['weight']*(d['phi']@(theta0[a]+trial[a])-d['y']))+.001*trial[a]
 need(abs(fd-grad[j])<1e-8,'same-J finite-difference gradient');tests.append('direct row-weighted J gradient and penalized bias')
 ad,losses=adam(np,torch,sets,theta0,.001,ledger,steps=40)
 need(ledger.counts['Adam_backward_steps']==40 and residual_J(np,sets,theta0,delta,.001)<=residual_J(np,sets,theta0,ad,.001)+1e-12,'real autograd vs closed same formal J')
 need(quadratic_diagnostics(np,sets,theta0,delta,.001,stats)['maximum_gradient_path_difference']<1e-12,'direct vs canonical objective diagnostics');tests.append('real full-batch Adam backward and explicit/canonical floating-path diagnostics')
 masks=[[True,True,False,False,True,True],[True,False,False,False,True,True]]
 law={'n':2,'masks':masks,'rewards':[(F(0),F(0),F(0),F(0),F(1,8),-F(1,8)),(F(0),F(0),F(0),F(0),F(1,2),-F(1,2))],'edges':[(None,((F(1),1,F(0)),),None,None,None,None),(None,)*6]}
 forward=np.zeros((2,50));forward[:,4]=.75;forward[:,5]=-.75
 teach=teacher({'independent':law,'learned':law},forward,masks,ledger.counts)
 raw=list(forward[0,:6]);raw[1]=float(teach['laws']['independent']['raw'][0][0]);aligned=raw.copy();aligned[1]=float(teach['laws']['independent']['aligned'][0][0])
 need(first_legal(raw,masks[0])==4 and first_legal(aligned,masks[0])==1,'score gauge repairs terminal scale on toy DAG')
 need(first_legal([0]*6,[True]*6)==0,'smallest legal tie');tests.append('restricted DP gauge, fixed terminal and first-index ties')
 rawlaw={'terminal_rewards':[[0,0,0,0,.125,-.125],[0,0,0,0,.5,-.5]],'edges':[[[[1.,1,0.]],[],[]],[[],[],[]]]}
 v=independent_values(rawlaw,masks,[1,4]);pv=paths(law,[1,4],v,ledger.counts)
 need(v[0]==F(1,2) and pv['calls'][0]==2 and v[0]-F(1,8)==F(3,8),'exact improvement and changed call count');tests.append('independent exact recursion and occupancy/path-cost identities')
 other=copy.deepcopy(law);other['rewards'][1]=(F(0),)*4+(F(3,8),-F(3,8));other_opt=optimal(other,[4,4],True,ledger.counts)
 need(teach['laws']['independent']['restricted']['v'][0]!=other_opt['v'][0] and set(teach['laws']['independent']['restricted']['ties'][0])==set(other_opt['ties'][0])=={1},'Q numeric conflict does not imply action conflict');tests.append('two-law numeric-target conflict separated from common optimal actions')
 model={'schema':'joint-policy-v1','family':'analytic','n_grid':31,'public_dimensions':43,'head_dimensions':[85,48,4],'coordinates':np.linspace(-1,1,33).tolist(),'confusion':np.eye(2).tolist(),'core':{'tables':[{'dt':1.,'drive':0.,'matrix':np.eye(33).tolist()}]},'network':{'w1':rng.normal(0,.01,(48,85)).tolist(),'b1':[0.]*48,'w2':np.vstack([theta0[:,:48],np.zeros(48)]).tolist(),'b2':[*theta0[:,48].tolist(),.4]}}
 class SyntheticAssets:
  def __init__(self):self.root=Path(root)
  def input(self,name):
   need(name in ['original_source/legacy_task.py','original_source/joint_task.py','original_source/joint_deploy.py'],'only source read during qualification')
   return (self.root/'inputs'/name).read_bytes()
  def model(self,role):return copy.deepcopy(model)
 synthetic=SyntheticAssets();runtime=ActorRuntime(np,synthetic,ledger)
 public={'duration':[1.]*6,'drive':[0.]*6,'reliability':[.75]*6,'read_price':[.01]*6,'read_delay':[1.]*6,'prior_distance':.25,'latency_price':.01,'repair_price':.02,'failure_probability':.05}
 state={'tick':0,'budget':1,'elapsed':0,'charges':1,'broken':False,'pending':None,'last_symbol':0,'last_reliability':.5,'history':[]}
 nextstate=copy.deepcopy(state);nextstate['tick']=1;toy={'public':public,'states':[state,nextstate]}
 H,forward=runtime.actual(runtime.models['parent'],toy)
 edited,words,actual=model_from_delta(np,runtime.models['parent'],theta0,np.full((3,49),.002))
 hf,act=runtime.head(edited,H,forward,masks);H2,full=runtime.actual(edited,toy)
 need(H.tobytes()==H2.tobytes() and hf.tobytes()==full.tobytes(),'same-body original4x48 replay matches complete original Actor')
 need(q147(np,edited).tobytes()==words.astype('<f8').tobytes(),'F32 exact lift');tests.append('synthetic complete original Actor vs shared-body original4x48 head and actual F32 words')
 guards={arm:{'passed':True,'outer_box_passed':True} for arm in FITS};fitreports={arm:{'actual_delta_L2_squared_exact':'1'} for arm in FITS}
 template={'role':'validation','arms':{arm:{'paired':{law:{'parent':{'negative':0,'root_delta_exact':'0'}} for law in LAWS},'structural':{'all_original_structural_predicates':True,'required_path_failures':[]}} for arm in FITS}}
 vals=[copy.deepcopy(template) for _ in range(16)]
 need(select_candidate(vals,guards,fitreports)['selected']=='parent','zero-value edits must lose to no-op')
 for i,row in enumerate(vals):
  for law in LAWS:
   row['arms']['restricted_raw_ridge']['paired'][law]['parent']['root_delta_exact']=str(2 if (i%2==0)==(law=='independent') else 0)
   row['arms']['restricted_aligned_ridge']['paired'][law]['parent']['root_delta_exact']='3/4'
 need(select_candidate(vals,guards,fitreports)['selected']=='restricted_raw_ridge','min-law world means, not mean of worldwise minima')
 vals[0]['arms']['restricted_raw_ridge']['paired']['learned']['parent']['negative']=1
 need(select_candidate(vals,guards,fitreports)['selected']=='restricted_aligned_ridge','single validation state regression excludes otherwise high root means')
 guards['restricted_aligned_ridge']['passed']=False
 need(select_candidate(vals,guards,fitreports)['selected']=='parent','guard failure and no-op original fallback');tests.append('validation-only selection, exact operator ordering, state floor, original guard and no-op')
 return {'schema':'hepta.q147.restricted2x2.synthetic-qualification.v1','status':'PASS','tests':tests,'synthetic_only':True,'real_checkpoints_or_worlds_read':False,'real_fit_or_real_value_calls':0,'source_only_original_Actor_definitions_read':True,'synthetic_costs':ledger.snapshot()}
