"""Unchanged original Actor, original GEMV head replay, retained exact guard."""
from common import *
import base64,copy,zipfile

class ObserveNumpy:
 def __init__(self,np):self.np=np;self.last=None;self.count=0
 def __getattr__(self,name):return getattr(self.np,name)
 def tanh(self,x):
  out=self.np.tanh(x)
  need(x.shape==(48,) and out.shape==(48,),'analytic body only one48 tanh')
  self.last=out.copy();self.count+=1;return out

class ActorRuntime:
 def __init__(self,np,assets,ledger):
  self.np=np;self.assets=assets;self.ledger=ledger;self.proxy=ObserveNumpy(np)
  sys.path.insert(0,str(assets.root/'original_support'))
  original=load_module('q147_original_actor_support',assets.root/'original_support/actual_actor.py')
  raw={n:assets.input('original_source/'+n) for n in ['legacy_task.py','joint_task.py','joint_deploy.py']}
  self.Actor=original.load_actor(self.proxy,raw,ledger.counts)
  self.core=load_module('q147_original_value_core',assets.root/'inputs/original_source/frozen_value_core.py')
  self.models={a:assets.model(a) for a in BASELINES}
  ref=copy.deepcopy(self.models['parent'])
  for model in self.models.values():self.check_nonQ(model,ref)
  self.parent=self.Actor(self.models['parent']);self.original=original
  original.bind_actor_arrays(np,self.parent,self.models['parent'],ledger.counts)
 def check_nonQ(self,model,ref=None):
  ref=ref if ref is not None else self.models['parent'];x=copy.deepcopy(model)
  x['network']['w2'][:3]=copy.deepcopy(ref['network']['w2'][:3]);x['network']['b2'][:3]=copy.deepcopy(ref['network']['b2'][:3])
  need(canonical(x)==canonical(ref),'all literal non-Q fields fixed')
 def pack(self,pred):return [*pred['q'],pred['belief'],pred['logit'],*pred['mass'],*pred['bank']]
 def actual(self,model,world):
  np=self.np;actor=self.parent if model is self.models['parent'] else self.Actor(model)
  self.original.bind_actor_arrays(np,actor,model,self.ledger.counts)
  n=len(world['states']);H=np.empty((n,48),dtype='<f8');forward=np.empty((n,50),dtype='<f8')
  for i,state in enumerate(world['states']):
   before=self.proxy.count;self.ledger.counts['full_Actor_started']+=1
   pred=actor.predict(world['public'],state);need(self.proxy.count==before+1,'same-call48 observation')
   H[i]=self.proxy.last;forward[i]=self.pack(pred);self.ledger.counts['full_Actor_completed']+=1
  need(np.isfinite(H).all() and np.isfinite(forward).all(),'finite full Actor')
  return H,forward
 def head(self,model,H,parent_forward,masks):
  self.check_nonQ(model);np=self.np;actor=self.Actor(model)
  self.original.bind_actor_arrays(np,actor,model,self.ledger.counts);network=actor.network
  need(network['w2'].shape==(4,48) and network['b2'].shape==(4,),'original head shape')
  forward=parent_forward.copy();actions=[]
  from mathematics import first_legal
  fixed=[0,4,5,*range(6,50)]
  for i,h in enumerate(H):
   # Exact original predict expression split only at the shared body boundary.
   out=network['w2'] @ h + network['b2']
   p=float(actor.sigmoid(out[3]));q=[0.,*out[:3].tolist(),1-2*p,2*p-1]
   forward[i,:6]=q;forward[i,6]=p;forward[i,7]=float(out[3])
   need(forward[i,fixed].tobytes()==parent_forward[i,fixed].tobytes(),'all fixed raw output words retained')
   need(np.isfinite(forward[i]).all(),'finite actual head');actions.append(first_legal(q,masks[i]))
  self.ledger.counts['full_shape_4x48_head_GEMVs']+=len(H)
  self.ledger.counts['first_legal_argmax_rows']+=len(H)
  return forward,actions
 def prepare_laws(self,world):return {k:self.core.prepare_law(world['raw_laws'][k],world['states'],world['masks'],self.ledger.counts) for k in LAWS}
 def value(self,law,actions):return self.core.evaluate(law,actions,self.ledger.counts,pass_cap=4602,state_update_cap=2001584)

def load_original_guard(np,assets,ledger):
 source=assets.root/'original_guard/original_final_source';sys.path.insert(0,str(source))
 loader=load_module('load_shared_problem',source/'load_shared_problem.py')
 checker=load_module('q147_original_exact_final',source/'exact_shared_final.py')
 data={n:checked(assets.root/'original_guard'/n,assets.receipt['input_pins']['guard_'+n]) for n in loader.rational_codec.SHARED_NAMES}
 cp=(assets.root/'provenance/ADMITTED_COMMON_PROTOCOL.json').read_bytes();cr=(assets.root/'provenance/ADMITTED_COMMON_RESULT.json').read_bytes();report=json.loads(cr)['common_report']
 spec={'admitted_common_protocol':{**pin(cp),'base64':base64.b64encode(cp).decode()},'admitted_common_result':{**pin(cr),'base64':base64.b64encode(cr).decode()},'shared_decoder_expected':{'dense_A_sha256':report['A']['sha256'],'dense_rhs_sha256':report['rhs']['sha256'],'identities_canonical_sha256':report['identities_sha256'],'fixed_components':{k:{a:report[k][a] for a in ['bytes','sha256']} for k in ['q0','lower','upper']}}}
 fixed=data['SHARED_PARAMETERS.f64le'];expected=spec['shared_decoder_expected']
 expected['components']={role:pin(data[name]) for role,name in loader.ROLES.items()}
 expected['fixed_components'].update({'B49':pin(fixed[3528:3920]),'parent196':pin(fixed[3920:5488])})
 spec['original_common_protocol_identity']=pin(cp)
 count=Counter();compiled=loader.load_problem(np,data,spec,count,lambda *args:None)
 ledger.counts.update({'shared_guard_'+k:v for k,v in count.items()})
 return compiled,checker,count
def original_guard(np,compiled,checker,shared_count,model,ledger):
 theta=full_head(np,model);count=Counter({k:shared_count[k] for k in ['saved_old_constant_predicates_checked','saved_new_constant_predicates_checked','saved_fixed_B_trust_predicates_checked']})
 report=checker.check(compiled,theta,count,lambda *args:None)
 q=list(map(F,theta[:147]));half=compiled['halfside'];center=compiled['parent_exact'][:147]
 failures=[i for i,(x,c) in enumerate(zip(q,center)) if not c-half<=x<=c+half]
 report['original_Fraction_outer_box_failed_coordinates']=failures;report['outer_box_passed']=not failures
 report['legacy_center_is_not_ridge_center']=True
 report['old_source_no_further_search_flag_is_historical_source_field']=True
 report['research_current_authorization_is_separate_protocol']=True
 for k,v in count.items():
  if not k.startswith('saved_'):ledger.counts['per_arm_guard_'+k]+=v
 return report
