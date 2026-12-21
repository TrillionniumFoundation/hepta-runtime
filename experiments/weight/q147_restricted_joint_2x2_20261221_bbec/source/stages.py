"""Shared current-epoch cases and immutable actual F32 checkpoints."""
from common import *
from mathematics import *
import copy

def model_from_delta(np,parent,theta0,delta):
 result=copy.deepcopy(parent);endpoint=np.asarray(theta0+delta,dtype='<f4');need(np.isfinite(endpoint).all(),'finite actual F32 storage')
 lifted=endpoint.astype('<f8')
 for a in range(3):result['network']['w2'][a]=lifted[a,:48].tolist();result['network']['b2'][a]=float(lifted[a,48])
 return result,endpoint,lifted-theta0
def teacher_from_json(x):
 for law in LAWS:
  row=x['laws'][law]
  for part in ['restricted','full']:
   row[part]['v']=list(map(F,row[part]['v']));row[part]['q']=[[None if v is None else F(v) for v in r] for r in row[part]['q']]
  for target in TARGETS:row[target]=[[None if v is None else F(v) for v in r] for r in row[target]]
 return x
def load_current_case(np,assets,rt,rec,run,ledger,create):
 folder=run/'current_cases'/rec['case_id'];world=assets.world(rec)
 if create:
  with ledger.block('actual_parent_body',case_id=rec['case_id'],shared_by_all_arms=True):H,forward=rt.actual(rt.models['parent'],world)
  hp=write(folder/'PARENT_H48.f64le',H.tobytes());fp=write(folder/'PARENT_FORWARD50.f64le',forward.tobytes())
  oldH=np.frombuffer(assets.read(rec['cached']['candidate_H48.f64le']),dtype='<f8').reshape(H.shape)
  oldF=np.frombuffer(assets.read(rec['cached']['candidate_FORWARD.f64le']),dtype='<f8').reshape(forward.shape)
  fixed=[0,4,5,*range(6,50)]
  save(folder/'CURRENT_H_BINDING.json',{'H':hp,'forward':fp,'model_sha256':assets.receipt['input_pins']['parent']['sha256'],'same_call_tanh_observation':True,'historical_H_word_mismatches':int(np.count_nonzero(H.view('<u8')!=oldH.view('<u8'))),'historical_H_max_abs_difference':float(np.max(np.abs(H-oldH))),'historical_fixed_output_word_mismatches':int(np.count_nonzero(forward[:,fixed].view('<u8')!=oldF[:,fixed].view('<u8'))),'historical_value_not_used_as_current_baseline':True})
 else:
  binding=obj(folder/'CURRENT_H_BINDING.json');H=np.frombuffer(checked(folder/'PARENT_H48.f64le',binding['H']),dtype='<f8').reshape(rec['states'],48);forward=np.frombuffer(checked(folder/'PARENT_FORWARD50.f64le',binding['forward']),dtype='<f8').reshape(rec['states'],50)
 laws=rt.prepare_laws(world)
 if create:
  with ledger.block('restricted_and_full_DP_teachers',case_id=rec['case_id'],shared_by_both_targets=True):teach=teacher(laws,forward,world['masks'],ledger.counts)
  save_gz(folder/'TEACHER_EXACT.json.gz',fraction_text(teach))
 else:teach=teacher_from_json(obj(folder/'TEACHER_EXACT.json.gz'))
 return {'case':rec,'world':world,'H':H,'forward':forward,'laws':laws,'teacher':teach}
def save_candidate(np,run,name,parent,theta0,delta,sets,lam,ledger,extra=None):
 model,endpoint,actual=model_from_delta(np,parent,theta0,delta);folder=run/'candidates'/name
 raw=gzip.compress(canonical(model),compresslevel=6,mtime=0);modelpin=write(folder/'MODEL.json.gz',raw)
 reread=json.loads(gzip.decompress(checked(folder/'MODEL.json.gz',modelpin)));q=q147(np,reread)
 need(q.tobytes()==endpoint.astype('<f8').tobytes(),'actual stored endpoint roundtrip')
 qp=write(folder/'Q147.f32le',endpoint.tobytes());write(folder/'DELTA_PRE_STORAGE.f64le',np.asarray(delta,dtype='<f8').tobytes());write(folder/'DELTA_ACTUAL.f64le',actual.tobytes())
 report={'arm':name,'model':modelpin,'stored_q147':qp,'actual_parameter_changes':int(np.count_nonzero(q!=theta0)),'actual_delta_L2_squared_exact':str(sum(((F(float(x))-F(float(y)))**2 for x,y in zip(q.ravel(),theta0.ravel())),F(0))),'J_before_storage':residual_J(np,sets,theta0,delta,lam),'J_after_storage_explicit':residual_J(np,sets,theta0,actual,lam),'storage_roundtrip_verified':True,'extra':extra or {}}
 save(folder/'FIT_RESULT.json',report);ledger.counts['candidate_checkpoints_stored']+=1;return report,model,endpoint,actual
