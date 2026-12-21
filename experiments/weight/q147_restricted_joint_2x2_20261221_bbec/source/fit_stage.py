from common import *
from mathematics import *
from stages import *

def fit(np,torch,assets,rt,run,protocol,ledger):
 theta0=q147(np,rt.models['parent']);need(theta0.tobytes()==theta0.astype('<f4').astype('<f8').tobytes(),'F32 parent exact lift')
 cases=[load_current_case(np,assets,rt,c,run,ledger,True) for c in assets.cases_for('fit')]
 datasets={target:build_sets(np,cases,theta0,target) for target in TARGETS};dataset_pins={}
 for target,sets in datasets.items():
  for a,d in enumerate(sets,1):
   p=run/'training_statistics'/f'{target}_action{a}_data.npz';dataset_pins[f'{target}_{a}']=save_npz(np,p,phi=d['phi'],y=d['y'],weight=d['weight'])
   save(p.with_suffix('.rows.json'),{'origins':d['origins'],'world_count':d['worlds'],'rows':len(d['y']),'weight_sum':float(d['weight'].sum())})
 for a in range(3):
  need(datasets['raw'][a]['phi'].tobytes()==datasets['aligned'][a]['phi'].tobytes() and datasets['raw'][a]['weight'].tobytes()==datasets['aligned'][a]['weight'].tobytes(),'target comparison shares same design and weights')
 with ledger.block('training_only_exact_representation_alias_diagnostic',shared=True):alias={target:exact_alias_floor(sets) for target,sets in datasets.items()}
 save(run/'training_statistics'/'EXACT_ALIAS_FLOORS.json',alias)
 lam=protocol['objective']['lambda'];reports={};native_cases=[];ridge_actual={};endpoints={}
 with ledger.block('shared_ridge_statistics',shared_by_targets=True,standalone_cost_must_include=True):statistics=prepare_statistics(np,datasets['raw'],lam,ledger)
 for a,st in enumerate(statistics,1):save_npz(np,run/'training_statistics'/f'action{a}_shared_Gram49.npz',raw_gram=st['raw_gram'],canonical_gram=st['canonical_gram'],m=st['M'],cholesky=st['L'])
 for target in TARGETS:
  sets=datasets[target]
  with ledger.block('closed_ridge',target=target):delta,stats=closed(np,sets,theta0,lam,ledger,statistics)
  name='restricted_'+target+'_ridge';report,model,endpoint,actual=save_candidate(np,run,name,rt.models['parent'],theta0,delta,sets,lam,ledger)
  save(run/'candidates'/name/'FLOAT_OBJECTIVE_PATHS.json',{'pre_storage':quadratic_diagnostics(np,sets,theta0,delta,lam,stats),'actual_storage':quadratic_diagnostics(np,sets,theta0,actual,lam,stats)})
  reports[name]=report;ridge_actual[target]=actual;endpoints[target]=endpoint
  for a,st in enumerate(stats,1):
   p=run/'native_qualification_cases'/f'{target}_action{a}.npz'
   save_npz(np,p,m=st['M'],g=st['g'].reshape(49,1),parent_f32=theta0[a-1].astype('<f4'),numpy_delta_f64=delta[a-1].reshape(49,1),numpy_endpoint_f32=endpoint[a-1],eta_f64=np.asarray(1.0,dtype='<f8'))
   native_cases.append({'target':target,'action':a,'relative_path':str(p.relative_to(run)),**pin(p.read_bytes()),'statistics_source':dataset_pins[f'{target}_{a}'],'lambda':lam,'eta':1.0,'coordinate_order':'hidden0..47,bias','solver_diagnostics':{k:v for k,v in st.items() if k not in ['M','L','g','raw_gram','canonical_gram']}})
  with ledger.block('same_J_true_head_Adam',target=target):delta,losses=adam(np,torch,sets,theta0,lam,ledger,steps=protocol['adam']['steps'])
  name='restricted_'+target+'_adam';report,_,_,actual_adam=save_candidate(np,run,name,rt.models['parent'],theta0,delta,sets,lam,ledger)
  save(run/'candidates'/name/'FLOAT_OBJECTIVE_PATHS.json',{'pre_storage':quadratic_diagnostics(np,sets,theta0,delta,lam,stats),'actual_storage':quadratic_diagnostics(np,sets,theta0,actual_adam,lam,stats)})
  reports[name]=report;save(run/'candidates'/name/'LOSS_ALL_STEPS.json',{'steps':list(range(len(losses))),'J':losses,'validation_evaluations_during_fit':0})
 directions={seed:np.random.Generator(np.random.PCG64(seed)).standard_normal(147).reshape(3,49) for seed in SEEDS}
 for target in TARGETS:
  size=float(np.linalg.norm(ridge_actual[target]))
  for seed in SEEDS:
   direction=directions[seed];delta=direction*(size/np.linalg.norm(direction));name='random_'+target+'_'+str(seed)
   with ledger.block('matched_random_control',arm=name):report,_,_,_=save_candidate(np,run,name,rt.models['parent'],theta0,delta,datasets[target],lam,ledger,{'seed':seed,'PRNG':'numpy.Generator(PCG64)','ridge_actual_norm':size,'normalization':'F64 direction; subsequent F32 may change exact norm','selectable':False})
   reports[name]=report
 fullq=save_npz(np,run/'native_qualification_cases'/'FULL_Q147.npz',parent_q147_f32=theta0.astype('<f4'),raw_endpoint_q147_f32=endpoints['raw'],aligned_endpoint_q147_f32=endpoints['aligned'])
 save(run/'native_qualification_cases'/'IDENTITY_INDEX.json',{'native_q147_identity':{'path':'native_qualification_cases/FULL_Q147.npz',**pin((run/'native_qualification_cases/FULL_Q147.npz').read_bytes())},'cases':native_cases})
 for name in BASELINES:write(run/'baselines'/name/'MODEL.json.gz',assets.read(assets.receipt['input_pins'][name]))
 files=[{'relative_path':str(p.relative_to(run)),**pin(p.read_bytes())} for dirname in ['current_cases','training_statistics','candidates','baselines','native_qualification_cases'] for p in sorted((run/dirname).rglob('*')) if p.is_file()]
 costpin=save(run/'FIT_COSTS.json',ledger.snapshot())
 save(run/'CANDIDATES_FROZEN.json',{'schema':'hepta.q147.restricted2x2.candidates.v1','source_freeze_sha256':pin((assets.root/'SOURCE_FROZEN.json').read_bytes())['sha256'],'protocol_sha256':pin((assets.root/'PROTOCOL_FROZEN.json').read_bytes())['sha256'],'actual_profile_sha256':pin((run/'NUMERIC_PROFILE.json').read_bytes())['sha256'],'all_10_new_candidates_frozen':True,'reports':reports,'native_qualification_cases':native_cases,'native_q147_identity':{'path':'native_qualification_cases/FULL_Q147.npz',**pin((run/'native_qualification_cases/FULL_Q147.npz').read_bytes())},'files':files,'fit_costs':costpin,'baseline_identities':{k:assets.receipt['input_pins'][k] for k in BASELINES},'validation_or_audit_candidate_forward_calls':0,'read_Fresh64':False})
