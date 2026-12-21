from common import *
from evaluate_stage import check_candidate_freeze,read_models

def replay(np,assets,rt,run,ledger):
 check_candidate_freeze(run);audit=obj(run/'AUDIT_FROZEN.json')
 for p in audit['files']:checked(run/p['relative_path'],p)
 checked(run/'SELECTION_FROZEN.json',audit['selection']);selection=obj(run/'SELECTION_FROZEN.json');chosen=selection['selected'];models=read_models(assets,run)
 rows=[];allok=True
 for rec in assets.cases:
  folder=run/'current_cases'/rec['case_id'];base=obj(folder/'CURRENT_H_BINDING.json')
  expected=np.frombuffer(checked(folder/'PARENT_FORWARD50.f64le',base['forward']),dtype='<f8').reshape(rec['states'],50).copy()
  case=obj(run/'evaluations'/rec['case_id']/'CASE_SUMMARY.json');binding=case['arms'][chosen]['forward']
  qfile=run/'evaluations'/rec['case_id']/(chosen+'_Q3.f64le')
  expected[:,1:4]=np.frombuffer(checked(qfile,binding['Q3']),dtype='<f8').reshape(rec['states'],3)
  need(pin(expected.tobytes())['sha256']==binding['full_forward50_sha256'],'lossless full50 reconstruction')
  if chosen=='parent':
   actual=expected;H=np.frombuffer(checked(folder/'PARENT_H48.f64le',base['H']),dtype='<f8').reshape(rec['states'],48)
  else:
   with ledger.block('selected_complete_original_Actor_replay',case_id=rec['case_id'],arm=chosen):H,actual=rt.actual(models[chosen],assets.world(rec))
  ok=H.tobytes()==checked(folder/'PARENT_H48.f64le',base['H']) and actual.tobytes()==expected.tobytes();allok=allok and ok
  rows.append({'case_id':rec['case_id'],'states':rec['states'],'identical_full50_and_H48':ok,'actual_forward50_sha256':pin(actual.tobytes())['sha256'],'new_full_Actor_calls':0 if chosen=='parent' else rec['states']})
 save(run/'SELECTED_FULL_ACTOR_REPLAY.json',{'selected':chosen,'all_complete_original_Actor_rows_match':allok,'rows':rows,'parent_fallback_was_already_actual_full_Actor':chosen=='parent','failure_does_not_allow_reselection':True})
 save(run/'REPLAY_COSTS.json',ledger.snapshot())
 return allok

def summarize(run):
 dev=obj(run/'DEVELOPMENT_CASE_SUMMARIES.json');audit=obj(run/'EXPOSED_AUDIT_CASE_SUMMARIES.json');cases=dev+audit;need(len(cases)==177,'all177 summaries')
 selection=obj(run/'SELECTION_FROZEN.json');replayed=obj(run/'SELECTED_FULL_ACTOR_REPLAY.json');guards=obj(run/'ORIGINAL_GUARDS_ALL_ARMS.json');chosen=selection['selected']
 grouped={};ablation={}
 for role in ['fit','validation','exposed_audit','all177']:
  group=[x for x in cases if role=='all177' or x['role']==role];grouped[role]={};ablation[role]={}
  for law in LAWS:
   grouped[role][law]={}
   for arm in ARMS:
    grouped[role][law][arm]={}
    for baseline in BASELINES:
     paired=[r['arms'][arm]['paired'][law][baseline] for r in group];stats=fstats(F(p['root_delta_exact']) for p in paired)
     stats.update({'negative_states':sum(p['negative'] for p in paired),'negative_root_cases':[r['case_id'] for r,p in zip(group,paired) if F(p['root_delta_exact'])<0],'root_call_differences_exact':[p['root_call_difference_exact'] for p in paired]})
     grouped[role][law][arm][baseline]=stats
   named=[]
   for r in group:
    v={a:F(r['arms'][a]['root_values'][law]) for a in FITS};rr=v['restricted_raw_ridge'];ra=v['restricted_raw_adam'];ar=v['restricted_aligned_ridge'];aa=v['restricted_aligned_adam']
    named.append({'case_id':r['case_id'],'raw_ridge_minus_adam':rr-ra,'aligned_ridge_minus_adam':ar-aa,'ridge_aligned_minus_raw':ar-rr,'adam_aligned_minus_raw':aa-ra,'interaction':(ar-rr)-(aa-ra)})
   keys=[k for k in named[0] if k!='case_id'];ablation[role][law]={'world_paired':fraction_text(named),'statistics':{k:fstats(r[k] for r in named) for k in keys}}
 structural=all(r['arms'][chosen]['structural']['all_original_structural_predicates'] and not r['arms'][chosen]['structural']['required_path_failures'] for r in cases)
 valuefloors={b:all(r['arms'][chosen]['paired'][l][b]['negative']==0 for r in cases for l in LAWS) for b in BASELINES}
 save(run/'RESULT.json',{'schema':'hepta.q147.restricted2x2.result.v1','selected_before_audit':chosen,'all177_already_exposed':True,'new_holdout_or_financial_return_claimed':False,'grouped':grouped,'ablation':ablation,'selected_current_epoch_original_structural_all177':structural,'selected_all_state_value_floors':valuefloors,'selected_original_guard_passed':guards[chosen]['passed'] and guards[chosen]['outer_box_passed'],'selected_complete_Actor_bound':replayed['all_complete_original_Actor_rows_match'],'pricing_owner_generation_registered':False,'production_NDU_or_deployment_admitted':False,'research_checkpoint_kept_separate':True,'failure_rollback_target':'parent_original_bytes','post_audit_reselection':False,'cross_target_J_ranking':False,'cost_formula':'DeltaV - c_candidate*N_candidate + c_parent*N_parent - offline_cost/M; no price or M silently zeroed'})
