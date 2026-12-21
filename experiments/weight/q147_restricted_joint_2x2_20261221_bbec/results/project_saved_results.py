"""Read-only projection of already frozen outputs; no fit/Actor/DP imports."""
import argparse,csv,hashlib,json,sys,time
from collections import defaultdict
from fractions import Fraction as F
from pathlib import Path
def read(p):return json.loads(Path(p).read_bytes())
def pin(p,label=None):
 raw=Path(p).read_bytes();return {'name':label or Path(p).name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def save(p,x):
 with Path(p).open('x',encoding='utf-8')as f:json.dump(x,f,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
def stats(s):
 d={k:s[k]for k in ['count','negative','zero','positive','mean_display']};d.update(minimum_display=float(F(s['minimum_exact'])),maximum_display=float(F(s['maximum_exact'])))
 if 'negative_states'in s:d['negative_states']=s['negative_states']
 if 'root_call_differences_exact'in s:
  a=[F(x)for x in s['root_call_differences_exact']];d['mean_root_call_difference_display']=float(sum(a,F(0))/len(a))
 return d
def csvsave(p,rows):
 with Path(p).open('x',encoding='utf-8',newline='')as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['preparation','control','native-result','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();started=time.monotonic();cpu=time.process_time();sys.set_int_max_str_digits(50000)
 prep=a.preparation;run=prep/'run_v1';recovery=prep/'report_recovery_v1';out=a.output;out.mkdir(parents=True,exist_ok=True)
 result=read(recovery/'RESULT.json');assert pin(recovery/'RESULT.json')['sha256']=='466c45fde485d0f7be024ca466619328ba028a356ca475c2edc4ba4180bea14f'
 cases=read(run/'DEVELOPMENT_CASE_SUMMARIES.json')+read(run/'EXPOSED_AUDIT_CASE_SUMMARIES.json');assert len(cases)==len({r['case_id']for r in cases})==177
 guards=read(run/'ORIGINAL_GUARDS_ALL_ARMS.json');selection=read(run/'SELECTION_FROZEN.json');native=read(a.native_result)
 assert native['passed']and native['all_six_native_f32_match_frozen']
 arms=list(result['grouped']['all177']['independent']);laws=('independent','learned');roles=('fit','validation','exposed_audit','all177')
 grouped={};metrics=[];structural={};oracle={}
 for role in roles:
  grouped[role]={};group=[r for r in cases if role=='all177'or r['role']==role];structural[role]={}
  for law in laws:
   grouped[role][law]={}
   for arm in arms:
    grouped[role][law][arm]={}
    for baseline in ['parent','reference_r3','e6']:
     s=stats(result['grouped'][role][law][arm][baseline]);grouped[role][law][arm][baseline]=s;metrics.append({'role':role,'law':law,'arm':arm,'baseline':baseline,**s})
  for arm in arms:
   rows=[r['arms'][arm]for r in group];keys=set().union(*(x['structural']['violations']for x in rows))
   structural[role][arm]={'worlds_with_structural_failure':sum(not x['structural']['all_original_structural_predicates']for x in rows),'worlds_with_required_path_failure':sum(bool(x['structural']['required_path_failures'])for x in rows),'violation_counts_by_kind':{k:sum(len(x['structural']['violations'][k])for x in rows)for k in sorted(keys)},'action_changes_from_parent':sum(x['action_changes_from_parent']for x in rows)}
  oracle[role]={'worlds':len(group),'states':sum(r['states']for r in group),'dual_law_restricted_optimal_action_conflict_states':sum(len(r['two_law_restricted_optimal_action_conflict_states'])for r in group)}
  for law in laws:
   oracle[role][law]={}
   for label,field in [('terminal_loss','root_terminal_loss_exact'),('parent_head_space','root_parent_head_space_exact')]:
    v=[F(r['oracle_gaps'][law][field])for r in group]
    oracle[role][law][label]={'positive_root_worlds':sum(x>0 for x in v),'zero_root_worlds':sum(x==0 for x in v),'negative_root_worlds':sum(x<0 for x in v),'mean_root_display':float(sum(v,F(0))/len(v)),'maximum_root_display':float(max(v)),'positive_states':sum(r['oracle_gaps'][law][label]['positive']for r in group),'negative_states':sum(r['oracle_gaps'][law][label]['negative']for r in group),'maximum_state_display':max(float(F(r['oracle_gaps'][law][label]['maximum_exact']))for r in group)}
 guard_summary={}
 for arm,g in guards.items():
  guard_summary[arm]={'original46686_passed':g['passed'],'outer_box_passed':g['outer_box_passed'],'legacy_R4_passed':g['original_parent_R4_pass'],'old_failed_rows':len(g['old_failed_indices']),'new_failed_rows':len(g['new_failed_indices']),'outer_box_failed_coordinates':len(g['original_Fraction_outer_box_failed_coordinates']),'legacy_full196_radius_squared_display':float(F(g['full196_parent_norm_squared_exact'])),'minimum_old_slack_display':float(F(g['old_minimum_slack_exact'])),'minimum_new_slack_display':float(F(g['new_minimum_slack_exact']))}
 fits={}
 for folder in sorted((run/'candidates').iterdir()):
  x=read(folder/'FIT_RESULT.json');fits[folder.name]={'J_after_actual_F32_storage':x['J_after_storage_explicit'],'J_before_storage':x['J_before_storage'],'actual_delta_L2_squared_display':float(F(x['actual_delta_L2_squared_exact'])),'actual_parameter_changes':x['actual_parameter_changes'],'stored_q147_sha256':x['stored_q147']['sha256'],'model_sha256':x['model']['sha256'],'storage_roundtrip_verified':x['storage_roundtrip_verified']}
  if(folder/'FLOAT_OBJECTIVE_PATHS.json').exists():fits[folder.name]['float_objective_paths']=read(folder/'FLOAT_OBJECTIVE_PATHS.json')
 alias=read(run/'training_statistics'/'EXACT_ALIAS_FLOORS.json')
 alias={t:{'data_loss_lower_bound_display':float(F(v['total_exact'])),'action_groups':v['actions'],'common_optimal_action_infeasibility_claimed':False}for t,v in alias.items()}
 drift=[read(run/'current_cases'/r['case_id']/'CURRENT_H_BINDING.json')for r in cases]
 drift={'worlds':len(drift),'worlds_with_H_word_drift':sum(x['historical_H_word_mismatches']>0 for x in drift),'H_word_mismatches':sum(x['historical_H_word_mismatches']for x in drift),'maximum_H_abs_drift':max(x['historical_H_max_abs_difference']for x in drift),'fixed_output_word_mismatches':sum(x['historical_fixed_output_word_mismatches']for x in drift),'historical_values_used_as_current_baselines':False}
 ablation={role:{law:{k:stats(v)for k,v in result['ablation'][role][law]['statistics'].items()}for law in laws}for role in roles}
 provenance=[]
 for prefix,folder,names in [('',prep,['PROTOCOL_FROZEN.json','SOURCE_FROZEN.json','ASSETS_FROZEN.json','ASSETS_SUPPLEMENT_FROZEN.json','SYNTHETIC_QUALIFICATION.json','ROOT_REVIEW_APPROVAL.json','ROOT_VENUE_EVIDENCE.json']),('run_v1/',run,['CANDIDATES_FROZEN.json','SELECTION_FROZEN.json','AUDIT_FROZEN.json','ORIGINAL_GUARDS_ALL_ARMS.json','SELECTED_FULL_ACTOR_REPLAY.json','REPLAY_FAILED.json','DEVELOPMENT_CASE_SUMMARIES.json','EXPOSED_AUDIT_CASE_SUMMARIES.json']),('report_recovery_v1/',recovery,['RESULT.json','REPORTING_INTENT.json','REPORTING_COMPLETED.json'])]:
  provenance.extend(pin(folder/n,prefix+n)for n in names)
 provenance.extend([pin(a.control/'PROCESS_RECEIPT.json','control/PROCESS_RECEIPT.json'),pin(a.native_result,'native49/actual_six_v1/RESULT.json')])
 projection={'schema':'hepta.q147.restricted2x2.public-projection.v1','source_result':pin(recovery/'RESULT.json'),'scope':{'all_worlds_previously_exposed':True,'fit_worlds':16,'validation_worlds':16,'postfreeze_audit_worlds':145,'total_states':sum(r['states']for r in cases),'historical_fixed_guard_touches_17_audit_worlds':True,'new_fits':4,'random_controls':6,'baselines':3},'decision':{k:v for k,v in result.items()if k not in['grouped','ablation']},'selection_outcomes':{k:{'eligible':v['eligible'],'reasons':v['reasons']}for k,v in selection['outcomes'].items()},'grouped':grouped,'structural':structural,'oracle_ceilings':oracle,'original_guards':guard_summary,'fit_endpoints':fits,'factorial_2x2':ablation,'training_representation_aliasing':alias,'historical_numeric_drift':drift,'native49':{'six_calls_verified':native['native_calls_verified'],'complete_147_F32_endpoint_match_both_targets':True,'new_training_or_quality_evaluation':False,'maximum_backward_error_inf':max(x['numerical']['scaled_backward_error_inf']for x in native['cases']),'maximum_saved_numpy_relative_inf_difference':max(x['numerical']['saved_numpy_relative_inf_difference']for x in native['cases'])},'provenance':provenance,'projection_scientific_calls':{'fit':0,'Actor':0,'DP':0,'selection_changes':0}}
 save(out/'RESULT_SUMMARY.public.json',projection);csvsave(out/'ALL_ARMS_METRICS.csv',metrics)
 cost_rows=[];counts={}
 for stage in ['FIT','VALIDATION','AUDIT','REPLAY']:
  ledger=read(run/(stage+'_COSTS.json'));counts[stage]=ledger['counts'];acc=defaultdict(lambda:[0.,0.,0])
  for x in ledger['costs']:
   k=(x['name'],x.get('arm','shared_or_unassigned'),x.get('target',''));v=acc[k];v[0]+=x['CPU_seconds'];v[1]+=x['wall_seconds'];v[2]+=1
  for(name,arm,target),(seconds,wall,n)in sorted(acc.items()):cost_rows.append({'stage':stage,'block':name,'arm':arm,'target':target,'CPU_seconds':seconds,'wall_seconds':wall,'blocks':n})
 csvsave(out/'ALL_ARMS_COSTS.csv',cost_rows);process=read(a.control/'PROCESS_RECEIPT.json');process.pop('run',None);reporting=read(recovery/'REPORTING_COMPLETED.json')
 costs={'process_receipt':process,'original_process_CPU_seconds':process['child_user_CPU_seconds']+process['child_system_CPU_seconds'],'report_only_recovery_CPU_seconds':reporting['process_CPU_seconds'],'report_only_recovery_wall_seconds':reporting['wall_seconds'],'native49_comparison_CPU_seconds':native['total_cpu_ns']/1e9,'native49_comparison_wall_seconds':native['total_wall_ns']/1e9,'stage_complete_wall_seconds':{s:read(run/(s+'_COMPLETED.json'))['wall_seconds']for s in ['FIT','VALIDATION','AUDIT']},'rows':cost_rows,'counts':counts,'not_all_wall_time_is_allocated_to_named_blocks':True,'shared_Gram_is_ridge_specific_not_Adam_requirement':True,'no_end_to_end_speedup_claim_from_solver_blocks':True}
 save(out/'COST_SUMMARY.public.json',costs)
 save(out/'PROJECTION_RECEIPT.json',{'source':pin(__file__),'input_result':pin(recovery/'RESULT.json'),'outputs':[pin(out/n)for n in ['RESULT_SUMMARY.public.json','ALL_ARMS_METRICS.csv','ALL_ARMS_COSTS.csv','COST_SUMMARY.public.json']],'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-started,'fit_calls':0,'Actor_calls':0,'DP_calls':0,'no_new_selection':True,'original_outputs_modified':False})
 print(json.dumps({'projection_complete':True,'worlds':len(cases),'metric_rows':len(metrics),'cost_rows':len(cost_rows)}))
if __name__=='__main__':main()
