"""Read-only projection of completed saved outputs. No path, guard, model or DP imports."""
from pathlib import Path
from fractions import Fraction
import argparse,csv,hashlib,json,time

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def read(root,item):
    p=root/item['relative_path'];b=p.read_bytes()
    assert pin(b)=={k:item[k] for k in ('bytes','sha256')}
    return b
def save(p,value):
    with p.open('x') as stream:json.dump(value,stream,ensure_ascii=False,sort_keys=True,indent=2);stream.write('\n')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--preparation',required=True);parser.add_argument('--output',required=True)
    args=parser.parse_args();prep=Path(args.preparation);out=Path(args.output);out.mkdir(exist_ok=False)
    start=time.monotonic();cpu=time.process_time();run=prep/'run_v1'
    source_raw=(prep/'SOURCE_FROZEN.json').read_bytes();source=json.loads(source_raw)
    for item in source['files']:read(prep,item)
    output_raw=(run/'OUTPUT_MANIFEST.json').read_bytes();outputs=json.loads(output_raw)
    for item in outputs['files']:read(run,item)
    result_raw=(run/'RESULT.json').read_bytes();r=json.loads(result_raw)
    frozen_raw=(run/'EVENTS_FROZEN.json').read_bytes();f=json.loads(frozen_raw)
    assert r['source_freeze']==pin(source_raw) and r['status']=='COMPLETED_FINITE_STORAGE_EVENT_DIAGNOSTIC'
    assert pin(frozen_raw)=={k:r['event_freeze'][k] for k in ('bytes','sha256')}
    outer=json.loads((prep/'control_v1/RESULT.json').read_bytes())
    assert outer['returncode']==0 and not outer['wall_timeout'] and outer['automatic_retries']==0
    geometry=json.loads((run/'POSTFREEZE_EVENT_GEOMETRY.json').read_bytes())
    geometry_by_event={(x['event']['arm'],x['event']['event_index']):x for x in geometry['events']}
    event_rows=[];searches=[]
    for item in f['search_outputs']:
        search=json.loads(read(run,item));searches.append(search)
        for query in search['searches']:
            event=query['event']
            if event is None:continue
            g=geometry_by_event[search['arm'],query['event_index']]['inherited_continuous_tight_rows']
            event_rows.append({'arm':search['arm'],'event_index':query['event_index'],
                'endpoint_id':event['endpoint_id'],'alpha_exact':event['alpha_exact'],
                'alpha_approx':float(Fraction(event['alpha_exact'])),'alpha_hex':event['alpha_hex'],
                'alpha_u64':event['alpha_word'],'changed_from_previous':event['changed_from_previous'],
                'numerically_changed_from_previous':event['numerically_changed_from_previous'],
                'reference_staged_RNE_pass':event['reference_Fraction_staged_RNE_both_pass'],
                'predecessor_matches_previous_vector':event['predecessor_primary_replay']['matched'],
                'alpha_exceeds_U_linear':event['alpha_exceeds_continuous_U_linear'],
                'all_inherited_continuous_tight_slacks_negative':all(Fraction(x['continuous_slack_at_frozen_event'])<0 for x in g),
                'tight_row_parameters_unchanged_from_E6':all(x['actual_relevant_parameter_words_unchanged_from_E6'] for x in g)})
    endpoints=[]
    for e in f['unique_endpoints']:
        read(run,e['model']);read(run,e['Q147_words'])
        report=json.loads((run/(e['id']+'_GUARD.json')).read_bytes())['report']
        endpoints.append({'id':e['id'],'aliases':e['aliases'],'model':e['model'],'Q147_words':e['Q147_words'],
            'original_guard_pass':report['original_guard_pass'],'R4_pass':report['original_parent_R4_pass'],
            'outer_box_pass':report['outer_box_passed'],'old_failed_count':len(report['old_failed_indices']),
            'new_failed_count':len(report['new_failed_indices']),
            'old_minimum_slack_exact':report['old_minimum_slack_exact'],
            'new_minimum_slack_exact':report['new_minimum_slack_exact'],
            'full196_parent_norm_squared_exact':report['full196_parent_norm_squared_exact']})
    reference_times={s['arm']:s['independent_reference_times'] for s in searches}
    costs={'outer':outer,'result_process_CPU_seconds':r['process_CPU_seconds'],
           'result_wall_since_module_entry_seconds':r['wall_since_module_entry_seconds'],
           'counts':r['counts'],'shared_guard_counts':r['shared_guard_counts'],
           'aggregate_guard_counts':r['aggregate_guard_counts'],'stages':r['times'],
           'independent_reference_times':reference_times,'stage_times_are_not_complete_cost_allocation':True}
    summary={'schema':'hepta.first-storage-changes.saved-result-projection.v1',
        'status':r['status'],'event_count':r['event_count'],'unique_endpoint_count':r['unique_endpoint_count'],
        'result_pin':pin(result_raw),'event_freeze_pin':pin(frozen_raw),'source_freeze_pin':pin(source_raw),
        'guard_summary':r['guard_summary'],'ray_outcomes':r['ray_outcomes'],'events':event_rows,'endpoints':endpoints,
        'actual_Actor_head_fit_DP_calls':0,'new_value_or_risk_evaluations':0,'production_writes':0,
        'all_source_and_saved_output_pins_verified':True,'quality_or_policy_adoption_claimed':False,
        'full_rounded_rays_exhausted':False,'actual_gate_failure_then_recovery_observed':False}
    save(out/'RESULT_SUMMARY.public.json',summary);save(out/'COSTS.public.json',costs)
    with (out/'EIGHT_EVENTS.csv').open('x',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(event_rows[0]));writer.writeheader();writer.writerows(event_rows)
    save(out/'ENDPOINT_HANDOFF.private.json',{'source_run':str(run),'events_freeze':pin(frozen_raw),
        'endpoints':[{'id':e['id'],'full_model_path':str(run/e['model']['relative_path']),**e['model'],
                      'Q147_words':e['Q147_words'],'original_guard_pass':e['original_guard_pass']} for e in endpoints],
        'only_two_frozen_endpoints_no_further_search':True,'Actor_head_value_risk_NOT_evaluated':True})
    save(out/'PROJECTION_RECEIPT.json',{'source_freeze':pin(source_raw),'run_output_manifest':pin(output_raw),
         'result':pin(result_raw),'source_files_verified':len(source['files']),
         'output_files_verified':len(outputs['files']),'read_only_saved_result_projection':True,
         'new_alpha_queries':0,'new_guard_checks':0,'new_models':0,'Actor':0,'head':0,'fit':0,'DP':0,
         'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-start})
    print(json.dumps({'event_count':len(event_rows),'unique_endpoints':len(endpoints),'projection_output':str(out)}))

if __name__=='__main__':main()
