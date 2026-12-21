"""Freeze finite events before any original guard; no feedback-driven expansion."""
from common import *
from path_search import PrimaryPath,find_two,floor_alpha,packed
from ieee_reference import ReferencePath
from assets_and_guard import load_models,load_compiled,guard,with_Q,save_reload_model

class Times:
    def __init__(self):self.rows={}
    def start(self):return time.process_time(),time.monotonic()
    def stop(self,name,start):
        self.rows[name]={'CPU_seconds':time.process_time()-start[0],
                         'wall_seconds':time.monotonic()-start[1]}

def execute(root,raws,count,budget,out,partial):
    times=Times();start=times.start()
    models,words=load_models(raws,count)
    gresult=decode(raws['inputs/stage_g/RESULT.json'])
    need(gresult['status']=='COMPLETED_SINGLE_FOUR_DIRECTION_GEOMETRY','completed inherited G')
    need(pin(raws['inputs/stage_g/RESULT.json'])['sha256']==
         '3190ff359839f1671f5ed4db08358f1a98e172b35840802d2f62585b53210b3f','same reviewed G result')
    need(pin(raws['inputs/stage_g/SOURCE_FROZEN.json'])['sha256']==
         'c8f6e5c73bf28a3325e1849a68f4122e2e12051e12a9acea1d8e5f455a91d56b','same inherited G source freeze')
    gmanifest=decode(raws['inputs/stage_g/OUTPUT_MANIFEST.json'])
    gpins={x['relative_path']:x for x in gmanifest['files']}
    times.stop('input_model_and_inherited_G_identity',start)
    rays=[];all_events=[];unique={};output_files=[];tight={}
    for arm in ARMS:
        budget();start=times.start()
        name=arm+'_GEOMETRY.json.gz';raw=raws['inputs/stage_g/'+name]
        need(pin(raw)=={k:gpins[name][k] for k in ('bytes','sha256')},'same saved per-ray G geometry')
        inherited=decode(raw,True);need(inherited['arm']==arm,'G direction order')
        lower=F(inherited['bounds']['U_linear']);outer=F(inherited['bounds']['U_outer_necessary'])
        need(0<=lower<=outer<=1,'inherited exact bounds, no recalculation')
        ids={tuple(x) for x in inherited['bounds']['linear_tight_rows']}
        tight[arm]=[x for x in inherited['active_rows']+inherited['box_rows'] if tuple(x['identity']) in ids]
        need(tight[arm] or ids=={('declared_alpha_upper',1)},'retained inherited tight-row provenance')
        upper=floor_alpha(outer,count)
        path=PrimaryPath(words['e6'],words[arm],count,budget)
        reference=ReferencePath(words['e6'],words[arm],count,budget)
        searches=find_two(path,reference,upper)
        ray={'arm':arm,'U_linear':str(lower),'U_outer_necessary':str(outer),
             'upper_alpha_word':upper,'searches':searches,
             'independent_reference_times':reference.times,
             'primary_plus_reference_search_cost_separately_counted':True,
             'original_E6_to_original_endpoint_direction_unchanged':True}
        for search in searches:
            event=search['event']
            if event is None:continue
            key=packed(event['words_u32'])
            if key not in unique:
                unique[key]={'id':'endpoint_'+str(len(unique)+1).zfill(2),
                             'words_u32':event['words_u32'],'aliases':[]}
            identity={'arm':arm,'event_index':search['event_index'],'alpha_word':event['alpha_word'],
                      'alpha_exact':event['alpha_exact'],'endpoint_id':unique[key]['id']}
            unique[key]['aliases'].append(identity);all_events.append(identity)
            event['endpoint_id']=unique[key]['id']
            event['alpha_exceeds_continuous_U_linear']=F(event['alpha_exact'])>lower
        item=save(out/(arm+'_SEARCH.json'),ray);output_files.append(item);rays.append(ray)
        count['directions_completed']+=1;partial['directions_completed']=count['directions_completed']
        times.stop('search_'+arm,start)
    need(len(all_events)<=8 and len(unique)<=8,'fixed retained-event/unique-endpoint caps')
    need(count['primary_path_queries']<=520 and count['primary_positive_alpha_coordinate_paths']<=76440,
         'primary query and coordinate budgets include replays')
    need(count['reference_endpoint_queries']<=16 and count['reference_endpoint_coordinate_paths']<=2352,
         'separate independent reference endpoint/coordinate limits')
    start=times.start();saved_models={};pool=[]
    for endpoint in unique.values():
        ident=endpoint['id'];directory=out/'endpoints'/ident;directory.mkdir(parents=True)
        model=with_Q(models['e6'],endpoint['words_u32'])
        model,item=save_reload_model(directory/'MODEL.json.gz',model,models['e6'],endpoint['words_u32'],count)
        item['relative_path']=str((directory/'MODEL.json.gz').relative_to(out))
        output_files.append(item);saved_models[ident]=model
        raw=packed(endpoint['words_u32'])
        with (directory/'Q147.u32le').open('xb') as stream:stream.write(raw)
        words_item={'relative_path':str((directory/'Q147.u32le').relative_to(out)),**pin(raw)}
        output_files.append(words_item)
        pool.append({**endpoint,'model':item,'Q147_words':words_item})
    frozen={'schema':'hepta.first-storage-changes.events-frozen.v1','all_events':all_events,
            'unique_endpoints':pool,'E6_Q147_words_pin':pin(packed(words['e6'])),
            'search_outputs':[x for x in output_files if x['relative_path'].endswith('_SEARCH.json')],
            'all_events_frozen_before_any_original_guard_load':True,
            'event_selection_does_not_read_guard_value_or_risk':True}
    freeze_item=save(out/'EVENTS_FROZEN.json',frozen);output_files.append(freeze_item)
    partial['events_freeze']=freeze_item
    times.stop('endpoint_storage_readback_and_event_freeze',start)
    geometry=[]
    for event in all_events:
        alpha=F(event['alpha_exact']);entry=next(x for x in pool if x['id']==event['endpoint_id'])
        rows=[]
        for row in tight[event['arm']]:
            value=F(row['slack'])+alpha*F(row['slope'])
            count['postfreeze_tight_row_exact_multiplications']+=1
            count['postfreeze_tight_row_exact_additions']+=1
            ident=row['identity']
            if ident[0]=='fraction_outer_box':coordinates=[ident[2]]
            else:coordinates=[j for a in ident[3:5] if a in (1,2,3) for j in range(49*(a-1),49*a)]
            rows.append({'identity':ident,'continuous_slack_at_frozen_event':str(value),
                         'actual_relevant_parameter_words_unchanged_from_E6':
                         all(entry['words_u32'][j]==words['e6'][j] for j in coordinates)})
        geometry.append({'event':event,'inherited_continuous_tight_rows':rows})
    output_files.append(save(out/'POSTFREEZE_EVENT_GEOMETRY.json',{'events':geometry,'no_search_feedback':True}))
    # Only after pool freeze may any original fixed or active guard be executed.
    checked(out,freeze_item,count)
    start=times.start();shared=Counter()
    compiled,checker=load_compiled(root,raws,shared,budget)
    times.stop('original_shared_contract_and_constant_trust',start)
    reports={};total_guard=Counter()
    for ident,model in [('E6_control',models['e6']),*saved_models.items()]:
        budget();start=times.start()
        if ident!='E6_control':
            entry=next(x for x in pool if x['id']==ident)
            checked(out,entry['model'],count);checked(out,entry['Q147_words'],count)
        report,local=guard(model,compiled,checker,shared,budget)
        reports[ident]={'report':report,'counts':local}
        for k,v in local.items():
            if not k.startswith('saved_'):total_guard[k]+=v
        item=save(out/(ident+'_GUARD.json'),reports[ident]);output_files.append(item)
        count['original_guard_full_checks_completed']+=1
        partial['guard_checks_completed']=count['original_guard_full_checks_completed']
        times.stop('original_guard_'+ident,start)
        if ident=='E6_control':need(report['original_guard_pass'],'current E6 original guard and Fraction outer box')
    need(total_guard['final_original_active_comparisons']<=118485 and
         total_guard['final_Q_exact_dot_terms']<=11611530,'aggregate exact guard budgets')
    checked(out,freeze_item,count)
    ray_outcomes=[]
    for ray in rays:
        searches=ray['searches'];last=searches[-1]
        exhausted=last['event'] is None or last['event']['alpha_word']==ray['upper_alpha_word']
        events=[x['event'] for x in searches if x['event'] is not None]
        ray_outcomes.append({'arm':ray['arm'],'search_statuses':[x['status'] for x in searches],
                             'all_storage_vectors_within_necessary_interval_enumerated':exhausted,
                             'no_distinct_original_guard_and_box_feasible_vector_proved':
                             exhausted and all(not reports[x['endpoint_id']]['report']['original_guard_pass'] for x in events),
                             'event_endpoint_ids':[x['endpoint_id'] for x in events]})
    return {'event_count':len(all_events),'unique_endpoint_count':len(pool),'ray_outcomes':ray_outcomes,
            'event_freeze':freeze_item,'events':all_events,
            'guard_summary':{k:{'original_guard_pass':v['report']['original_guard_pass'],
                               'old_failed_count':len(v['report']['old_failed_indices']),
                               'new_failed_count':len(v['report']['new_failed_indices']),
                               'outer_box_failed_count':len(v['report']['original_Fraction_outer_box_failed_coordinates']),
                               'R4_pass':v['report']['original_parent_R4_pass']} for k,v in reports.items()},
            'shared_guard_counts':dict(shared),'aggregate_guard_counts':dict(total_guard),
            'times':times.rows,'all_later_storage_events_unsearched_unless_suffix_exhausted':True,
            'no_guard_feedback_to_search':True,'quality_or_policy_adoption_claimed':False},output_files
