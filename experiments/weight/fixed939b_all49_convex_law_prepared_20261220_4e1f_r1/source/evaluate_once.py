"""One posthoc exact continuum check; no Actor, RNG, scalar DP or optimization."""
from pathlib import Path
from collections import Counter
from fractions import Fraction as F
import io, os, resource, sys, time, traceback, zipfile
from polynomial_core import policy_polynomials, sub, check_endpoints, diagnose_nonnegative
from fixed_value_core import prepare_law
from saved_contract import (ARMS, PAIRS, SCIENCE, RESOURCES, EXPECTED_MODELS, need,
    sha, canonical, read_pin, read_json, load_protocol, bind_all, verify_profile,
    fraction_string, coefficient_words, saved_actions, Budget, Evidence, install_parent_guard)

BOOT_WALL, BOOT_CPU = time.monotonic(), time.process_time()

def summarize(records):
    counts=Counter(r['status'] for r in records)
    negative=[r for r in records if r['status']=='NEGATIVE_WITNESS']
    outcome='NEGATIVE_WITNESS' if negative else 'UNRESOLVED' if counts['UNRESOLVED'] else 'PROVEN_NONNEGATIVE'
    return {'polynomials':len(records),'status_counts':dict(sorted(counts.items())),
        'overall':outcome,'most_negative_found_dyadic_value':min((r['value'] for r in negative),default=None),
        'strictly_positive_uniform_lower_bound_certificates':sum(
            r['status']=='PROVEN_NONNEGATIVE' and r.get('lower_bound',F(0))>0 for r in records),
        'witness_values_are_not_global_minima':True}

def check_saved_terminals(inputs):
    prior=read_json(inputs['original_failed_result'])
    accepted=read_json(inputs['validation_result'])
    owner=read_json(inputs['validation_owner'])
    complete=read_json(inputs['validation_complete'])
    need(prior['accepted'] is False,'original construction failure remains false')
    need(accepted['accepted'] is True and accepted['status']=='SAME_POINT_ALL49_HARD_GATES_PASSED'
         and accepted['terminal_identity_closure_passed'] is True
         and accepted['validation']['all_gates_pass'] is True,'completed independent endpoint acceptance')
    need(owner['status']=='COMPLETE' and owner['exit_code']==0 and owner['scientific_acceptance'] is True
         and owner['result']==inputs['validation_result'],'original owner receipt and result binding')
    need(complete['status']=='COMPLETE' and complete['scientific_acceptance'] is True
         and complete['result']==inputs['validation_result'],'original worker terminal binding')
    return {'original_attempt_accepted':False,'independent_same_point_accepted':True}

def validate_catalog(catalog,inputs):
    records=catalog['worlds']
    need(len(records)==49 and len({r['name'] for r in records})==49,'49 unique saved world records')
    need([r['domain'] for r in records]==['old33']*33+['fresh5_exposed']*16,'original ordered domains')
    need([r['local_index'] for r in records[:33]]==list(range(33))
         and [r['local_index'] for r in records[33:]]==list(range(16)),'fixed index domains')
    need([r['stratum'] for r in records[:33]]==['old33/old']+['old33/train']*16+['old33/validation']*16,
         'historical design labels, not new holdout')
    need([r['stratum'] for r in records[33:]]==['fresh5_exposed/iid']*8+['fresh5_exposed/ood']*8,'saved IID/OOD ordering')
    need(sum(r['states'] for r in records[:33])==13452 and sum(r['states'] for r in records[33:])==7140,'all saved state extent')
    for arm in ARMS:
        need(inputs[catalog['model_roles'][arm]]['sha256']==EXPECTED_MODELS[arm],'exact fixed model bytes')
    for r in records:
        need(type(r['states']) is int and 0<r['states']<=25000 and type(r['root']) is int
             and 0<=r['root']<r['states'],'saved state/root extent')
        need(set(r['action_roles'])==set(ARMS),'three saved complete policies')
        expected_schema={a:('legacy_six_world_masks' if r['domain']=='old33' and a!='candidate_939b'
                           else 'seven_with_masks') for a in ARMS}
        need(r['forward_schema']==expected_schema,'historical six-array versus seven-array schema bound before execution')
        for role in (r['world_role'],r['values_role'],*r['action_roles'].values()):
            need(role in inputs,'all world dependencies declared')
    return records

def main():
    need(len(sys.argv)==4,'protocol, SHA, original owner PID')
    protocol_path,protocol_sha,parent=sys.argv[1],sys.argv[2],int(sys.argv[3])
    guard=install_parent_guard(parent)
    resource.setrlimit(resource.RLIMIT_CPU,(RESOURCES['worker_CPU_soft_seconds'],RESOURCES['worker_CPU_hard_seconds']))
    resource.setrlimit(resource.RLIMIT_AS,(RESOURCES['address_space_bytes'],RESOURCES['address_space_bytes']))
    os.sched_setaffinity(0,RESOURCES['worker_affinity']);os.umask(0o077)
    p=load_protocol(protocol_path,protocol_sha)
    sources=read_json(p['source_manifest_pin'])['files']
    need(str(Path(__file__).resolve())==sources['evaluate_once.py']['path'],'actual worker origin')
    for module in ('polynomial_core','fixed_value_core'):
        need(str(Path(sys.modules[module].__file__).resolve())==sources[module+'.py']['path'],'actual exact module origin')
    budget=Budget(BOOT_WALL,BOOT_CPU);e=Evidence(p['output_root'])
    counts={k:0 for k in ('Actor_calls','scalar_value_DP_calls','occupancy_DP_calls','optimizer_calls','RNG_calls',
        'new_worlds','new_candidates','worlds_started','worlds_completed','states_total',
        'saved_forward_containers_read','embedded_mask_containers','legacy_world_mask_only_containers',
        'endpoint_equalities_started','endpoint_equalities_completed',
        'comparison_polynomials_checked','dyadic_point_checks','bernstein_nodes_checked','bernstein_splits')}
    current_world=current_arm=None;reports=[]
    try:
        initial=bind_all(p);profile_before=verify_profile(p['runtime_profile_pin'],True)
        inputs=read_json(p['input_manifest_pin'])['files'];catalog=read_json(p['catalog_pin'])
        records=validate_catalog(catalog,inputs);terminals=check_saved_terminals(inputs)
        original_manifest=read_json(inputs['original_input_manifest'])['files']
        for role,original_role in catalog['inherited_manifest_roles'].items():
            need(inputs[role]==original_manifest[original_role],'actual prior accepted input manifest linkage')
        # Prior preserved packet supplies the new accepted forward/value cache, not a new model run.
        archive_raw=read_pin(inputs['accepted_complete_archive'])
        with zipfile.ZipFile(io.BytesIO(archive_raw)) as z:
            for role,member in catalog['accepted_archive_members'].items():
                budget.check();raw=z.read(member);pin=inputs[role]
                need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'saved cache equals preserved accepted archive')
        del archive_raw
        e.save('RUN_STARTED.json',{'event_key':p['event_key'],'protocol_sha256':protocol_sha,
            'posthoc_already_exposed_worlds':True,'parent_guard':guard,'binding':initial,
            'profile_before':profile_before,'prior_terminals':terminals,
            'fixed_model_sha256':EXPECTED_MODELS,'new_Actor_or_scalar_DP':0})
        for rec in records:
            budget.check();current_world=rec['name'];counts['worlds_started']+=1
            data=read_json(inputs[rec['world_role']]);saved=read_json(inputs[rec['values_role']])
            need(set(data)=={'states','masks','public','raw_laws','root'},'complete original saved world schema')
            n=len(data['states']);root=data['root']
            need(n==rec['states'] and root==rec['root'],'saved accepted world extent/root')
            need(set(data['raw_laws'])==set(saved)=={'learned','independent'},'exact same two endpoint laws')
            laws={law:prepare_law(data['raw_laws'][law],data['states'],data['masks'],counts)
                  for law in ('learned','independent')}
            actions={arm:saved_actions(inputs[rec['action_roles'][arm]],n,data['masks'],rec['forward_schema'][arm]) for arm in ARMS}
            counts['saved_forward_containers_read']+=3
            for schema in rec['forward_schema'].values():
                counts['embedded_mask_containers' if schema=='seven_with_masks' else 'legacy_world_mask_only_containers']+=1
            oldvalues={law:{arm:[fraction_string(x) for x in
                (saved[law]['candidate'] if arm=='candidate_939b' else saved[law]['baselines'][arm])]
                for arm in ARMS} for law in laws}
            need(all(len(v)==n for d in oldvalues.values() for v in d.values()),'complete saved endpoint values')
            values={}
            for arm in ARMS:
                current_arm=arm;budget.check()
                e.save('private/'+rec['name']+'/'+arm+'_BEFORE_POLYNOMIAL_DP.json',
                    {'world':rec['name'],'arm':arm,'counts':dict(counts)})
                values[arm]=policy_polynomials(laws['learned'],laws['independent'],actions[arm],data['states'],counts,
                    SCIENCE['polynomial_DP_passes'],SCIENCE['polynomial_state_updates'],budget.check)
                for i,poly in enumerate(values[arm]):
                    counts['endpoint_equalities_started']+=2
                    need(counts['endpoint_equalities_started']<=SCIENCE['endpoint_equalities'],'endpoint cap')
                    check_endpoints(poly,oldvalues['learned'][arm][i],oldvalues['independent'][arm][i])
                    counts['endpoint_equalities_completed']+=2
            current_arm=None
            e.compressed('private/'+rec['name']+'/POLYNOMIAL_VALUES.private.json.gz',
                {'encoding':'ascending powers; signed numerator hex and positive denominator hex',
                 'world':rec,'original_world_sha256':inputs[rec['world_role']]['sha256'],
                 'fixed_actions':actions,'values':{a:[coefficient_words(v) for v in values[a]] for a in ARMS}})
            comparisons={}
            for arm,baseline in PAIRS:
                name=arm+'_minus_'+baseline;certificates=[]
                for i in range(n):
                    budget.check()
                    certificates.append(diagnose_nonnegative(sub(values[arm][i],values[baseline][i]),12,counts,budget.check))
                    need(counts['comparison_polynomials_checked']<=SCIENCE['comparison_polynomials'],'comparison cap')
                comparisons[name]={'all_states':summarize(certificates),'root':certificates[root],
                    'root_uniform_strict_gain_proven':certificates[root]['status']=='PROVEN_NONNEGATIVE'
                    and certificates[root].get('lower_bound',F(0))>0}
                e.compressed('private/'+rec['name']+'/'+name+'_CERTIFICATES.private.json.gz',
                    {'world':rec['name'],'root':root,'records':certificates})
            report={'world':rec['name'],'domain':rec['domain'],'stratum':rec['stratum'],
                'local_index':rec['local_index'],'states':n,'root':root,'comparisons':comparisons}
            reports.append(report);counts['worlds_completed']+=1;counts['states_total']+=n
            e.save('WORLD_'+rec['name']+'_COMPLETE.json',report)
            current_world=None;del data,saved,laws,actions,values,oldvalues
            budget.check()
        for key,expected in (('worlds_completed',49),('states_total',20592),('saved_forward_containers_read',147),
            ('embedded_mask_containers',81),('legacy_world_mask_only_containers',66),
            ('polynomial_DP_passes_started',147),('polynomial_DP_passes_completed',147),
            ('polynomial_state_updates_started',61776),('polynomial_state_updates_completed',61776),
            ('endpoint_equalities_started',123552),('endpoint_equalities_completed',123552),
            ('comparison_polynomials_checked',41184),('law_graphs_validated',98),('all_action_edges_validated',44694)):
            need(counts.get(key)==expected,'exact final scientific accounting: '+key)
        aggregates={}
        for group in ('all49','old33','fresh5_exposed','old33/old','old33/train','old33/validation',
                      'fresh5_exposed/iid','fresh5_exposed/ood'):
            rows=[r for r in reports if group=='all49' or group==r['domain'] or group==r['stratum']]
            need(rows,'every predeclared summary stratum present')
            for arm,baseline in PAIRS:
                name=arm+'_minus_'+baseline;totals=Counter()
                for r in rows:totals.update(r['comparisons'][name]['all_states']['status_counts'])
                aggregates[group+'/'+name]={'worlds':len(rows),'states':sum(r['states'] for r in rows),
                    'all_state_status_counts':dict(sorted(totals.items())),
                    'all_state_overall':'NEGATIVE_WITNESS' if totals['NEGATIVE_WITNESS'] else
                        'UNRESOLVED' if totals['UNRESOLVED'] else 'PROVEN_NONNEGATIVE',
                    'root_summary':summarize([r['comparisons'][name]['root'] for r in rows])}
        terminal=bind_all(p);profile_after=verify_profile(p['runtime_profile_pin'],True)
        need(sha(Path(protocol_path).read_bytes())==protocol_sha,'protocol unchanged through terminal closure')
        check_saved_terminals(inputs);budget.check()
        allsafe=all(aggregates['all49/'+a+'_minus_'+b]['all_state_overall']=='PROVEN_NONNEGATIVE' for a,b in PAIRS)
        result={'event_key':p['event_key'],'protocol_sha256':protocol_sha,'status':'COMPLETE',
            'posthoc_already_exposed_worlds':True,'candidate_frozen_before_this_diagnostic':True,
            'continuous_all_state_nondecrease_proven_for_both_contrasts':allsafe,
            'quality_admission':False,'production_application':False,'counts':counts,'worlds':reports,
            'aggregate':aggregates,'fixed_models':EXPECTED_MODELS,
            'interpolation':'one common theta; 0 learned, 1 independent; normalized endpoint rows, expected fees and terminal rewards',
            'scope_exclusions':['physical CTMC parameter interpolation','state-dependent rectangular mixtures',
                'new world generalization','all-parent-state protection','native whole-network F32 execution'],
            'initial_binding':initial,'terminal_binding':terminal,'terminal_identity_closure_passed':True,
            'profile_before':profile_before,'profile_after':profile_after,
            'inner_CPU_seconds_before_final_writes':time.process_time()-BOOT_CPU,
            'inner_wall_seconds_before_final_writes':time.monotonic()-BOOT_WALL}
        result_pin=e.save('RESULT.json',result,final=True)
        e.save('MANIFEST.json',{'files':dict(e.files),'self_excluded':True},final=True)
        e.save('COMPLETE.json',{'status':'COMPLETE','result':result_pin,
            'continuous_all_state_nondecrease_proven_for_both_contrasts':allsafe,'quality_admission':False},final=True)
        return 0
    except BaseException as error:
        e.save('FAILURE.json',{'status':'INCOMPLETE_NO_RETRY','event_key':p['event_key'],
            'error_type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()[-14000:],
            'counts':counts,'world':current_world,'arm':current_arm,'quality_admission':False,
            'no_depth_extension_or_target_change':True},final=True)
        e.save('PARTIAL_MANIFEST.json',{'files':dict(e.files),'self_excluded':True},final=True)
        raise

if __name__=='__main__':raise SystemExit(main())
