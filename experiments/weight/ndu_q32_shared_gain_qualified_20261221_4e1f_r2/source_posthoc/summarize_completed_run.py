"""Read saved R2 counters and receipts; no oracle, native, VM or model execution."""
from pathlib import Path
from collections import Counter
import hashlib,json,sys
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p,h):
    assert digest(p)==h,str(p)
    return json.loads(p.read_bytes())
def account(r):
    m=read(r/'MEASUREMENTS.private.json','09f3dcc234955ed40a484a9b311ced7f41978b3c587af6ce744e5a77106833b4')
    old=read(r/'R1_RESULT_ACCOUNTING.original.json','2304179913fcbcd540002c982c4ed3c05b88cfa777d7e99cc4eba28ddbed88a5')
    pc=read(r/'SAVED_ORACLE_CHECK.json','66c219d517d777a6fdfc6a6e49dd15316a809848262885833f701e9a9004a8fe')
    owner=read(r/'POSTCHECK_OWNER.json','05c4bd30e3ef483843a6fc73d1a9c0d1489e2cc93945b8909ef549907646ca07')
    ev=read(r/'EVALUATION_RECEIPT.private.json','7b5d1716f1707727f78efd28eedb3d8be01c59531e389f82c136612b20edaae6')
    assert old['status']=='NOT_QUALIFIED_BUDGET_EXCEEDED'
    assert m['outcome']==ev['outcome']=='unchanged'
    assert m['planned_workload_complete'] is ev['planned_workload_complete'] is True
    assert ev['report_complete'] is ev['termination_confirmed'] is True
    assert ev['adopted'] is False and pc['status']=='PASS'
    assert owner['exit_code']==0 and owner['timeout'] is False and owner['child_reaped'] is True
    rows=m['observations'];roles=('baseline_native','candidate_native','baseline_vm','candidate_vm')
    assert len(rows)==m['planned_cases']==256 and [x['index'] for x in rows]==list(range(256))
    counts={k:dict(Counter(x[k]['status'] for x in rows)) for k in roles}
    assert counts==pc['role_record_checks'] and all(v=={'returned':232,'trapped':24} for v in counts.values())
    ns=m['native_runs'];vs=m['reference_runs'];traps=[t for v in ns.values() for t in v['traps']]
    assert len(traps)==48 and all(t['started'] is t['termination_confirmed'] is True and t['status']=='trapped' for t in traps)
    nw={k:int(v['normal']['wall_ns'])+sum(int(t['wall_ns']) for t in v['traps']) for k,v in ns.items()}
    vw={k:int(v['wall_ns']) for k,v in vs.items()}
    ffi={k:int(v['total_native_ns']) for k,v in ns.items()}
    calls=sum(v['normal']['report']['measured_calls'] for v in ns.values())
    vm=sum(v['report']['completed_cases'] for v in vs.values());assert calls==464 and vm==512
    arts={}
    for name in ('MEASUREMENTS.private.json','PROGRAM_CORE.json','native.so','native.o','BUILD_RECEIPT.private.json','EVALUATION_RECEIPT.private.json','SAVED_ORACLE_CHECK.json','POSTCHECK_OWNER.json'):
        p=r/name;arts[name]={'bytes':p.stat().st_size,'sha256':digest(p)}
    assert all(arts[n]==old['artifacts'][n] for n in ('PROGRAM_CORE.json','native.so','native.o'))
    cost={'native_process_wall_ns_by_role':nw,'native_process_wall_ns_total':sum(nw.values()),
      'reference_process_wall_ns_by_role':vw,'reference_process_wall_ns_total':sum(vw.values()),
      'reference_section_wall_ns_recorded':int(m['reference_wall_ns']),
      'reference_section_and_process_wall_are_distinct_samples':True,
      'sum_disjoint_recorded_child_wall_ns':sum(nw.values())+sum(vw.values()),
      'normal_ctypes_scalar_call_elapsed_ns_by_role':ffi,'normal_ctypes_scalar_call_elapsed_ns_nested_do_not_add':True,
      'native_phase_budget_ms':90000,'postcheck_reaped_child_CPU_seconds':owner['reaped_child_CPU_seconds'],
      'postcheck_owner_wait_wall_seconds':owner['wall_seconds'],'postcheck_qualifier_inner_CPU_ns':pc['cpu_ns'],
      'postcheck_qualifier_inner_wall_ns':pc['wall_ns'],'postcheck_inner_samples_nested_do_not_add':True,
      'entire_event_cpu_seconds':None,'entire_event_wall_seconds':None,'agent_model_tokens':None,
      'scope':'Child wall is not CPU, whole-event wall or a speedup. Full-cost-ledger remains an immutable private handle, without downloading unrelated service history.'}
    cumul={'events':[old['event_key'],'wsp4e1f-ndu-q32-shared-instant-gain-20261221-r2'],
      'original_R1_result_sha256':digest(r/'R1_RESULT_ACCOUNTING.original.json'),'original_R1_status_unchanged':old['status'],
      'native_process_wall_ns_total':old['cost']['native_process_wall_ns_total']+sum(nw.values()),
      'reference_process_wall_ns_total':old['cost']['reference_process_wall_ns_total']+sum(vw.values()),
      'sum_disjoint_recorded_child_wall_ns':old['cost']['sum_disjoint_recorded_child_wall_ns']+cost['sum_disjoint_recorded_child_wall_ns'],
      'normal_native_scalar_invocations_measured':old['normal_native_scalar_invocations_measured']+calls,
      'native_expected_trap_processes_started':old['native_expected_trap_processes_started']+len(traps),
      'native_expected_trap_processes_observed_trapped':old['native_expected_trap_processes_observed_trapped']+len(traps),
      'native_expected_trap_processes_budget_stopped':old['native_expected_trap_processes_budget_stopped'],
      'top_level_vm_cases_completed':old['top_level_vm_cases_completed']+vm,'postcheck_invocations':1,
      'entire_CPU_seconds':None,'entire_wall_seconds':None,'agent_model_tokens':None,'not_a_unified_CPU_or_billing_total':True}
    return {'schema':'hepta.ndu.shared-gain.retained-accounting.v2','event_key':'wsp4e1f-ndu-q32-shared-instant-gain-20261221-r2',
      'status':'QUALIFIED_FIXED_256_CASES','outcome':'unchanged','report_complete':True,'planned_workload_complete':True,
      'termination_confirmed':True,'planned_cases':256,'normal_cases':232,'expected_trap_cases':24,
      'saved_observation_rows':256,'saved_role_records':1024,'record_count_is_not_execution_count':True,'role_status_counts':counts,
      'normal_native_scalar_invocations_measured':calls,'native_expected_trap_processes_started':48,
      'native_expected_trap_processes_observed_trapped':48,'native_expected_trap_processes_budget_stopped':0,
      'native_trap_function_entry_not_independently_instrumented':True,'top_level_vm_cases_completed':vm,
      'explicit_scientific_tool_calls':{'context':1,'candidate_import':0,'core_admission':1,'emit':1,'encoding_check':1,'evaluate':1,'postcheck':1,'adopt':0,'model':0},
      'encoding_check_includes_internal_reemission':True,'core_admission_status':'proved_under_installed_profile',
      'encoding_check_status':'proved_same_implementation_reemission','independent_machine_semantic_refinement_requested':False,
      'universal_machine_refinement_proved':False,'frozen_integer_oracle_postcheck_executed':True,
      'frozen_integer_oracle_pass_claim':True,'model_quality_or_speedup_claim':False,
      'baseline_and_candidate_native_sha_equal':m['baseline_artifact']['sha256']==m['candidate_artifact']['sha256'],
      'artifact_bytes_each':int(m['baseline_value']),'R1_Core_object_native_bytes_equal':True,
      'budget_change_is_phase_60s_to_90s':True,'derived_child_CPU_limit_follows_remaining_phase_budget':True,
      'cost':cost,'R1_plus_R2_cumulative_recorded_scopes':cumul,'artifacts':arts,
      'posthoc_method':'Parse only original saved status/count/time and already completed oracle receipts; no new oracle invocation, native/VM case, model, solver or case generation.'}
if __name__=='__main__':
    r=Path(sys.argv[1]);result=account(r)
    p=r/'RESULT_ACCOUNTING.json'
    with p.open('x') as f:json.dump(result,f,ensure_ascii=False,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps({'status':result['status'],'sha256':digest(p),'bytes':p.stat().st_size,'cost':result['cost'],'cumulative':result['R1_plus_R2_cumulative_recorded_scopes']},sort_keys=True))
