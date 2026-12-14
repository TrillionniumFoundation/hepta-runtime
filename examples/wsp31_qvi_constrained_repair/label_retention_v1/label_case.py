"""One fixed closed-label case: retained baseline, exact LP/QP, original oracle candidate."""
from pathlib import Path
import datetime
from fractions import Fraction as F
import io
import json
import os
import time
import traceback
import numpy as np
import highs_adapter_v2 as adapter
import label_certificates as cert
from label_problem import assemble,encode_candidate,TAU,RADIUS,HEAD_START,TOTAL_BYTES,exact_firstmax_retained
from input_binding import require,sha
from full_forward import run_full,metric_summary,sha_array
from retained_baselines import load_retained
from quality_gate import machine_gate


class ExperimentDeadline(RuntimeError):
    pass


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_bytes(path,body):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as f:
        f.write(body);f.flush();os.fsync(f.fileno())


def save(path,value):
    write_bytes(path,(json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+'\n').encode())


def save_arrays(path,arrays):
    buffer=io.BytesIO();np.savez_compressed(buffer,**arrays);write_bytes(path,buffer.getvalue())


def fraction(item):
    return F(int(item['numerator']),int(item['denominator']))


def array_packet(outputs):
    return {split+'__'+key:value for split,item in outputs.items() for key,value in item.items()}


def solver_summary(result):
    return {key:value for key,value in result.items() if key not in ('col_value','row_dual','col_dual')}


def valid_primal(result,n):
    values=result.get('col_value',[])
    return bool(result.get('value_valid') and len(values)==n and
                all(v is not None and np.isfinite(v) for v in values))


def valid_dual(result,m,n):
    rows,cols=result.get('row_dual',[]),result.get('col_dual',[])
    return bool(result.get('dual_valid') and len(rows)==m and len(cols)==n and
                all(v is not None and np.isfinite(v) for v in rows+cols))


def file_reference(path):
    body=path.read_bytes()
    return dict(name=path.name,bytes=len(body),sha256=sha(body))


def case_body(name,inputs,oracle,protocol,output,private,budget,progress,result):
    parent=inputs['parents'][name]
    progress['stage']=name+':load_retained_baseline'
    baseline,selection,audit=load_retained(inputs['retained_root'],name,protocol,inputs)
    result['retained_baseline_binding']=audit
    result['baseline_metrics']=audit['baseline_metrics']
    result['baseline_full_forward']=dict(reused_wsp31=True,original_oracle_batch_calls=0,
        examples=0,cached_physical_features_used=True,new_forward=False)
    result['historical_private_comparison']='Separate description; never a selection or gate input'
    result['selection']=dict(protected_rows=audit['protected_rows'],
        target_original_row_id=0,target_fit_position=audit['target_fit_position'],
        target_not_reselected=True,development_is_optimization_data=True,
        retained_selection_sha256=audit['selection_artifact']['sha256'])
    theta=np.frombuffer(parent['bytes'][HEAD_START:],dtype='<f8').copy()
    target=selection['target'];protected=selection['protected']
    progress['stage']=name+':assemble_exact_constraints'
    problem=assemble(selection['features'][protected],selection['labels'][protected],
                     selection['features'][target],selection['labels'][target],theta)
    cr,ae,m=problem['protection'],problem['target'],problem['target_margin']
    result['problem']=dict(physical_dimensions=90,lp_variables=91,
        protection_comparisons=cr.shape[0],target_comparisons=9,
        matrix_nonzeros=int(problem['lp']['matrix'].nnz),radius=cert.record(RADIUS),
        target_margin_required=cert.record(TAU),zero_update_signed_lp_witness_t=cert.record(min(m)),
        signed_lp_always_has_real_feasible_point=True,exact_problem_rhs_not_solver_rounded=True,
        retention_domain='C delta >= -C theta; closed exact-affine original labels',
        first_argmax_strict_ties_are_separate_gate=True,
        machine_only_domain_impossibility_claim=False)
    progress['stage']=name+':lp';progress['lp_attempts']+=1
    require(progress['lp_attempts']<=2,'LP attempt budget exceeded')
    save(output/(name+'__BEFORE_LP.json'),dict(utc=utc(),progress=progress.copy(),budget=budget.summary()))
    lp=adapter.solve(**problem['lp'])
    save(private/(name+'__lp.json'),lp);result['lp']=solver_summary(lp)
    upper={'valid':False,'reason':'No usable returned dual'}
    if valid_dual(lp,problem['lp']['matrix'].shape[0],91):
        upper=cert.lp_upper(cr,ae,m,problem['protection_original_lower'],lp['row_dual'])
    save(private/(name+'__lp_upper.json'),upper)
    result['lp_upper']={k:v for k,v in upper.items() if k not in ('target_multipliers','retention_multipliers')}
    primal={'exact_feasible':False,'reason':'No usable returned primal'}
    reachable={'exact_feasible':False,'reason':'No usable returned primal'}
    if valid_primal(lp,91):
        exact_lower=problem['exact_lp_lower']
        primal=cert.primal(problem['lp']['matrix'],exact_lower,lp['col_value'],
                          problem['lp']['col_lower'],problem['lp']['col_upper'])
        reachable=cert.primal(problem['qp']['matrix'],problem['exact_qp_lower'],lp['col_value'][:90],
                             problem['qp']['col_lower'],problem['qp']['col_upper'])
    result['lp_exact_primal']=primal;result['reachability_witness']=reachable
    unreachable=bool(upper['valid'] and fraction(upper['upper_bound'])<TAU)
    # The original fixed-tau primal is the exact reachability witness.
    # A rounded reported t may fail its own LP row check without invalidating
    # the same unchanged 90-coordinate witness for all original tau rows.
    qualified=bool(reachable['exact_feasible'])
    result['lp_reported_t_is_required_for_reachability']=False
    require(not (unreachable and qualified),'Contradictory exact LP certificates')
    if unreachable:
        result['status']='EXACT_AFFINE_LABEL_CLOSURE_UNREACHABLE_CERTIFIED';return
    if not qualified:
        result['status']='REACHABILITY_UNRESOLVED';return
    run_qp_candidate(name,inputs,oracle,protocol,output,private,budget,progress,result,baseline,selection,problem)


def run_qp_candidate(name,inputs,oracle,protocol,output,private,budget,progress,result,baseline,selection,problem):
    parent=inputs['parents'][name]
    progress['stage']=name+':qp';progress['qp_attempts']+=1
    require(progress['qp_attempts']<=2,'QP attempt budget exceeded')
    save(output/(name+'__BEFORE_QP.json'),dict(utc=utc(),progress=progress.copy(),budget=budget.summary()))
    qp=adapter.solve(**problem['qp'])
    save(private/(name+'__qp.json'),qp);result['qp']=solver_summary(qp)
    if not valid_primal(qp,90):
        result['status']='QP_NO_VALID_POINT';return
    progress['stage']=name+':serialized_candidate'
    encoded,_=encode_candidate(parent['bytes'],qp['col_value'])
    path=private/(name+'__candidate.hcsnq');write_bytes(path,encoded)
    reloaded=path.read_bytes()
    require(len(reloaded)==TOTAL_BYTES and reloaded[:HEAD_START]==parent['bytes'][:HEAD_START],
            'Serialized candidate changed the immutable physical model prefix')
    params=inputs['fmt'].decode(reloaded)
    require(inputs['fmt'].encode(params)==reloaded,'Candidate model-format roundtrip differs')
    old=np.frombuffer(parent['bytes'][HEAD_START:],dtype='<f8')
    new=np.frombuffer(reloaded[HEAD_START:],dtype='<f8')
    actual=cert.serialized_delta(old,new)
    result['private_candidate_written']=True
    result['candidate_artifact']=file_reference(path)
    result['serialized_update']=dict(
        exact_delta_definition='Fraction(new_F64_word) - Fraction(parent_F64_word)',
        changed_words=int(np.sum(old.view(np.uint64)!=new.view(np.uint64))),
        immutable_prefix_bytes=HEAD_START,immutable_prefix_equal=True,
        linf=cert.record(max(map(abs,actual),default=F(0))),
        squared_frobenius=cert.record(sum((d*d for d in actual),F(0))))
    save(private/(name+'__actual_delta.json'),dict(
        parent_sha256=sha(parent['bytes']),candidate_sha256=sha(reloaded),
        actual_serialized_delta=[cert.record(v) for v in actual],
        original_exact_qp_lower=[cert.record(q) for q in problem['exact_qp_lower']]))
    exact=cert.primal(problem['qp']['matrix'],problem['exact_qp_lower'],actual,
                     problem['qp']['col_lower'],problem['qp']['col_upper'])
    result['serialized_exact_primal']=exact
    if not exact['exact_feasible']:
        result['status']='SERIALIZED_PRIMAL_REJECTED';return
    firstmax=exact_firstmax_retained(problem,actual,selection['labels'][selection['protected']])
    result['serialized_exact_firstmax']=firstmax
    if not firstmax['passed']:
        result['status']='SERIALIZED_EXACT_FIRSTMAX_REJECTED';return
    if not valid_dual(qp,problem['qp']['matrix'].shape[0],90):
        result['status']='MINIMUM_NORM_BOUND_UNAVAILABLE';return
    # Original exact RHS directly from assemble, and reloaded word delta as primal.
    bound=cert.qp_bound(problem['qp']['matrix'],problem['exact_qp_lower'],problem['qp']['c'],
                        problem['qp']['col_lower'],problem['qp']['col_upper'],
                        qp['row_dual'],qp['col_dual'],actual)
    save(private/(name+'__qp_bound.json'),bound)
    result['minimum_norm_certificate']={k:v for k,v in bound.items()
        if k not in ('row_multipliers','lower_multipliers','upper_multipliers')}
    gap=fraction(bound['gap']);limit=F(protocol['minimum_norm_gap_max'])
    qualified=bool(bound['gap_is_suboptimality_upper_bound'] and F(0)<=gap<=limit)
    result['minimum_norm_certificate']['declared_gap_limit']=cert.record(limit)
    result['minimum_norm_certificate']['qualified']=qualified
    result['minimum_norm_certificate']['squared_distance_to_unique_optimum_upper_bound']=(
        cert.record(2*gap) if bound['gap_is_suboptimality_upper_bound'] and gap>=0 else None)
    result['minimum_norm_certificate']['nonzero_gap_is_exact_optimum']=False
    if not qualified:
        result['status']='MINIMUM_NORM_GAP_UNRESOLVED';return
    progress['stage']=name+':candidate_full_forward'
    save(output/(name+'__BEFORE_CANDIDATE.json'),dict(utc=utc(),progress=progress.copy(),budget=budget.summary()))
    candidate,timing=run_full(oracle,params,inputs['rows'],
        {'fit':inputs['fit_indices'],'development':inputs['dev_indices']},
        inputs['qio'].unique_inputs,budget,name,'candidate')
    result['candidate_full_forward']=timing
    path=private/(name+'__candidate.npz');save_arrays(path,array_packet(candidate))
    result['candidate_snapshot']=file_reference(path)
    result['machine_gate']=machine_gate(baseline,candidate,selection)
    result['accepted']=result['machine_gate']['passed']
    result['status']=('ACCEPTED_FINITE_LABEL_CLOSURE_REPAIR' if result['accepted'] else 'MACHINE_GATE_REJECTED')
    if result['accepted']:result['retained_artifact']='private_research_candidate'


def case_run(name,inputs,oracle,protocol,output,private,budget,progress):
    start,cpu=time.perf_counter(),time.process_time();calls=adapter.RUN_CALLS
    result=dict(parent=name,parent_artifact=dict(bytes=len(inputs['parents'][name]['bytes']),
        sha256=sha(inputs['parents'][name]['bytes'])),status='INCOMPLETE',accepted=False,
        production_adoption=False,old_ten_arm_results_unchanged=True,private_candidate_written=False,
        baseline_forward_calls=0,target_reselection=False,parent_mixing=False,
        retained_artifact='original_parent')
    try:
        case_body(name,inputs,oracle,protocol,output,private,budget,progress,result)
    except ExperimentDeadline:
        result['status']='GLOBAL_EXPERIMENT_DEADLINE'
        result['wall_seconds']=time.perf_counter()-start
        result['cpu_seconds']=time.process_time()-cpu
        result['actual_highs_run_calls']=adapter.RUN_CALLS-calls
        save(output/(name+'__DEADLINE_PARTIAL.json'),result)
        raise
    except Exception as error:
        result['status']='CASE_EXECUTION_ERROR'
        result['error']=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
    result.update(wall_seconds=time.perf_counter()-start,cpu_seconds=time.process_time()-cpu,
        actual_highs_run_calls=adapter.RUN_CALLS-calls,parent_checkpoint_bytes_retained=True,
        live_parameter_writes=0,live_rollback_claim=False,finite_exposed_fixture_scope_only=True,
        unseen_quality_claim=False,global_ndu_optimality_claim=False,
        old_science_unchanged=True,label_domain_is_exact_affine_closed=True)
    return result
