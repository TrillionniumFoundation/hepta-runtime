"""Tiny synthetic qualification of original encoding and bundled start API."""
from pathlib import Path
from fractions import Fraction as F
from types import SimpleNamespace as N
import argparse
import copy
import datetime
import hashlib
import json
import os
import tempfile
import traceback
import numpy as np
import bridge
from freeze_protocol import CODE

HERE = Path(__file__).resolve().parent


def toy(refs):
    def terminal(value):
        return N(reward_lower=F(value),reward_upper=F(value),edges=())
    def wait():
        return N(reward_lower=F(0),reward_upper=F(0),
                 edges=(N(lower=F(1),upper=F(1),child=1,fee=F(1,8)),))
    points = {
        "learned":((terminal(0),wait(),terminal(F(1,4))),(terminal(1),)),
        "independent":((terminal(0),wait(),terminal(F(1,4))),(terminal(F(3,4)),))}
    theta = np.zeros((3,49));theta[0,48]=-0.25
    H = np.zeros((2,49));H[:,-1]=1.
    scores = np.zeros((2,6));scores[:,1]=-0.25;scores[0,4]=0.25;scores[1,4]=1.
    world = dict(public=dict(id="synthetic_two_state"),action_map=[[0,1,4],[4]],
        H=H,base_scores=scores,points=points,
        baseline_values={"learned":[F(1,4),F(1)],"independent":[F(1,4),F(3,4)]})
    problem = refs.planner.prepare([world],theta,F(1),F(1,8))
    delta = [F(0)]*147;delta[48]=F(3,4)
    values = [{"learned":[F(7,8),F(1)],"independent":[F(5,8),F(3,4)]}]
    x,semantic,record = bridge.construct(problem,[world],delta,[[1,4]],values)
    return world,problem,delta,values,x,semantic,record


def checks():
    refs = bridge.references()
    world,problem,delta,values,x,semantic,construction = toy(refs)
    identity = bridge.matrix_identity(problem)
    exact,detail = bridge.audit_vector(problem,x)
    assert construction["variables"]==155 and construction["role_counts"]=={"Q_delta":147,"known_law_V":4,"onehot":4}
    assert exact["constraints"]==22 and exact["strict_exact_encoded_primal_feasible"]
    assert exact["within_declared_warmstart_tolerance"] and F(exact["exact_stored_objective"])==F(-3,4)
    records = [dict(name="hand_two_state_two_law_complete_incumbent",
                    variables=155,constraints=22,exact_objective="-3/4",strict_exact_feasible=True)]
    z = problem["variable_map"][0]["z"][0][1]
    v = problem["variable_map"][0]["values"]["learned"][0]
    for name,index,change,field in [
        ("onehot_fraction_refused",z,F(-1,2),"exact_stored_integrality_violation_max"),
        ("box_violation_refused",0,F(10001,10000),"exact_stored_bound_violation_max"),
        ("bellman_row_only_violation_refused",v,F(-1,1024),"exact_stored_row_violation_max")]:
        bad=x.copy();bad[index]+=float(change)
        report,_ = bridge.audit_vector(problem,bad)
        assert not report["within_declared_warmstart_tolerance"] and F(report[field])>F(1,100000000)
        records.append(dict(name=name,rejected=True,violation_exact=report[field]))
    nearly=x.copy();nearly[v]-=2.**-30
    near_report,_ = bridge.audit_vector(problem,nearly)
    assert near_report["within_declared_warmstart_tolerance"] and not near_report["strict_exact_encoded_primal_feasible"]
    assert F(near_report["exact_stored_row_violation_max"])==F(1,2**30)
    records.append(dict(name="subtolerance_is_not_strict_exact_feasibility",exact_violation="1/1073741824"))
    refusals=[]
    bad=x.copy();bad[0]=np.nan
    duplicate=copy.deepcopy(problem)
    duplicate["variable_map"][0]["z"][1][0]=duplicate["variable_map"][0]["z"][0][1]
    wrong_kind=copy.deepcopy(problem);wrong_kind["integrality"][0]=2
    cases=[
        ("nonfinite_vector",lambda:bridge.audit_vector(problem,bad)),
        ("duplicate_column_assignment",lambda:bridge.construct(duplicate,[world],delta,[[1,4]],values)),
        ("unsupported_semicontinuous_domain",lambda:bridge.audit_vector(wrong_kind,x))]
    for name,call in cases:
        try:call()
        except ValueError:refusals.append(name)
        else:raise AssertionError("expected refusal: "+name)
    # The exact actual difference need not be representable in one float64,
    # yet the rounded increment can reconstruct the identical stored model.
    delta2=delta.copy();delta2[0]=F(1,4)-F(1,2**80)
    x2,_,rounding = bridge.construct(problem,[world],delta2,[[1,4]],values)
    assert F(rounding["max_Q_delta_rounding_error_exact"])==F(1,2**80)
    theta=np.zeros((4,49));theta[0,0]=2.**-80;theta[0,48]=-0.25
    base=dict(network=dict(w2=theta[:,:48].tolist(),b2=theta[:,48].tolist()),marker="synthetic_only")
    expected=copy.deepcopy(base);expected["network"]["w2"][0][0]=0.25;expected["network"]["b2"][0]=0.5
    ctx=N(head=lambda model:np.c_[model["network"]["w2"],model["network"]["b2"]])
    follow=N(canonical=bridge.canonical)
    with tempfile.TemporaryDirectory(prefix="wsp27_incumbent_oracle_") as folder:
        _,_,serialized = refs.margin.serialize_candidate(x2[:147],base,theta,ctx,follow,Path(folder))
    assert serialized["candidate_canonical_sha256"]==bridge.sha(bridge.canonical(expected).encode())
    records.append(dict(name="nonrepresentable_delta_roundtrip_same_model",exact_rounding_error=str(F(1,2**80))))
    backend=bridge.backend_identity()
    options=dict(time_limit=5.0,mip_max_nodes=100,mip_rel_gap=0.0,presolve="on",log_to_console=False)
    events=[]
    solution,receipt=bridge.warm_solve(problem,x2,options,backend,events.append)
    assert len(events)==1 and solution is not None and receipt["solver_candidate_available"]
    assert receipt["backend_model_echo_exact"] and receipt["pre_run_stored_start_equal"]
    checked,_=bridge.audit_vector(problem,solution)
    assert checked["within_declared_warmstart_tolerance"]
    assert abs(F(checked["exact_stored_objective"])-F(-3,4))<F(1,10**10)
    assert bridge.matrix_identity(problem)==identity
    records.append(dict(name="one_bundled_highs_full_seed_run",known_optimum_exact="-3/4",
        actual_minimized_objective=receipt["minimized_objective"],model_status=receipt["model_status"],
        full_model_echo=True,returned_candidate_gate=True))
    return records,refusals,backend,receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=HERE/"QUALIFICATION.json")
    args=parser.parse_args()
    if args.output.exists():
        raise ValueError("create-only qualification result")
    if hasattr(os,"sched_getaffinity"):
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    source={name:hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in CODE}
    try:
        records,refusals,backend,receipt=checks()
    except BaseException as error:
        identity=bridge.sha(bridge.canonical(source).encode())[:16]
        path=args.output.with_name("QUALIFICATION_FAILED_"+identity+".json")
        with path.open("x") as stream:
            json.dump(dict(status="failed",source_sha256=source,error_type=type(error).__name__,
                message=str(error),traceback=traceback.format_exc(),real_problem_solver_calls=0,
                real_checkpoint_reads=0,real_model_forward_calls=0),stream,indent=2,sort_keys=True)
            stream.write("\n")
        raise
    report=dict(schema="wsp27-small-synthetic-qualification-v1",status="pass",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_sha256=source,
        backend_identity=backend,checks=records,refusals=refusals,synthetic_backend_receipt=receipt,
        synthetic_backend_run_calls=1,real_problem_solver_calls=0,real_checkpoint_reads=0,
        real_model_forward_calls=0,synthetic_checkpoint_serializations=1,
        scope="two-state hand optimum, complete layout/residual checks and one bundled setSolution/run")
    with args.output.open("x") as stream:
        json.dump(report,stream,indent=2,sort_keys=True,allow_nan=False);stream.write("\n")
    print(json.dumps(dict(status="pass",checks=len(records),refusals=len(refusals),
                          synthetic_backend_runs=1,real_problem_solver_calls=0)))


if __name__=="__main__":
    main()

