"""Small hand-oracle qualification; one tiny synthetic LP, no model reads."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import datetime
import hashlib
import json
import platform
import sys
import numpy as np
import scipy
import certificate as c
import diagnose
from run_diagnostic import terminal_label

HERE=Path(__file__).resolve().parent
LIMITS=dict(max_support=2008,max_equations=50,max_fraction_bits=65536,wall_seconds=30.)
CODE=("certificate.py","diagnose.py","run_diagnostic.py","qualify.py",
      "freeze_protocol.py","fetch_source_bundle.py")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,default=HERE/"QUALIFICATION.json")
    args=p.parse_args()
    if args.output.exists():raise FileExistsError("qualification is create-only")
    checks=[]
    def check(name,condition,detail=None):
        if not condition:raise AssertionError(name)
        checks.append(dict(name=name,status="pass",detail=detail))
    x=[(F(-1),F(1)),(F(1),F(1))]
    g=c.rows(x,[-1,1],2)
    r,w=c.positive(g,[2.,0.],2)
    check("strict_positive_and_homogeneous_scaling",r["strict_positive"] and
        r["minimum_margin_exact"]=="2" and r["normalized_lower_exact"]=="1" and
        not r["actual_beta_in_unit_box"])
    r,_=c.positive(g,[0.,0.],2)
    check("zero_candidate_is_not_strict_positive",not r["strict_positive"] and r["normalized_lower_exact"]=="0")
    r,_=c.positive(g,[-1.,0.],2)
    check("failed_candidate_uses_universal_zero_lower",r["minimum_margin_exact"]=="-1" and
        r["normalized_lower_exact"]=="0" and r["lower_basis"]=="universal zero beta and t=0")
    r,_=c.positive(g,[float("nan"),0.],2)
    check("nonfinite_beta_is_not_a_certificate",not r["available"])
    alias_x=[(F(-0.0),F(1)),(F(+0.0),F(1))]
    alias=c.alias_groups(alias_x,[-1,1])
    ar,aw=c.alias_witness(c.rows(alias_x,[-1,1],2),alias[0]["pair"],2)
    check("signed_zero_alias_exact_half_weights",len(alias)==1 and aw==[F(1,2)]*2 and
        ar["unbounded_nonseparability_proved"])
    same=c.alias_groups(alias_x,[1,1])
    check("same_label_alias_not_conflict",not same)
    xor_x=[(F(-1),F(-1),F(1)),(F(-1),F(1),F(1)),
           (F(1),F(-1),F(1)),(F(1),F(1),F(1))]
    xor_y=[1,-1,-1,1];xor=c.rows(xor_x,xor_y,3)
    check("xor_has_no_pair_alias",not c.alias_groups(xor_x,xor_y))
    r=c.verify_lambda(xor,[F(1,4)]*4,3)
    check("xor_hand_quarter_negative_certificate",r["unbounded_nonseparability_proved"] and
        r["normalized_upper_exact"]=="0")
    eps=F(1,2**60)
    r=c.verify_lambda(xor,[F(1,4)+eps,F(1,4)-eps,F(1,4),F(1,4)],3)
    check("tiny_nonzero_stationarity_not_impossibility",r["stationarity_l1_exact"]==str(4*eps)
        and not r["unbounded_nonseparability_proved"] and F(r["normalized_upper_exact"])>0)
    nr,nw=c.reconstruct_once(xor,[F(1,8),F(1,4),F(1,4),F(3,8)],3,LIMITS)
    check("single_fixed_support_exact_reconstruction",nr["certified"] and nw==[F(1,4)]*4 and
        not nr["support_changed_or_retried"])
    q=c.rows([(F(1),)]*3,[1,-1,-1],1)
    nr,nw=c.reconstruct_once(q,[F(1,16),F(1,16),F(7,8)],1,LIMITS)
    check("negative_fixed_free_solution_unresolved",nr["status"]=="unresolved_exact_solution_not_nonnegative"
        and nw==[F(1,2),F(-3,8),F(7,8)] and not nr["certified"])
    nr,nw=c.reconstruct_once(c.rows([(F(1),)],[1],1),[F(1)],1,LIMITS)
    check("inconsistent_exact_support_unresolved",nr["status"]=="unresolved_inconsistent_exact_support" and nw is None)
    nr,nw=c.reconstruct_once(xor,[F(1,4)]*4,3,dict(LIMITS,max_support=3))
    check("support_limit_refuses_without_retry",nr["status"]=="unresolved_resource_extent" and nw is None)
    nr,nw=c.reconstruct_once(xor,[F(1,4)]*4,3,dict(LIMITS,max_fraction_bits=1))
    check("fraction_bit_limit_refuses_without_retry",nr["status"]=="unresolved_resource_limit"
        and nr["reason"]=="fraction_bits" and nw is None)
    for values,expected in ((None,"unavailable"),([0.,0.],"zero_mass"),([float("inf"),0.],"nonfinite")):
        weights,record=c.normalized_marginals(values,2)
        check("dual_"+expected+"_uses_cap_only",weights is None and record["status"]==expected
            and record["normalized_upper_exact"]=="1")
    weights,record=c.normalized_marginals([-0.25,0.125,-0.75],3)
    check("dual_clipping_and_exact_normalization",weights==[F(1,4),F(0),F(3,4)] and record["support"]==[0,2])
    r=c.verify_lambda(g,[F(-1),F(2)],2)
    check("negative_lambda_rejected",not r["normalized"] and not r["unbounded_nonseparability_proved"])
    r=c.verify_lambda(g,[F(1),F(1)],2)
    check("unnormalized_lambda_rejected",not r["normalized"] and r["normalized_upper_exact"]=="1")
    mask=[True,True,False,False,True,True]
    label=terminal_label(mask,{0:F(0),4:F(-1,4),5:F(1,4)})
    check("exact_positive_gap_submit1",label["label"]==1 and label["gap_exact"]=="1/2"
        and label["terminal_optimal_set"]==[5] and not label["full_policy_action_target"])
    label=terminal_label(mask,{0:F(0),4:F(1,4),5:F(-1,4)})
    check("exact_negative_gap_submit0",label["label"]==-1 and label["terminal_optimal_set"]==[4])
    label=terminal_label(mask,{0:F(0),4:F(0),5:F(0)})
    check("zero_gap_no_direction_label",label["label"] is None and label["role"]=="zero_gap_tie"
        and label["terminal_optimal_set"]==[0,4,5])
    label=terminal_label([True,False,False,False,True,False],{0:F(0),4:F(1,4)})
    check("illegal_submit_excluded",label["label"] is None and label["role"]=="excluded_submits_not_both_legal")
    metadata=[dict(law="learned",context_sha256="s0"),dict(law="independent",context_sha256="s0")]
    ar=diagnose.alias_summary(alias,metadata)
    check("cross_law_alias_scope",ar["cross_law_pairs"]==1 and ar["same_law_pairs"]==0 and
        ar["same_full_state_task_and_mask_pairs"]==1 and not ar["original_shared_value_problem_impossibility_claim"])
    options=dict(solver_options=dict(time_limit=30.,presolve=True),reconstruction_limits=LIMITS)
    empty,_=diagnose.diagnose([],[],[],3,options)
    check("empty_target_vacuous_without_lp",empty["status"]=="vacuous_no_strict_targets" and empty["solver"]["solver_calls"]==0)
    callbacks=[]
    result,witness=diagnose.diagnose(xor_x,xor_y,[dict(law="synthetic",context_sha256=str(i))
        for i in range(4)],3,options,before_solve=lambda:callbacks.append("one"))
    check("one_tiny_xor_LP_exactly_certified",callbacks==["one"] and result["solver"]["solver_calls"]==1
        and result["status"]=="not_strictly_affine_separable" and
        result["negative_certificate"]["unbounded_nonseparability_proved"],
        dict(status=result["status"],solver=result["solver"],
             negative_source=result["negative_certificate_source"]))
    receipt=dict(schema="wsp29-synthetic-qualification-v1",status="pass",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        checks=checks,checks_passed=len(checks),scientific_data_read=False,checkpoint_reads=0,
        model_forward_calls=0,real_lp_solver_calls=0,synthetic_lp_solver_calls=1,
        reconstruction_resource_limits=LIMITS,synthetic_input_kind="hand specified",
        python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__,
        backend_identity=diagnose.backend_identity(),
        source_sha256={name:hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in CODE})
    with args.output.open("x") as f:
        json.dump(receipt,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="pass",checks=len(checks),synthetic_lp_solver_calls=1,
        qualification_sha256=hashlib.sha256(args.output.read_bytes()).hexdigest())))

if __name__=="__main__":main()

