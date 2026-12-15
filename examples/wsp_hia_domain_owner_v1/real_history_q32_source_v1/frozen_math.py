# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Original frozen native192 error/classification/aggregation functions; no native calls."""
from fractions import Fraction as F
from axis1_io import need
from exact_q32 import rational as exact, GROUPS
K=1<<32
S=16
ALPHA=F(1,20)
def bound(x):
    need(type(x) is F and x.numerator.bit_length()<=32768 and x.denominator.bit_length()<=32768,"bounded exact source arithmetic")
    return x

def error(h,objective):
    need(type(h) is int and 0<=h<=6,"remaining tick bound")
    if objective=="primary":
        return F(S,K)*(F(h+1,2)+F(63*h*(h+1),8)+F(64*h,2))
    need(objective in ("lpm_tau_A","es0"),"fixed objective")
    # Includes input reward/coefficient quantization AND native product RNE.
    return F(S,K)*(F(1,2)+h*(F(63,4)+F(64,2)))

def classify(lo,hi):
    need(lo<=hi,"ordered interval")
    if lo==hi==0:return "EXACT_ZERO"
    if lo>0:return "STRICT_POSITIVE"
    if hi<0:return "STRICT_NEGATIVE"
    if lo==0:return "NONNEGATIVE"
    if hi==0:return "NONPOSITIVE"
    return "UNRESOLVED"

def aggregate(reports,groups,prior,c):
    need(len(reports)==192 and len({(r["world"],r["law"],r["objective"])
         for r in reports})==192,"all fixed192 result identities")
    lookup={(r["world"],r["law"],r["objective"]):r for r in reports}
    out={};primary_groups=[]
    for group in GROUPS:
        split,law=group.split("/")
        sums={obj:[F(0),F(0)] for obj in ("primary","lpm_tau_A","es0")}
        exact_primary=F(0);exact_threshold_lpm=F(0)
        for i in range(16):
            world=split+"_"+str(i).zfill(2)
            for obj in sums:
                r=lookup[(world,law,obj)]
                field="root_delta_interval_exact" if obj=="primary" else "root_value_interval_exact"
                lo,hi=map(exact,r[field]);sums[obj][0]+=lo/16;sums[obj][1]+=hi/16
                if obj=="primary":
                    exact_primary+=(exact(r["root_retained_target_exact"])-exact(r["A_root_exact"]))/16
                elif obj=="lpm_tau_A":exact_threshold_lpm+=exact(r["root_retained_target_exact"])/16
        tau=groups[group]["tau_A"];base=groups[group]["A"];b4=groups[group]["AXIS1_exact"]
        cvar_lower=bound(tau-sums["lpm_tau_A"][1]/ALPHA)
        cvar_delta_lower=cvar_lower-base["cvar"]
        es_delta=(sums["es0"][0]-base["es0"],sums["es0"][1]-base["es0"])
        need(cvar_lower<=b4["cvar"] and es_delta[0]<=b4["es0"]-base["es0"]<=es_delta[1],
             "retained actual risk lies above native CVaR lower/inside ES0 interval")
        need(exact_primary==exact(prior["candidate_evaluations"]["1"][
             "group_primary_delta_exact"][group]),"same prior group primary objective")
        flags={"primary_mean_non_drop":sums["primary"][0]>=0,
               "lower_CVaR_non_drop":cvar_delta_lower>=0,
               "ES0_non_increase":es_delta[1]<=0}
        out[group]={"roots":16,"tau_A_exact":str(tau),
            "primary_delta_interval_exact":list(map(str,sums["primary"])),
            "primary_delta_class":classify(*sums["primary"]),
            "retained_primary_delta_exact":str(exact_primary),
            "LPM_tau_A_interval_exact":list(map(str,sums["lpm_tau_A"])),
            "retained_candidate_LPM_at_tau_A_exact":str(exact_threshold_lpm),
            "baseline_CVaR_exact":str(base["cvar"]),
            "candidate_CVaR_lower_bound_exact":str(cvar_lower),
            "CVaR_delta_lower_bound_exact":str(cvar_delta_lower),
            "candidate_retained_CVaR_exact":str(b4["cvar"]),
            "CVaR_gate_class":"PROVED_NONDECREASE" if flags["lower_CVaR_non_drop"] else "UNRESOLVED",
            "ES0_delta_interval_exact":list(map(str,es_delta)),
            "ES0_gate_class":"PROVED_NONINCREASE" if flags["ES0_non_increase"] else "UNRESOLVED",
            "baseline_ES0_exact":str(base["es0"]),"candidate_retained_ES0_exact":str(b4["es0"]),
            "gates":flags}
        primary_groups.append(sums["primary"])
    J=(sum((p[0] for p in primary_groups),F(0))/4,
       sum((p[1] for p in primary_groups),F(0))/4)
    prior_J=exact(prior["candidate_evaluations"]["1"]["delta_J_exact"])
    need(J[0]<=prior_J<=J[1],"same prior J within native interval")
    all_gates=J[0]>0 and all(all(x["gates"].values()) for x in out.values())
    return {"status":"CERTIFIED_FIXED_LAW_AXIS1" if all_gates else "UNRESOLVED_NATIVE_CERTIFICATE",
        "groups":out,"J_delta_interval_exact":list(map(str,J)),
        "J_delta_class":classify(*J),"retained_actual_delta_J_exact":str(prior_J),
        "strict_J_gate":J[0]>0,"all_declared_native_gates_certified":all_gates,
        "complete_execution_is_not_an_acceptance_claim":True,
        "baseline_quantiles_precommitted_from_prior_A_mixtures":True,
        "candidate_reference_proposal_index":1,"native_policy_search":False,
        "unknown_true_law_or_Pocket4_production_claim":False,
        "new_model_or_host_DP_calls":0,"production_adoption":False,
        "prior_Stage_B_scientific_result_unchanged":True}
