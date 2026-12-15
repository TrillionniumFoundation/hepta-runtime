# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Native integer intervals and fixed-threshold group certificates, no host DP."""
from fractions import Fraction as F
from common import need,record,digest
from lpm_support import K,S,ALPHA,GROUPS,exact,bound,bump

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

def certify(p,decoded,root_atoms,c,check):
    values=decoded["values_raw"];obj=p["objective"];n=len(values)
    need(len(p["ticks"])==len(p["exact_zero_by_original_support"])==n,"certificate extents")
    classifications={};zero_count=0;root_interval=None
    for i,W in enumerate(values):
        if i%64==0:check()
        center=F(S*W,K);epsilon=error(6-p["ticks"][i],obj)
        if obj!="primary":
            need(W>=0,"nonnegative LPM integer value")
            if p["exact_zero_by_original_support"][i]:
                need(W==0,"preproved original/native zero must agree")
                epsilon=F(0);zero_count+=1
            lo=max(F(0),center-epsilon);hi=center+epsilon
        else:lo,hi=center-epsilon,center+epsilon
        if i==0:root_interval=(lo,hi)
        if obj=="primary":
            need(lo<=p["AXIS1_values"][i]<=hi,"native primary contains retained exact AXIS1 value")
            bump(c,"primary_retained_containment_rows")
            cl=classify(lo-p["A_values"][i],hi-p["A_values"][i])
            classifications[cl]=classifications.get(cl,0)+1
        elif obj=="es0":
            need(lo<=p["ES0_values"][i]<=hi,"native ES0 contains retained exact risk metric")
            bump(c,"es0_retained_containment_rows")
    tau=exact(p["tau_exact"])
    if obj=="primary":
        target=p["AXIS1_values"][0]
        old=p["A_values"][0]
    else:
        target=bound(sum((max(F(0),tau-x)*mass for x,mass in root_atoms),F(0)))
        old=None
        need(root_interval[0]<=target<=root_interval[1],"native LPM root contains original atoms")
        if obj=="lpm_tau_A":bump(c,"lpm_root_retained_containment_rows")
        else:need(target==p["ES0_values"][0],"retained ES0 atom/metric equality")
    result={"world":p["world"],"law":p["law"],"objective":obj,"states":n,
        "S":S,"K":K,"tau_exact":p["tau_exact"],
        "root_value_interval_exact":[str(x) for x in root_interval],
        "root_retained_target_exact":str(target),
        "root_native_integer":values[0],
        "root_error_radius_exact":str(F(0) if p["exact_zero_by_original_support"][0]
              else error(6-p["ticks"][0],obj)),
        "uniform_physical_error_bound_exact":str(error(6,obj)),
        "root_structural_exact_zero":p["exact_zero_by_original_support"][0],
        "structural_zero_states":zero_count,
        "zero_support_certificate_sha256":digest(list(p["exact_zero_by_original_support"])),
        "zero_induction_rule":p["zero_induction_rule"],
        "terminal_targets_sha256":p["terminal_targets_sha256"],
        "AXIS1_action_sha256":p["AXIS1_action_sha256"],
        "source_rows":p["source_rows"],"pointwise_residuals":p["pointwise_residuals"],
        "all_state_quantization_error_formula":"h=6-tick; zero iff predetermined support proof; see frozen theorem",
        "primary_state_delta_classes":classifications,
        "all_state_non_drop_gate":False}
    if old is not None:
        delta=(root_interval[0]-old,root_interval[1]-old)
        result.update(A_root_exact=str(old),root_delta_interval_exact=list(map(str,delta)),
            root_delta_class=classify(*delta))
    return result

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
