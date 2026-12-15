"""Exact weak dual on ORIGINAL rows, including the residual box term."""
from fractions import Fraction as F
import math
from capture_io import need
from physical_words import WORK_R,ACTUAL_R,TAU

MAX_SUPPORT=1024
def upper_certificate(data,rows,solver,c,check):
    raw=solver.get("row_dual")
    valid=isinstance(raw,list) and len(raw)==len(rows) and all(
        type(x) in (float,int) and math.isfinite(float(x)) for x in raw)
    positive=[] if not valid else [i for i,x in enumerate(raw) if float(x)>0]
    # Deterministic certificate-only truncation; it never changes the LP or point.
    selected=sorted(positive,key=lambda i:(-float(raw[i]),i))[:MAX_SUPPORT]
    q=[F(0) for _ in range(147)];weighted=F(0);support=[]
    if selected:
        weights=[F(float(raw[i])) for i in selected]
        total=sum(weights,F(0));need(total>0,"positive dual proposal mass")
        for index,weight in zip(selected,weights,strict=True):
            check();mu=weight/total;row=rows[index]
            weighted+=mu*row.m
            for action,sign in ((row.target,1),(row.competitor,-1)):
                if action not in (1,2,3):continue
                for j,value in enumerate(data["H"][row.flat]):
                    coefficient=F(float(value))*sign
                    if coefficient:
                        q[(action-1)*49+j]+=mu*coefficient
                        c["exact_dual_H_products_completed"]+=1
            c["exact_dual_rows_completed"]+=1
            support.append({"row":index,"flat":row.flat,"location":data["locations"][row.flat],
                "target":row.target,"competitor":row.competitor,"strict":row.strict,
                "mu_exact":str(mu),"original_m_exact":str(row.m),
                "solver_row_dual_word":float(raw[index]).hex()})
        need(sum((F(x["mu_exact"]) for x in support),F(0))==1,"exact nonnegative simplex")
        norm=sum(map(abs,q),F(0))
        work_uncapped=weighted+WORK_R*norm;actual_uncapped=weighted+ACTUAL_R*norm
        work=min(F(1),work_uncapped);actual=min(F(1),actual_uncapped)
        kind="ORIGINAL_ROW_WEIGHTED_SUM_PLUS_EXACT_BOX_RESIDUAL"
    else:
        total=F(0);norm=F(0);work=actual=F(1)
        work_uncapped=actual_uncapped=F(1);weighted=F(1)
        kind="TRIVIAL_T_LE_ONE_ONLY"
    report={
        "kind":kind,"scope":"Only the filtered safe-A-witness comparison system at original stored H; not the full safe-action OR domain.",
        "solver_status_used_as_proof":False,"original_unrounded_rhs":True,
        "dropped_numeric_proposal_coefficients_restored":True,
        "positive_raw_multipliers":len(positive),"selected_support":len(selected),
        "predeclared_support_cap":MAX_SUPPORT,"discarded_positive_multipliers":len(positive)-len(selected),
        "normalization_raw_sum_exact":str(total),"normalized_row_sum_exact":"1" if selected else "0",
        "cap_only_mass_exact":"0" if selected else "1",
        "weighted_original_rhs_exact":str(weighted),"q":list(map(str,q)),
        "residual_L1_exact":str(norm),
        "R_work_exact":str(WORK_R),"R_actual_exact":str(ACTUAL_R),
        "upper_work_uncapped_exact":str(work_uncapped),"upper_actual_uncapped_exact":str(actual_uncapped),
        "upper_work_exact":str(work),"upper_actual_exact":str(actual),
        "legacy_closed_label_field_disabled_for_new_domain":True,
        "chosen_witness_uniform_tau_domain_excluded_at_serialization_guard_box":actual<TAU,
        "required_uniform_tau_exact":str(TAU),
        "whole_F64_program_infeasibility_proven":False,
        "physical_error_envelope_proven":False,"support":support}
    nominal=F(1,16)
    nominal_upper=(min(F(1),weighted+nominal*norm) if selected else F(1))
    report["R_nominal_exact"]=str(nominal)
    report["upper_nominal_exact"]=str(nominal_upper)
    report["chosen_witness_closed_comparison_domain_excluded_at_nominal_box"]=nominal_upper<0
    report["chosen_witness_uniform_tau_domain_excluded_at_nominal_box"]=nominal_upper<TAU
    report["all_safe_action_policies_excluded"]=False
    report["actual_F64_safe_policies_excluded"]=False
    return report
