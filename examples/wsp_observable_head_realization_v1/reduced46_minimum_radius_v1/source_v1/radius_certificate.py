"""Exact necessary radius certificate on the original retained row problem."""
import math
from fractions import Fraction as F
from capture_io import need
TAU=F(1,65536)
def certify(data,solver,c,check):
    rows=data["rows"];raw=solver.get("row_dual");q=[F(0)]*147;beta=F(0);support=[]
    valid=isinstance(raw,list) and len(raw)==len(rows)+294 and all(type(x) in (int,float) and math.isfinite(float(x)) for x in raw)
    positive=[] if not valid else [i for i in range(len(rows)) if float(raw[i])>0]
    chosen=sorted(positive,key=lambda i:(-float(raw[i]),i))[:1024]
    if not chosen:
        return {"kind":"TRIVIAL_RHO_GE_ZERO","lower_radius_exact":"0","q":[],"support":[],
          "global_uniform_reference_excluded":False,"reference_Frobenius1_uniform_excluded":False,
          "whole_F64_program_excluded":False,"solver_status_used_as_proof":False}
    total=sum((F(float(raw[i])) for i in chosen),F(0));need(total>0,"positive exact multiplier mass")
    strict_mass=F(0)
    for i in chosen:
        check();r=rows[i];mu=F(float(raw[i]))/total;beta+=mu*r.m
        if r.strict:strict_mass+=mu
        for action,sign in ((r.target,1),(r.competitor,-1)):
            if action not in (1,2,3):continue
            for j,x in enumerate(data["H"][r.flat]):
                q[(action-1)*49+j]+=mu*sign*F(float(x));c["dual_coefficient_products"]+=1
        support.append({"row":i,"flat":r.flat,"target":r.target,"competitor":r.competitor,
            "strict":r.strict,"mu_exact":str(mu),"original_m_exact":str(r.m),
            "original_rhs_exact":str(TAU-r.m),"raw_dual_word":float(raw[i]).hex()})
        c["exact_dual_rows"]+=1
    need(sum((F(s["mu_exact"]) for s in support),F(0))==1,"exact nonnegative simplex")
    n=sum(map(abs,q),F(0));n2=sum((x*x for x in q),F(0));c["q_norm2_products"]+=147
    numerator=TAU-beta
    global_uniform=(n==0 and numerator>0)
    lower=None if global_uniform else max(F(0),numerator/n) if n else F(0)
    l2lower2=(numerator*numerator/n2) if numerator>0 and n2 else None
    cap_excluded=global_uniform or (l2lower2 is not None and l2lower2>1)
    return {"kind":"ORIGINAL_NONNEGATIVE_ROW_COMBINATION","scope":"Fixed stored-H exact reference affine uniform-tau problem",
        "original_unrounded_RHS":True,"discarded_proposal_coefficients_restored":True,
        "normalized_mu_sum_exact":"1","raw_positive_rows":len(positive),"selected_support":len(chosen),
        "normalization_raw_sum_exact":str(total),"beta_exact":str(beta),"q":list(map(str,q)),
        "q_L1_exact":str(n),"q_L2_squared_exact":str(n2),"rhs_numerator_exact":str(numerator),
        "lower_radius_exact":None if lower is None else str(lower),
        "reference_norm2_lower_bound_exact":None if l2lower2 is None else str(l2lower2),
        "global_uniform_reference_excluded":global_uniform,
        "global_closed_label_reference_excluded":n==0 and beta<0,
        "reference_Frobenius1_closed_label_excluded":beta<0 and beta*beta>n2,
        "reference_Frobenius1_first_index_excluded":(beta<0 and beta*beta>n2) or (beta<=0 and beta*beta==n2 and strict_mass>0),
        "global_first_index_reference_excluded":n==0 and (beta<0 or beta==0 and strict_mass>0),
        "strict_support_mass_exact":str(strict_mass),
        "reference_Frobenius1_uniform_excluded":cap_excluded,
        "solver_status_used_as_proof":False,"whole_F64_program_excluded":False,"support":support}
def check_point(data,delta,c,check):
    values={};minimum=None;first_fail=uniform_fail=0;examples=[]
    def score(flat,action):
        if action not in (1,2,3):return F(0)
        key=(flat,action)
        if key not in values:
            x=F(0);block=(action-1)*49
            for j,h in enumerate(data["H"][flat]):
                x+=delta[block+j]*F(float(h));c["exact_candidate_products"]+=1
            values[key]=x
        return values[key]
    for index,r in enumerate(data["rows"]):
        if index%128==0:check()
        gap=r.m+score(r.flat,r.target)-score(r.flat,r.competitor)
        minimum=gap if minimum is None else min(minimum,gap)
        first_ok=gap>0 if r.strict else gap>=0
        first_fail+=int(not first_ok);uniform_fail+=int(gap<TAU)
        c["exact_candidate_rows_checked"]+=1
        if (not first_ok or gap<TAU) and len(examples)<32:
            examples.append({"row":index,"gap_exact":str(gap),"first_index_pass":first_ok,"uniform_pass":gap>=TAU})
    return {"reference_rows_checked":len(data["rows"]),"minimum_margin_exact":str(minimum),
        "first_index_violations":first_fail,"uniform_violations":uniform_fail,
        "first_index_pass":first_fail==0,"uniform_tau_pass":uniform_fail==0,
        "first32_failures":examples,"model_forward_calls":0}
