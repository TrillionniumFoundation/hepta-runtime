"""Exact CE-only weak duals; a finite old-dual rescaling precedes at most one new LP."""
from fractions import Fraction as F
import math
from common import need,checked,fraction,record,display_fraction,save_json
from cached_problem import pair_coefficients,gradient_coefficients,LAYOUT,RHO,TAU,PREFIX_RANKS

def affine_bound(q,terms):
    support=checked(RHO*sum(map(abs,q),F()))
    upper=checked(sum(terms.values(),F())+support)
    return support,upper

def rescale_old_CE_dual(cache,budget,private):
    """sigma rescales nonnegative dual CE weights. It never scales or edits a model."""
    witness=cache.old_witness
    need(fraction(witness["lambda_sum"])==1,"Old target simplex identity")
    seen=set();em=[];cm=[];br_count=0
    for entry in witness["nonzero_normalized_multipliers"]:
        index=entry["solver_row_index"];role=entry["role"];weight=fraction(entry["normalized"])
        need(type(index) is int and index not in seen and weight>0,"Unique positive old multiplier")
        seen.add(index)
        if role=="E":
            need(61128<=index<61137,"Old E multiplier row")
            em.append((index-61128,weight))
        elif role=="CE":
            need(61137<=index<67929,"Old CE multiplier row")
            cm.append((index-61137,weight))
        elif role=="Brier":
            need(67929<=index<74721,"Old Brier multiplier row retained but not used")
            br_count+=1
        else:
            raise ValueError("This registered prefix requires the old witness to have no R multipliers")
    need(len(em)==1 and em[0][0]==6 and em[0][1]==1 and
         tuple(rank for rank,weight in cm)==PREFIX_RANKS and br_count==67,
         "Frozen sparse old witness support; no adaptive support choice")
    a=[F() for unused in range(90)];g=list(a);m=F();s=F()
    target=cache.target
    for slot,weight in em:
        m=checked(m+weight*target["margins"][slot])
        for col,value in pair_coefficients(target["feature"],target["label"],target["comparators"][slot]):
            budget.add("shortcut_coefficient_visits")
            a[col]=checked(a[col]+weight*value)
    for rank,weight in cm:
        budget.add("shortcut_supported_CE_rows")
        row=cache.rows[rank]
        need(row is not None and row["protected_rank"]==rank,"Fixed cached CE support")
        s=checked(s+weight*row["CE"]["rhs"])
        for col,value in gradient_coefficients(row):
            budget.add("shortcut_coefficient_visits")
            g[col]=checked(g[col]+weight*value)
    q=[checked(x-y) for x,y in zip(a,g)]
    old=cache.old_dual
    terms={"target":m,"retention":F(),"CE_RHS":s,"Brier_RHS":F()}
    support,upper=affine_bound(q,terms)
    need(old["bound_type"]=="CE_ONLY_BRIER_MULTIPLIERS_ZERO" and old["valid"]
         and old["q_and_L1_reconstructed_from_zero"],"Old certificate role")
    need(q==list(map(fraction,old["q"])) and
         all(fraction(old["terms"][key])==value for key,value in terms.items())
         and fraction(old["box_support"])==support and fraction(old["upper_bound"])==upper
         and fraction(old["tau"])==TAU and fraction(old["lambda_sum"])==1,
         "Reconstruct old CE-only original coefficients and RHS before dual rescaling")
    need(s>=0,"Nonnegative aggregate CE error RHS")
    points={F()}
    for x,y in zip(a,g):
        if y:
            point=checked(x/y)
            if point>=0:points.add(point)
    points=sorted(points)
    need(1<=len(points)<=91,"Finite convex piecewise-linear dual-scale vertices")
    budget.add("shortcut_breakpoints",len(points))
    evaluations=[];best=None;best_q=None
    for sigma in points:
        candidate_q=[]
        for x,y in zip(a,g):
            budget.add("shortcut_norm_coordinate_visits")
            candidate_q.append(checked(x-checked(sigma*y)))
        candidate_terms={"target":m,"retention":F(),"CE_RHS":checked(sigma*s)}
        box,u=affine_bound(candidate_q,candidate_terms)
        evaluations.append({"sigma":record(sigma),"upper_bound":record(u),"box_support":record(box)})
        key=(u,sigma)
        if best is None or key<best:
            best=key;best_q=candidate_q
    u,sigma=best
    scaled_terms={"target":m,"retention":F(),"CE_RHS":checked(sigma*s)}
    support,again=affine_bound(best_q,scaled_terms)
    need(again==u and u<=upper,"Finite-scale optimum cannot exceed old sigma=1 bound")
    sparse=[{"solver_row_index":61128+i,"role":"E","normalized":record(w)} for i,w in em]
    sparse += [{"solver_row_index":61137+rank,"role":"CE","normalized":record(checked(sigma*w))}
               for rank,w in cm if sigma*w]
    identity=save_json(private/"DUAL_SCALE_CERTIFICATE.json",{
        "schema":"ce-only-fixed-old-dual-scale-certificate-v1","valid_weak_dual":True,
        "formula":"m + sigma*s + rho*sum(abs(a - sigma*g)), sigma >= 0",
        "sigma_is_dual_multiplier_scale_not_a_model_edit":True,
        "fixed_old_target_support":True,"fixed_old_CE_support":list(PREFIX_RANKS),
        "old_Brier_weights_ignored":br_count,"old_R_weights":0,
        "old_sigma_one_upper_bound":record(upper),"vertices":evaluations,
        "selected_sigma":record(sigma),"tie_rule":"Smallest sigma among exact minimum upper bounds",
        "a":[record(v) for v in a],"g":[record(v) for v in g],"m":record(m),"s":record(s),
        "q":[record(v) for v in best_q],"terms":{k:record(v) for k,v in scaled_terms.items()},
        "box_support":record(support),"upper_bound":record(u),"tau":record(TAU),
        "strictly_below_tau":u<TAU,"lambda_sum":record(F(1)),
        "scaled_nonzero_multipliers":sparse,
        "only_one_dimensional_dual_family_optimality":True,
        "no_claim_of_full_dual_optimality_or_primal_feasibility":True,
        "machine_F64_exclusion":False,"candidate_constructed":False})
    return {"valid":True,"method":"EXACT_FIXED_OLD_CE_DUAL_SCALE",
        "upper_bound":display_fraction(u),"strictly_below_tau":u<TAU,
        "vertices_evaluated":len(points),"private_certificate":identity,
        "LP_calls":0,"not_a_model_or_candidate_scale_search":True}

def one_LP_exact_dual(problem,proposal,budget,private):
    vector=proposal.get("row_dual")
    if not isinstance(vector,list) or len(vector)!=67929 or any(
            type(v) not in (int,float) or not math.isfinite(v) for v in vector):
        return {"valid":False,"reason":"NO_COMPLETE_FINITE_MULTIPLIER_VECTOR"}
    need(proposal["run_calls"]==1 and proposal["model_readback"]["passed"]
         and proposal["model_readback"]["hessian"]=="absent","Only one readback-qualified independent LP")
    raw=[checked(F(float(v))) for v in vector]
    nonnegative=[max(F(),v) for v in raw]
    norm=checked(sum(nonnegative[61128:61137],F()))
    if norm<=0:return {"valid":False,"reason":"NO_POSITIVE_TARGET_NORMALIZER"}
    weights=[checked(v/norm) for v in nonnegative]
    need(all(v>=0 for v in weights) and sum(weights[61128:61137],F())==1,
         "Exact nonnegative multiplier normalization")
    sparse=[]
    for index,w in enumerate(weights):
        if w:
            role=next(key for key,(start,stop) in LAYOUT.items() if start<=index<stop)
            sparse.append({"solver_row_index":index,"role":role,"normalized":record(w)})
    witness=save_json(private/"CE_LP_MULTIPLIER_WITNESS.json",{
        "schema":"independent-ce-only-lp-multiplier-witness-v1",
        "normalizer":record(norm),"negative_proposed_multipliers_clipped":sum(w<0 for w in raw),
        "nonzero_normalized_multipliers":sparse,"lambda_sum":record(F(1)),
        "normalization_applied_to_all_roles":True,"Brier_rows_and_multipliers":0,
        "floating_primal_feasibility_optimality_and_dual_status_not_assumed":True,
        "solver_dual_valid_advisory":proposal.get("dual_valid"),
        "solver_model_status_advisory":proposal.get("model_status")})
    budget.add("exact_dual_reconstructions")
    q=[F() for unused in range(90)]
    terms={"target":F(),"retention":F(),"CE_RHS":F()}
    nonzero={key:0 for key in LAYOUT}
    def accumulate(coefficients,w,sign):
        for col,value in coefficients:
            budget.add("exact_dual_coefficient_visits")
            need(type(col) is int and 0<=col<90 and isinstance(value,F),"Original exact coefficient")
            q[col]=checked(q[col]+checked(sign*checked(w*value)))
    cursor=0
    for row in problem["R"]:
        for j,margin in zip(row["comparators"],row["margins"]):
            w=weights[cursor];cursor+=1
            if w:
                nonzero["R"]+=1
                terms["retention"]=checked(terms["retention"]+checked(w*margin))
                accumulate(pair_coefficients(row["feature"],row["label"],j),w,F(1))
    need(cursor==61128,"Exact retention multiplier layout")
    target=problem["E"]
    for j,margin in zip(target["comparators"],target["margins"]):
        w=weights[cursor];cursor+=1
        if w:
            nonzero["E"]+=1
            terms["target"]=checked(terms["target"]+checked(w*margin))
            accumulate(pair_coefficients(target["feature"],target["label"],j),w,F(1))
    need(cursor==61137,"Exact target multiplier layout")
    for row in problem["R"]:
        w=weights[cursor];cursor+=1
        if w:
            nonzero["CE"]+=1
            terms["CE_RHS"]=checked(terms["CE_RHS"]+checked(w*row["CE"]["rhs"]))
            accumulate(gradient_coefficients(row),w,F(-1))
    need(cursor==67929,"Exact CE-only multiplier layout")
    support,u=affine_bound(q,terms)
    body={"valid":True,"method":"INDEPENDENT_CE_ONLY_LP_ORIGINAL_EXACT_DUAL",
        "upper_bound":display_fraction(u),"strictly_below_tau":u<TAU,"tau":record(TAU),
        "terms":{k:record(v) for k,v in terms.items()},"box_support":record(support),
        "lambda_sum":record(F(1)),"nonzero_multipliers_by_role":nonzero,
        "original_exact_coefficients_RHS":True,"q_and_L1_reconstructed_from_zero":True,
        "Brier_rows_and_multipliers":0,"machine_F64_exclusion":False,
        "scope":"Ideal-real frozen affine head, unchanged R and E, per-row CE and closed-label necessary outer domain"}
    identity=save_json(private/"DUAL_INDEPENDENT_CE_ONLY.json",dict(body,
        q=[record(v) for v in q],source_multiplier_witness=witness))
    return dict(body,private_certificate=identity,multiplier_witness=witness)
