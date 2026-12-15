"""Two exact weak-dual bounds from one floating multiplier proposal."""
from fractions import Fraction as F
import math
from common import need,checked,record,display_fraction,save_json
from joint_problem import pair_coefficients,gradient_coefficients,RHO,TAU

def make_duals(problem,layout,proposal,budget,private):
    rows=layout["Brier"][1]
    vector=proposal.get("row_dual")
    if (not isinstance(vector,list) or len(vector)!=rows or
        any(type(v) not in (int,float) or not math.isfinite(v) for v in vector)):
        return {"valid":False,"reason":"NO_COMPLETE_FINITE_MULTIPLIER_VECTOR"}
    need(proposal["run_calls"]==1 and proposal["model_readback"]["passed"]
         and proposal["model_readback"]["hessian"]=="absent","Only the readback-qualified one LP")
    raw=[checked(F(float(v))) for v in vector]
    nonnegative=[max(F(0),v) for v in raw]
    target_start,target_stop=layout["E"]
    normalizer=checked(sum(nonnegative[target_start:target_stop],F(0)))
    if normalizer<=0:return {"valid":False,"reason":"NO_POSITIVE_TARGET_NORMALIZER"}
    multipliers=[checked(v/normalizer) for v in nonnegative]
    need(all(v>=0 for v in multipliers) and sum(multipliers[target_start:target_stop],F(0))==1,
         "Exact normalized nonnegative simplex")
    sparse=[]
    for index,value in enumerate(multipliers):
        if not value:continue
        role=next(name for name,(start,stop) in layout.items() if start<=index<stop)
        sparse.append({"solver_row_index":index,"role":role,"normalized":record(value)})
    witness=save_json(private/"MULTIPLIER_WITNESS.json",{"normalizer":record(normalizer),
        "negative_proposed_multipliers_clipped":sum(v<0 for v in raw),
        "nonzero_normalized_multipliers":sparse,"lambda_sum":record(F(1)),
        "normalization_applied_to_all_roles":True,"one_LP_only":True,
        "floating_optimality_and_primal_feasibility_not_assumed":True,
        "solver_dual_valid_advisory":proposal.get("dual_valid"),
        "solver_model_status_advisory":proposal.get("model_status")})

    def reconstruct(include_brier):
        budget.add("exact_dual_reconstructions")
        q=[F(0) for unused in range(90)]
        terms={"target":F(0),"retention":F(0),"CE_RHS":F(0),"Brier_RHS":F(0)}
        role_nonzero={name:0 for name in layout}
        def accumulate(coefficients,weight,sign):
            for col,value in coefficients:
                budget.add("exact_dual_coefficient_visits")
                need(0<=col<90 and isinstance(value,F),"Original exact head coefficient")
                q[col]=checked(q[col]+checked(sign*checked(weight*value)))
        cursor=layout["R"][0]
        for item in problem["R"]:
            for j,margin in zip(item["comparators"],item["margins"]):
                weight=multipliers[cursor];cursor+=1
                if not weight:continue
                role_nonzero["R"]+=1
                terms["retention"]=checked(terms["retention"]+checked(weight*margin))
                accumulate(pair_coefficients(item["feature"],item["label"],j),weight,F(1))
        need(cursor==layout["R"][1],"Retention multiplier layout")
        cursor=layout["E"][0];target=problem["E"]
        for j,margin in zip(target["comparators"],target["margins"]):
            weight=multipliers[cursor];cursor+=1
            if not weight:continue
            role_nonzero["E"]+=1
            terms["target"]=checked(terms["target"]+checked(weight*margin))
            accumulate(pair_coefficients(target["feature"],target["label"],j),weight,F(1))
        need(cursor==layout["E"][1],"Target multiplier layout")
        for index,item in enumerate(problem["R"]):
            weight=multipliers[layout["CE"][0]+index]
            if not weight:continue
            role_nonzero["CE"]+=1
            terms["CE_RHS"]=checked(terms["CE_RHS"]+checked(weight*item["CE"]["rhs"]))
            accumulate(gradient_coefficients(item["feature"],item["CE"]),weight,F(-1))
        if include_brier:
            for index,rank in enumerate(problem["Brier_eligible_ranks"]):
                item=problem["R"][rank];weight=multipliers[layout["Brier"][0]+index]
                if not weight:continue
                need(item["exact_parent_correct_closure"] and item["Brier"] is not None,
                     "Brier cut premise remains proved")
                role_nonzero["Brier"]+=1
                terms["Brier_RHS"]=checked(terms["Brier_RHS"]+checked(weight*item["Brier"]["rhs"]))
                accumulate(gradient_coefficients(item["feature"],item["Brier"]),weight,F(-1))
        support=checked(RHO*sum(map(abs,q),F(0)))
        upper=checked(sum(terms.values(),F(0))+support)
        scope=("Ideal-real original labels and per-row CE AND per-row Brier; stricter than the original primary gate"
               if include_brier else "Ideal-real original labels and per-row CE; original split gates are additional constraints")
        body={"valid":True,"bound_type":"JOINT_CE_BRIER" if include_brier else "CE_ONLY_BRIER_MULTIPLIERS_ZERO",
            "upper_bound":display_fraction(upper),"strictly_below_tau":upper<TAU,"tau":record(TAU),
            "terms":{k:record(v) for k,v in terms.items()},"box_support":record(support),
            "lambda_sum":record(F(1)),"nonzero_multipliers_by_role":role_nonzero,"scope":scope,
            "exact_original_coefficients_and_RHS":True,"q_and_L1_reconstructed_from_zero":True,
            "machine_F64_exclusion":False,"full_model_or_NDU_claim":False}
        filename="DUAL_JOINT.json" if include_brier else "DUAL_CE_ONLY.json"
        identity=save_json(private/filename,dict(body,q=[record(v) for v in q],
            source_multiplier_witness=witness))
        body["private_certificate"]=identity
        return body
    # Explicitly reconstruct twice. The second is not obtained by deleting a RHS term.
    joint=reconstruct(True)
    ce_only=reconstruct(False)
    status=("CERTIFIED_IDEAL_CE_LABEL_OUTER_EXCLUSION" if ce_only["strictly_below_tau"]
            else "CERTIFIED_IDEAL_JOINT_CE_BRIER_OUTER_EXCLUSION_ONLY" if joint["strictly_below_tau"]
            else "UNRESOLVED_ONE_MULTIPLIER_PROPOSAL")
    return {"valid":True,"status":status,"joint":joint,"CE_only":ce_only,
        "same_single_LP_multipliers":True,"second_solver_called":False,
        "multiplier_witness":witness,"protected_Brier_was_secondary":True,
        "joint_exclusion_is_not_a_primary_only_exclusion":True}
