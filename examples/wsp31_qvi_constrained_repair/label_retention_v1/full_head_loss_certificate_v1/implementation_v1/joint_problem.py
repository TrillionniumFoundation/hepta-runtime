"""Original exact outer domain plus an explicitly approximate multiplier-proposal LP."""
from fractions import Fraction as F
from array import array
import math
from common import need,checked,record,NumericUnresolved,save_json
from exact_intervals import (fresh_exponentials,probabilities,class_CE_intervals,
    class_Brier_intervals,quantized_cut,cut_record,exponential_record)
from retained_inputs import exact_logits,reused_logits_and_exp

RHO=F(1)
TAU=F(1,1048576)
SMALL_MATRIX_VALUE=1e-12

def pair_coefficients(feature,y,j):
    for k,a in enumerate(feature):
        yield k*10+y,a
        yield k*10+j,-a

def gradient_coefficients(feature,cut):
    for k,a in enumerate(feature):
        for j,b in enumerate(cut["class_coefficients"]):
            yield k*10+j,checked(a*b)

def assemble_exact(fixed,budget,evidence,private,progress):
    reader=fixed["reader"];theta=fixed["theta"]
    target=reader.get(0)
    need(target["split"]=="fit" and target["position"]==0 and target["row_id"]==0
         and not target["stored_correct"],"Original fixed E binding")
    target["logits"]=exact_logits(target["feature"],theta,budget)
    y=target["label"]
    target["comparators"]=[j for j in range(10) if j!=y]
    target["margins"]=[checked(target["logits"][y]-target["logits"][j]) for j in target["comparators"]]
    budget.add("E_comparisons",9)
    save_json(private/"TARGET.json",{"concatenated_position":0,"original_row_id":0,
        "label":y,"feature":[record(x) for x in target["feature"]],
        "parent_logits":[record(x) for x in target["logits"]],
        "comparator_classes":target["comparators"],"original_margins":[record(x) for x in target["margins"]],
        "tau":record(TAU),"radius":record(RHO)})
    rows=[];eligible=[];omitted=[];reuse_positions=set()
    for rank,(position,row_id) in enumerate(zip(fixed["positions"],fixed["row_ids"])):
        progress.update(stage="necessary_cut_assembly",protected_rank=rank)
        item=reader.get(position)
        need(item["row_id"]==row_id and item["stored_correct"] and item["prediction"]==item["label"],
             "Original protected row binding")
        budget.add("R_rows")
        work={"protected_rank":rank,"concatenated_position":position,"original_row_id":row_id,
              "split":item["split"],"position":item["position"],"label":item["label"],
              "feature":[record(v) for v in item["feature"]],"status":"INCOMPLETE_REQUIRED_CE"}
        try:
            if position in fixed["reuse"]:
                logits,exponentials=reused_logits_and_exp(item,fixed["reuse"][position],budget)
                squarings=None;reuse_positions.add(position)
                work["probability_source"]={"type":"REUSED_ROOT_AUDITED_EXACT_PARENT",
                    "file":fixed["reuse"][position]["identity"]["name"],
                    "sha256":fixed["reuse"][position]["identity"]["sha256"]}
            else:
                logits=exact_logits(item["feature"],theta,budget)
                exponentials,squarings=fresh_exponentials(logits,budget)
                work["probability_source"]={"type":"NEW_FIXED_RATIONAL_ENCLOSURE"}
            y=item["label"]
            item["comparators"]=[j for j in range(10) if j!=y]
            item["margins"]=[checked(logits[y]-logits[j]) for j in item["comparators"]]
            budget.add("R_comparisons",9)
            item["exact_parent_correct_closure"]=all(v>=0 for v in item["margins"])
            p=probabilities(exponentials)
            item["CE"]=quantized_cut(class_CE_intervals(p,y),item["feature"],RHO)
            budget.add("CE_cuts")
            work.update(parent_logits=[record(x) for x in logits],comparator_classes=item["comparators"],
                original_margins=[record(x) for x in item["margins"]],
                exact_parent_correct_closure=item["exact_parent_correct_closure"],
                exponentials=exponential_record(exponentials,squarings),
                exponential_precision_bits=256,CE_cut=cut_record(item["CE"]))
            item["Brier"]=None
            if item["exact_parent_correct_closure"]:
                try:
                    item["Brier"]=quantized_cut(class_Brier_intervals(p,y),item["feature"],RHO)
                    budget.add("Brier_cuts");eligible.append(rank)
                    work["Brier_cut"]=cut_record(item["Brier"])
                    work["Brier_qualification"]="ONE_HOT_FIXED_ROW_LABEL_CONE_QUALIFIED"
                except NumericUnresolved as error:
                    budget.add("Brier_omitted");omitted.append({"protected_rank":rank,"reason":str(error)})
                    work["Brier_qualification"]="OMITTED_FIXED_INTERVAL_BOUND"
                    work["Brier_omission_reason"]=str(error)
            else:
                budget.add("Brier_omitted")
                omitted.append({"protected_rank":rank,"reason":"EXACT_PARENT_OUTSIDE_TRUE_CLASS_CLOSED_CONE"})
                work["Brier_qualification"]="OMITTED_EXACT_PARENT_OUTSIDE_CLOSED_CONE"
            work["status"]="REQUIRED_CE_CUT_COMPLETE"
        except BaseException as error:
            work.update(status="UNRESOLVED_REQUIRED_ROW",error_type=type(error).__name__,reason=str(error))
            evidence.append(work)
            raise
        rows.append(item);evidence.append(work)
        if (rank+1)%128==0:
            print('{"event":"protected_cut_chunk_complete","rows":%d}'%(rank+1),flush=True)
    evidence.finish()
    need(len(rows)==6792 and len(reuse_positions)==16 and budget.counts["CE_cuts"]==6792,
         "Complete unchanged R and reuse coverage")
    need(budget.counts["retained_rows"]==6793 and budget.counts["new_parent_logit_rows"]==6777
         and budget.counts["reused_parent_rows"]==16 and budget.counts["exp_calls"]==67760
         and budget.counts["exp_completed"]==67760,"Fixed arithmetic completion counts")
    need(len(eligible)+len(omitted)==6792,"Brier qualification coverage")
    save_json(private/"BRIER_QUALIFICATION.json",{"eligible_protected_ranks":eligible,"omitted":omitted,
        "R_unchanged":True,"CE_rows_unchanged":True,"one_hot_true_class":True,
        "fixed_feature_affine_logits":True,"fixed_individual_parent_Brier_levels":True,
        "not_mean_Brier_or_occupancy_weighted_Brier":True})
    return {"R":rows,"E":target,"Brier_eligible_ranks":eligible,"Brier_omitted":omitted}

def numerical_proposal(problem,budget):
    """Only a floating multiplier proposal. It is NOT asserted to be an outer domain."""
    import numpy as np
    from scipy.sparse import csr_matrix
    data=array("d");indices=array("i");indptr=array("i",[0]);lower=[]
    dropped_l1=F(0);dropped_max=F(0)
    def append_row(coefficients,rhs):
        nonlocal dropped_l1,dropped_max
        need(isinstance(rhs,F),"Original exact RHS required")
        budget.add("numeric_matrix_rows")
        for col,exact in coefficients:
            budget.add("numeric_coefficient_visits")
            need(type(col) is int and 0<=col<91 and isinstance(exact,F),"Exact coefficient schema")
            if not exact:continue
            approximate=float(exact)
            need(math.isfinite(approximate),"Nonfinite floating coefficient")
            if abs(approximate)<=SMALL_MATRIX_VALUE:
                budget.add("numeric_nonzero_coefficients_dropped")
                dropped_l1=checked(dropped_l1+abs(exact));dropped_max=max(dropped_max,abs(exact))
                continue
            indices.append(col);data.append(approximate);budget.add("numeric_coefficients_kept")
        value=float(rhs);need(math.isfinite(value),"Nonfinite floating RHS")
        lower.append(value);indptr.append(len(data))
    for item in problem["R"]:
        for j,m in zip(item["comparators"],item["margins"]):
            append_row(pair_coefficients(item["feature"],item["label"],j),-m)
    end_R=len(lower)
    target=problem["E"]
    for j,m in zip(target["comparators"],target["margins"]):
        append_row(list(pair_coefficients(target["feature"],target["label"],j))+[(90,F(-1))],-m)
    end_E=len(lower)
    for item in problem["R"]:
        append_row(((col,-v) for col,v in gradient_coefficients(item["feature"],item["CE"])),
                   -item["CE"]["rhs"])
    end_CE=len(lower)
    for rank in problem["Brier_eligible_ranks"]:
        item=problem["R"][rank]
        append_row(((col,-v) for col,v in gradient_coefficients(item["feature"],item["Brier"])),
                   -item["Brier"]["rhs"])
    end_Brier=len(lower)
    need((end_R,end_E,end_CE)==(61128,61137,67929)
         and end_Brier==67929+len(problem["Brier_eligible_ranks"]),"Fixed row layout")
    matrix=csr_matrix((np.asarray(data,dtype=np.float64),np.asarray(indices,dtype=np.int32),
                       np.asarray(indptr,dtype=np.int32)),shape=(end_Brier,91))
    c=np.zeros(91);c[-1]=-1.
    cl=np.r_[np.full(90,-1.),-np.inf];cu=np.r_[np.full(90,1.),np.inf]
    layout={"R":[0,end_R],"E":[end_R,end_E],"CE":[end_E,end_CE],"Brier":[end_CE,end_Brier]}
    summary={"rows":end_Brier,"columns":91,"nonzero_entries_before_adapter":len(data),
        "row_layout":layout,"small_coefficient_rule":"Drop only from multiplier-proposal matrix when abs(float(exact))<=1e-12",
        "nonzero_original_coefficients_dropped":budget.counts["numeric_nonzero_coefficients_dropped"],
        "original_abs_dropped_sum":record(dropped_l1),"original_abs_dropped_max":record(dropped_max),
        "proposal_matrix_is_not_claimed_outer_or_inner":True,
        "proposal_primal_or_status_cannot_establish_infeasibility":True,
        "dual_reconstruction_uses_original_exact_rows_and_RHS":True}
    return c,matrix,np.asarray(lower,dtype=np.float64),cl,cu,layout,summary
