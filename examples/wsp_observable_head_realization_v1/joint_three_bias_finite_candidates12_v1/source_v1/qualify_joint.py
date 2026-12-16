"""Twenty new synthetic linkage checks; no originals, NumPy, models, DP or native."""
from copy import deepcopy
from fractions import Fraction as F
from common import need,identity,canonical
from wordbox import word,key,from_key,value,radius_interval,SIGN
from joint_pool import build_pool,classify,active,compare_actions
from candidate_actor import encode
from acceptance import assess,choose,EVIDENCE_KEYS
from finite_pool import ROOTS,GROUPS
from risk_budget import RiskCounter
from limits import MAX_RISK_PASSES,MAX_RISK_TERMS,QUALIFICATION_CHECKS

def run(evidence):
    completed=[]
    def check(name,fn):
        result=fn();need(result is True,name)
        completed.append({"name":name,"PASS":True})
        evidence.save(f"checks/{len(completed):02d}.json",completed[-1])
    def rejects(fn):
        try:fn()
        except (ValueError,OverflowError,KeyError,AssertionError):return True
        return False
    par=(0,0,0);inc=(0,word("bf8480383956717e"),0)
    box=tuple(radius_interval(x,F(1,16)) for x in par)
    frontier=[{"id":str(i),"box":box,"upper_exact":"3" if i in (2,10) else "2"} for i in range(32)]
    rows,ordered=build_pool(par,inc,box,frontier)
    check("exact12_slots_and8_grid_origins",lambda:len(rows)==12 and all(
          r["origin"]["kind"]=="AXIS1_READ_fixed_WAIT_REPAIR_grid" for r in rows[:8]))
    check("upper_then_numeric_node_tie",lambda:[x["id"] for x in ordered]==["2","10"])
    check("frontier_input_order_does_not_select",lambda:build_pool(par,inc,box,list(reversed(frontier)))== (rows,ordered))
    check("actual_words_in_radius",lambda:all(abs(value(word(r["bias_word_tuple_hex"][j]))-value(par[j]))<=F(1,16)
          for r in rows for j in range(3)))
    check("projection_is_existing_axis_alias",lambda:rows[8]["incumbent_AXIS1_alias"] and not rows[8]["execute_new_candidate"])
    check("midpoint_is_A_alias",lambda:rows[9]["baseline_A_alias"] and not rows[9]["execute_new_candidate"])
    check("first_duplicate_wins_no_refill",lambda:rows[10]["duplicate_of_ordinal"]==8 and
          rows[11]["duplicate_of_ordinal"]==9 and len(active(rows))==8)
    badfront=deepcopy(frontier);badfront[1]["id"]=badfront[0]["id"]
    check("duplicate_old_node_rejected",lambda:rejects(lambda:build_pool(par,inc,box,badfront)))
    check("infinity_rejected",lambda:rejects(lambda:word("7ff0000000000000")))
    model={"schema":"tiny-non-Hepta","network":{"b2":[0.0,0.0,0.0,0.25],"w2":[[2.0],[3.0],[4.0],[5.0]]},
           "all_other_content":{"retain":"unchanged"}}
    edited,raw,receipt=encode(model,rows[0])
    restored=deepcopy(edited);restored["network"]["b2"][:3]=model["network"]["b2"][:3]
    check("three_only_encoding_keeps_all_other_content",lambda:canonical(restored)==canonical(model)
          and receipt["changed_b2_indices"]==[0,1,2] and receipt["changed_row_augmented_4x49_head_indices"]==[48,97,146])
    zr=deepcopy(rows[0]);zr["bias_word_tuple_hex"]=["8000000000000000","0000000000000000","0000000000000000"]
    zmodel,zraw,zreceipt=encode(model,zr)
    check("signed_zero_word_roundtrip",lambda:__import__("data").word(zmodel["network"]["b2"][0])==SIGN
          and zreceipt["changed_b2_indices"]==[0])
    too=deepcopy(rows[0]);too["bias_word_tuple_hex"][0]="3ff0000000000000"
    check("out_of_radius_refused_before_encoding",lambda:rejects(lambda:encode(model,too)))
    flags={k:True for k in EVIDENCE_KEYS}
    base={k:"0" for k in ROOTS};better={k:"1" for k in ROOTS};incroots={k:"1/2" for k in ROOTS}
    risk={g:{"lower_CVaR_5_percent":"0","expected_shortfall_at_zero":"0"} for g in GROUPS}
    e=assess(better,base,risk,risk,flags,incroots)
    check("five_original_gates_plus_new_lower",lambda:all(e["original_five_gates"].values()) and e["eligible_new_lower"])
    tied=assess(incroots,base,risk,risk,flags,incroots)
    check("equal_AXIS1_not_strict_improvement",lambda:all(tied["original_five_gates"].values()) and not tied["eligible_new_lower"])
    lowered=dict(better)
    for k in lowered:
        if k.startswith("iid_") and k.endswith("/learned"):lowered[k]="-1/4"
    eg=assess(lowered,base,risk,risk,flags,incroots)
    check("positive_J_does_not_hide_bad_group",lambda:eg["original_five_gates"]["strict_primary_mean_gain"]
          and not eg["original_five_gates"]["four_group_primary_mean_non_drop"])
    riskbad=deepcopy(risk);riskbad[GROUPS[0]]["lower_CVaR_5_percent"]="-1"
    ec=assess(better,base,riskbad,risk,flags,incroots)
    check("one_CVaR_failure_retained",lambda:not ec["eligible_new_lower"] and
          not ec["original_five_gates"]["four_group_legacy_CVaR_non_drop"])
    riskbad=deepcopy(risk);riskbad[GROUPS[0]]["expected_shortfall_at_zero"]="1"
    es=assess(better,base,riskbad,risk,flags,incroots)
    check("one_ES0_failure_retained",lambda:not es["eligible_new_lower"] and
          not es["original_five_gates"]["four_group_legacy_shortfall_non_increase"])
    missing=dict(flags);missing.pop("three_bias_words_only")
    check("missing_support_evidence_is_error",lambda:rejects(lambda:assess(better,base,risk,risk,missing,incroots)))
    g={"risk_distribution_passes":MAX_RISK_PASSES,"risk_mixture_terms":MAX_RISK_TERMS};rc=RiskCounter(g)
    refused=rejects(lambda:rc.__setitem__("risk_distribution_passes",1))
    refused2=rejects(lambda:rc.__setitem__("risk_mixture_terms",1))
    check("risk_caps_preserve_attempted_upper_counts",lambda:refused and refused2 and
          g["risk_distribution_passes"]==MAX_RISK_PASSES+1 and g["risk_mixture_terms"]==MAX_RISK_TERMS+1)
    comparison=compare_actions([1],[2],[[False,True,True,False,False,False]])
    check("actual_vs_captured_disagreement_not_quality_gate",lambda:comparison["disagreements"]==1
          and comparison["reference_equality_is_acceptance_gate"] is False and e["eligible_new_lower"])
    need(len(completed)==QUALIFICATION_CHECKS,"exact new20 matrix")
    return {"status":"PASS_JOINT12_PURE_CONTRACT_MATRIX","cases":completed,
      "counts":{"checks":len(completed),"actual_Hepta_array_decodes":0,"model_calls":0,
          "DP":0,"native":0,"solver":0,"NumPy_imports":0,"real_checkpoint_writes":0,
          "synthetic_parent_objects":1,"fixed_pool_builds":3},
      "old_qualifications_reexecuted":False}
