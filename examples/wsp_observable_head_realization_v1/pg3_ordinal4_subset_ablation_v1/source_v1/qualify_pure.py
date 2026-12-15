"""Fourteen fixed pure-control checks; no Actor, Hepta input, graph DP or training."""
from fractions import Fraction as F
import copy,struct
from common import need,canonical
from data import word,first
from binary64_grid import value
from subset_endpoint import point
from matched_bias_words import materialize_three_bias
from matched_contract import acceptance
from finite_pool import ROOTS,GROUPS
from subset_factorial import analyse_table

FLAGS=("whole_source_and_profile_bound","parent_word_identity","three_Q_bias_words_only",
       "complete_actual_forward","baseline_full_score_word_gate","whole_graph_contract",
       "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")
def run(evidence,cost,check):
    verdicts=[];toy_materializations=0;expected_rejections=0
    def passed(name):
        check();verdicts.append({"name":name,"pass":True})
    def rejects(fn):
        nonlocal expected_rejections
        try:fn()
        except (ValueError,KeyError,TypeError):expected_rejections+=1;return
        raise AssertionError("fixed malformed fixture was accepted")
    # Minimal JSON control fixture, deliberately not an executable Actor model.
    parent={"schema":"joint-policy-v1","head_dimensions":[85,48,4],
            "network":{"b2":[0.0,-0.0,0.125,0.75],"w2":[["toy-only-no-model"]]},
            "untouched":{"marker":[1,2,3]}}
    full=copy.deepcopy(parent);full["network"]["b2"][:3]=[0.03125,-0.03125,0.1875]
    p0=[word(x) for x in parent["network"]["b2"][:3]]
    p7=[word(x) for x in full["network"]["b2"][:3]]
    models={};points={}
    for mask in range(8):
        p=point(parent,full,mask);m=materialize_three_bias(parent,p);toy_materializations+=1
        expected=[p7[j] if mask&(1<<j) else p0[j] for j in range(3)]
        need([word(x) for x in m["network"]["b2"][:3]]==expected,"complete exact subset tuple")
        points[mask]=p;models[mask]=m
    passed("all_eight_fixed_word_subsets")
    need(canonical(models[0])==canonical(parent) and canonical(models[7])==canonical(full),
         "original endpoints exactly reconstructed")
    passed("both_endpoints_canonical_identity")
    for m in models.values():
        r=copy.deepcopy(m);r["network"]["b2"][:3]=parent["network"]["b2"][:3]
        need(canonical(r)==canonical(parent),"all nonselected content protected")
    passed("all_non_Q_fields_exactly_protected")
    for mask,p in points.items():
        ds=[value(word(models[mask]["network"]["b2"][j]))-value(p0[j]) for j in range(3)]
        need(p["actual_delta_exact"]==list(map(str,ds)) and
             F(p["actual_Linf_exact"])==max(map(abs,ds))<=F(1,16),"stored-word delta and closed box")
    passed("actual_Fraction_delta_and_box")
    zero=copy.deepcopy(full);zero["network"]["b2"][1]=0.0
    a=point(parent,zero,0);b=point(parent,zero,2)
    need(a["bias_word_tuple_hex"][1]=="8000000000000000" and
         b["bias_word_tuple_hex"][1]=="0000000000000000" and
         F(b["actual_delta_exact"][1])==0,"signed zero is a distinct selected word")
    passed("signed_zero_selection_is_bitwise")
    for mask in (True,False,-1,8,"1"):rejects(lambda mask=mask:point(parent,full,mask))
    passed("invalid_masks_rejected_without_refill")
    bad=copy.deepcopy(full);bad["network"]["b2"][3]=0.5
    rejects(lambda:point(parent,bad,1))
    passed("non_Q_endpoint_modification_rejected")
    bad=copy.deepcopy(full);bad["network"]["b2"][0]=0.125
    rejects(lambda:point(parent,bad,1))
    passed("outside_actual_box_rejected")
    scores=[F(0)]*6
    need(first(scores,[True]*6)==0 and first(scores,[False,True,True,False,True,True])==1,
         "original source first legal index tie")
    rejects(lambda:first(scores,[False]*6))
    passed("legal_first_index_ties_and_empty_mask")
    base={k:"0" for k in ROOTS};gain={k:"1/8" for k in ROOTS}
    risk={g:{"lower_CVaR_5_percent":"-1","expected_shortfall_at_zero":"1/2"} for g in GROUPS}
    flags={k:True for k in FLAGS}
    good=acceptance(gain,base,risk,risk,flags)
    need(good["status"]=="LOCAL_RESEARCH_ACCEPT" and all(good["gates"].values()),"same five positive gates")
    badrisk=copy.deepcopy(risk);badrisk["iid/learned"]["lower_CVaR_5_percent"]="-17/16"
    bad=acceptance(gain,base,badrisk,risk,flags)
    need(bad["status"]=="REJECT_RETAIN_A" and not bad["gates"]["four_group_legacy_CVaR_non_drop"],
         "positive mean cannot erase one original tail loss")
    passed("unchanged_five_gates_and_tail_rejection")
    missing=dict(flags);missing.pop("complete_actual_forward")
    rejects(lambda:acceptance(gain,base,risk,risk,missing))
    false=dict(flags);false["baseline_full_score_word_gate"]=False
    need(acceptance(gain,base,risk,risk,false)["status"]=="REJECT_RETAIN_A","missing evidence never pass")
    equal=acceptance(base,base,risk,risk,flags)
    need(not equal["gates"]["strict_primary_mean_gain"],"zero gain remains rejected")
    passed("missing_false_evidence_and_zero_gain_not_pass")
    vals={s:F((1 if s&1 else 0)+2*(1 if s&2 else 0)+4*(1 if s&4 else 0)) for s in range(8)}
    add=analyse_table(vals)
    need(add["interactions"]=={"1":"1","2":"2","3":"0","4":"4","5":"0","6":"0","7":"0"},
         "additive effects have zero higher interactions")
    passed("additive_Mobius_identity")
    vals={s:(F(3) if s==7 else F(0)) for s in range(8)}
    triple=analyse_table(vals)
    need(triple["interactions"]["7"]=="3" and
         all(triple["interactions"][str(s)]=="0" for s in range(1,7)),"pure three-way term")
    crossed=analyse_table({s:F((1 if s&1 else 0)-3*(1 if s&3==3 else 0)) for s in range(8)})
    need(crossed["conditional_effects"]["WAIT"]["0"]=="1" and
         crossed["conditional_effects"]["WAIT"]["2"]=="-2","conditional sign reversals retained")
    passed("three_way_interaction_and_conditional_sign")
    for s in range(8):
        reward=F(s,16);fee=F(7-s,32);v=reward-fee
        need(v+fee==reward,"exact per-intervention reward-fee accounting")
    rejects(lambda:analyse_table({s:F(s) for s in range(7)}))
    passed("all_eight_reward_fee_and_missing_endpoint")
    need(len(verdicts)==14 and toy_materializations==8 and expected_rejections==10,"fixed pure qualification work")
    result={"status":"PASS_PG4_SUBSET_PURE_MATRIX","checks":verdicts,
       "counts":{"checks":14,"toy_JSON_materializations":8,"expected_rejections":10,
          "subset_point_calls_started":17,"subset_point_calls_completed":10,
          "first_index_fixture_calls":3,"five_gate_fixture_calls":5,"Mobius_fixture_calls":4,
          "real_Hepta_input_decodes":0,"actual_Actor_calls":0,"value_DP":0,"risk_DP":0,
          "gradient":0,"training":0,"solver":0,"native":0,"new_world_or_seed":0},
       "scope":"Fixed synthetic control/word/algebra checks only; not an execution of the six physical candidates."}
    evidence.save("QUALIFICATION_CASES.json",result)
    return result
