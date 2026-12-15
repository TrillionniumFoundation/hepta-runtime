"""Thirteen finite metadata/contract fixtures; no NumPy, Hepta input, DP or model."""
import copy
from fractions import Fraction as F
from common import need,parse,canonical
from axis_link import validate_points,hexword
from axis_contract import compare_actions,acceptance,select_actual
from finite_pool import WORLDS,ROOTS,GROUPS,aggregate_roots
from binary64_grid import value,floor_word
from event_grid import rank

def fixture():
    parents=(0,0,0);base={k:"0" for k in ROOTS};roots={k:"1" for k in ROOTS}
    words=[floor_word(F(1,64)),floor_word(F(-1,64))]
    locks=[f"{w:016x}" for w in words];points=[]
    for i,w in enumerate(words):
        k=rank(w);three=[0,w,0];a=aggregate_roots(roots)
        points.append({"proposal_ordinal":i,"axis_action":2,"proposed_word_hex":locks[i],
            "original_word_hex":"0000000000000000","baseline_no_change":False,
            "actual_delta_exact":str(value(w)),"bias_word_tuple_hex":[f"{b:016x}" for b in three],
            "lower_rank":k,"upper_rank":k,"representative_rank":k,"finite_word_count":1,
            "root_values_exact":roots,"equal64_mean_exact":a["equal64_mean_exact"],
            "group_means_exact":a["group_means_exact"],"equal64_delta_from_A_exact":"1",
            "checkpoint_encoded":False,"actual_NumPy_verified":False,"risk_verified":False})
    result={"selected_proposals":points,"baseline":aggregate_roots(base)}
    planned={"scope":"reference only; not original NumPy actual verification","selected_count":2,
             "by_world":{w:{"0":[0],"1":[0]} for w in WORLDS}}
    return parents,locks,points,result,planned

def run(evidence):
    checks=[]
    def record(name):
        row={"name":name,"pass":True};checks.append(row)
        evidence.save(f"checks/{len(checks):02d}.json",row)
    def good(name,fn):
        need(fn() is True,name);record(name)
    def reject(name,fn):
        try:fn()
        except (ValueError,KeyError,TypeError):record(name);return
        raise AssertionError("expected refusal: "+name)
    p,l,pts,r,a=fixture()
    def valid():
        out=validate_points(pts,r,a,p,l)
        return [x["ordinal"] for x in out]==[0,1] and all("PG3" in x["ordinal_scope"] for x in out)
    good("exact_two_original_order_local_index_mapping",valid)
    def integer_roundtrip():
        b=canonical(pts);rr=parse(b)
        return rr==pts and type(rr[0]["representative_rank"]) is int and rr[0]["representative_rank"]>2**53
    good("full_python_integer_rank_roundtrip",integer_roundtrip)
    reject("reversed_selection_is_not_reselected",lambda:validate_points(list(reversed(pts)),r,a,p,l))
    bad=copy.deepcopy(pts);bad[0]["proposed_word_hex"]=l[1]
    reject("word_lock_cannot_change_to_another_point",lambda:validate_points(bad,dict(r,selected_proposals=bad),a,p,l))
    bad=copy.deepcopy(pts);bad[0]["bias_word_tuple_hex"][0]="3ff0000000000000"
    reject("nonaxis_bias_change_refused",lambda:validate_points(bad,dict(r,selected_proposals=bad),a,p,l))
    bad=copy.deepcopy(pts);bad[0]["actual_delta_exact"]="0"
    reject("recorded_delta_must_equal_stored_words",lambda:validate_points(bad,dict(r,selected_proposals=bad),a,p,l))
    reject("infinity_word_refused",lambda:hexword("7ff0000000000000"))
    bad=copy.deepcopy(a);del bad["by_world"][WORLDS[-1]]
    reject("missing_reference_world_refused",lambda:validate_points(pts,r,bad,p,l))
    masks=[[True,True,False,False,False,False]]
    good("legal_actual_reference_disagreement_is_report_only",
         lambda:compare_actions([0],[1],masks)=={"disagreements":1,
            "actual_actions_are_authoritative":True,"reference_agreement_is_an_acceptance_gate":False})
    reject("illegal_reference_action_refused",lambda:compare_actions([2],[1],masks))
    base={k:"0" for k in ROOTS};new={k:"1" for k in ROOTS}
    risk={g:{"lower_CVaR_5_percent":"0","expected_shortfall_at_zero":"0"} for g in GROUPS}
    flags={k:True for k in ("whole_source_and_profile_bound","parent_word_identity",
        "single_bias_word_only","complete_actual_forward","baseline_full_score_word_gate",
        "whole_graph_contract","actual_value_and_legacy_risk_complete","risk_mean_correction_identity")}
    def real_gates():
        e=acceptance(new,base,risk,risk,flags)
        bad=copy.deepcopy(risk);bad[GROUPS[0]]["lower_CVaR_5_percent"]="-1"
        f=acceptance(new,base,bad,risk,flags)
        return e["status"]=="LOCAL_RESEARCH_ACCEPT" and f["status"]=="REJECT_RETAIN_A" and len(e["gates"])==5
    good("same_five_numeric_gates_and_tail_rejection",real_gates)
    out=validate_points(pts,r,a,p,l)
    ee={0:{"status":"LOCAL_RESEARCH_ACCEPT","delta_J_exact":"1"},
        1:{"status":"LOCAL_RESEARCH_ACCEPT","delta_J_exact":"2"}}
    good("actual_quality_orders_the_two_fixed_candidates",
         lambda:select_actual(ee,out)==1)
    reject("cannot_choose_before_both_measurements_finish",lambda:select_actual({0:ee[0]},out))
    need(len(checks)==13,"fixed new qualification count")
    evidence.save("CHECKS.json",checks)
    return {"status":"PASS_AXIS_ACTUAL_LINK_PURE_MATRIX","checks":checks,
       "counts":{"checks":13,"fixed_synthetic_reference_points":2,
                 "actual_Hepta_array_decodes":0,"NumPy_imports":0,"model_calls":0,
                 "DP_passes":0,"solver_calls":0,"native_calls":0,"candidate_checkpoint_writes":0},
       "scope":"new axis linkage, endpoint identity and actual-authoritative contract only"}
