"""Ten fixed synthetic qualification checks; no Hepta data, NumPy, model or solver."""
from fractions import Fraction as F
import struct
from common import need
from finite_pool import *
from fixed_value_core import prepare_law,evaluate,verify_baseline

def bits(x):return int.from_bytes(struct.pack("<d",x),"little")
def expect_fail(fn):
    try:fn()
    except (ValueError,KeyError,TypeError):return
    raise AssertionError("expected refusal")

def run(evidence):
    checks=[]
    def passed(name):checks.append(name)
    p=pool([bits(-0.),bits(.25),bits(-.375)])
    need(len(p)==12 and [(x["axis_action"],x["requested_radius_exact"],x["sign"]) for x in p]==
         [(a,str(r),s) for a in (1,2,3) for r in (F(1,64),F(1,16)) for s in (-1,1)],"pool order")
    need(all(abs(F(x["actual_delta_exact"]))<=F(x["requested_radius_exact"]) for x in p),"inward box")
    passed("fixed12_order_and_inward_support")
    big=pool([bits(2.**100),bits(-2.**100),bits(2.**100)])
    need(all(x["baseline_no_change"] for x in big),"large ULP no-change")
    passed("duplicate_and_no_change_alias")
    point={"axis_action":2,"actual_delta_exact":"1/64"}
    q=(F(0),F(-1),F(0),F(-1),F(1,64),F(-1))
    need(reference_actions([q],[[True]*6],point)==[2],"strict first-index tie")
    passed("reference_first_index_only_named_bias")
    zero={k:"0" for k in ROOTS};one={k:"1" for k in ROOTS}
    need(aggregate_roots(one)["equal64_mean_exact"]=="1","complete equal64")
    expect_fail(lambda:aggregate_roots(dict(list(one.items())[1:])))
    passed("root_extent_and_group_aggregation")
    pp=pool([bits(0.),bits(.25),bits(-.375)])
    traded={k:"-1" if k.startswith("iid_") and k.endswith("/learned") else "1" for k in ROOTS}
    reports={i:{"status":"REFERENCE_VALUES_COMPLETE","root_values_exact":traded if i<2 else zero}
             for i in range(12)}
    need(select_reference(pp,reports,zero)==[0,1],"positive J with a losing group still proposed")
    passed("J_only_reference_top2")
    expect_fail(lambda:select_reference(pp,{k:v for k,v in reports.items() if k!=0},zero))
    expect_fail(lambda:select_actual([0,1],{0:{"status":"REJECT_RETAIN_A"}},pp))
    need(select_actual([0,1],{i:{"status":"REJECT_RETAIN_A"} for i in (0,1)},pp) is None,"A fallback")
    passed("complete_actual_quota_and_A_fallback")
    ds=[[["-1","1"]] for _ in range(8)]+[[["1","1"]] for _ in range(8)]
    mm=mixed_root_metrics(ds)
    need(mm["mean"]=="0" and mm["lower_CVaR_5_percent"]=="-1" and
         mm["expected_shortfall_at_zero"]=="1/2","mix before tail")
    passed("mixture_CVaR_not_mean_root_CVaR")
    risks={g:{"lower_CVaR_5_percent":"0","expected_shortfall_at_zero":"0"} for g in GROUPS}
    flags={k:True for k in ("whole_source_and_profile_bound","parent_word_identity","single_bias_word_only",
       "complete_actual_forward","baseline_full_score_word_gate","whole_graph_contract",
       "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")}
    losing_root=dict(one);losing_root[ROOTS[0]]="-1"
    need(acceptance(losing_root,zero,risks,risks,flags)["status"]=="LOCAL_RESEARCH_ACCEPT",
         "individual root loss is not an unregistered gate")
    passed("root_loss_allowed_with_registered_group_gates")
    need(acceptance(zero,zero,risks,risks,flags)["status"]!="LOCAL_RESEARCH_ACCEPT","strict gain")
    bad=dict(flags);bad["complete_actual_forward"]=False
    need(acceptance(one,zero,risks,risks,bad)["status"]!="LOCAL_RESEARCH_ACCEPT","missing forward proof")
    passed("zero_gain_and_missing_evidence_not_PASS")
    states=[{"tick":0},{"tick":1},{"tick":1}]
    masks=[[True,True,False,False,True,True],[True,False,False,False,True,True],
           [True,False,False,False,True,True]]
    rewards=[[0.]*6 for _ in range(3)];rewards[1][4]=-1.;rewards[2][5]=1.
    raw={"posterior":[.5]*3,"terminal_rewards":rewards,
         "edges":[[[[.25,1,.1],[.25,2,.2]],[],[]],[[],[],[]],[[],[],[]]],
         "probability_sum_error_max":.5}
    counter={};law=prepare_law(raw,states,masks,counter)
    v=evaluate(law,[1,4,5],counter,2,6)
    need(v[0]==-(F(.1)+F(.2))/2 and v[0]<0,"negative exact normalized-fee value")
    verify_baseline(law,[1,4,5],v,counter)
    v2=evaluate(law,[0,4,5],counter,2,6);need(v2[0]==0,"STOP value")
    wrong=dict(raw);wrong["edges"]=[[[[1.,0,0.]],[],[]],[[],[],[]],[[],[],[]]]
    expect_fail(lambda:prepare_law(wrong,states,masks,{}))
    passed("two_tiny_DP_negative_fee_and_all_action_topology")
    need(len(checks)==10 and counter["candidate_value_passes"]==2,"fixed synthetic budget")
    return {"status":"PASS_FIXED_PURE_MATRIX","checks":checks,"counts":{"checks":10,
       "tiny_synthetic_value_DP":2,"actual_Hepta_array_decodes":0,"model_solver_native":0,
       "new_graph_schedules":0,"original16_grid_qualification_replayed":False},
       "toy_counters":counter,"qualification_only":True}
