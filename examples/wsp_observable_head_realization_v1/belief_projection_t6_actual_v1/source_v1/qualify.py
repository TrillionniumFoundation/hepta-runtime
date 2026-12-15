"""Unexecuted deterministic qualification source; synthetic scalars only, no NumPy or files."""
from fractions import Fraction as F
import json,math,struct
from projection import need,project_words
from route_t6 import route_t6,terminal_pair,first_legal,DEADLINE_MASK
from terminal_substitution import evaluate_T6_root,metrics
from symmetry import strict_reflection_survival,two_law_identifiability
from calibration import calibration

def fixture(q,a,b,charge=0.0):
    states=[{"tick":i,"charges":charge if i==6 else 0.0} for i in range(7)]
    masks=[[True,True,True,False,True,True] for _ in range(6)]+[list(DEADLINE_MASK)]
    old=[1]*6+[a];new=[1]*6+[b]
    rewards=[[0.0,0.0,0.0,0.0,1-2*q,2*q-1] for _ in range(7)]
    p=F(q);c=F(charge);old_reward=F(rewards[6][a])
    if a==0:original_distribution=[[str(-c),"1"]]
    else:
        correct=p if a==5 else 1-p
        original_distribution=[]
        if correct!=1:original_distribution.append([str(-1-c),str(1-correct)])
        if correct:original_distribution.append([str(1-c),str(correct)])
    return evaluate_T6_root(states,masks,["1"]*7,[q]*7,rewards,old,new,
                             str(old_reward-c),str(c),"0",original_distribution)
def run():
    passed=[]
    def check(name,value):
        need(value,name);passed.append(name)
    # An explicit nuisance coordinate and an explicit kept coordinate, including -0.
    x=[0.0]*85;x[0]=3.0;x[1]=7.0;x[35]=-0.0;x[83]=0.75
    raw=struct.pack("<85d",*x);p=project_words(raw)
    check("captured_kept_words_and_canonical_nuisance_zero",
          p[:8]==raw[:8] and p[83*8:84*8]==raw[83*8:84*8]
          and p[8:16]==bytes(8) and p[35*8:36*8]==bytes(8))
    bad=list(x);bad[43]=math.inf
    rejected=False
    try:project_words(struct.pack("<85d",*bad))
    except ValueError:rejected=True
    check("nonfinite_captured_input_rejected",rejected)
    put,call=terminal_pair(0.5)
    check("terminal_tie_retains_STOP",
          put==call==0.0 and first_legal([0.0,1.0,2.0,3.0,put,call],list(DEADLINE_MASK))==0)
    original={"q":[0.0,0.1,0.2,0.3,-0.5,0.5],"belief":0.75,"logit":1.0}
    branch={"mode":"PROJECTED_BELIEF","belief":0.5,"logit":0.0}
    prefix=route_t6(original,branch,5,[True,True,True,False,True,True])
    check("entire_prefix_score_action_preserved",
          prefix["scores"]==original["q"] and prefix["action"]==5
          and prefix["routed_belief"]==0.75 and prefix["branch_belief"]==0.5)
    final=route_t6(original,branch,6,list(DEADLINE_MASK))
    check("T6_Q_preserved_only_terminal_scores_replaced",
          final["scores"][:4]==original["q"][:4] and final["scores"][4:]==[0.0,0.0]
          and final["action"]==0 and final["routed_belief"]==0.5)
    same=fixture(0.75,5,5)
    check("unchanged_policy_exact_zero_root_difference",
          same["delta_primary_exact"]=="0" and
          all(F(v)==0 for v in same["risk_delta"].values()))
    gain=fixture(0.75,4,5)
    check("pure_direction_flip_FSD_and_unit_gain",
          gain["delta_primary_exact"]=="1"
          and gain["risk_delta"]["negative_probability"]=="-1/2"
          and gain["root_CDF_FSD"]["new_first_order_dominates_A"])
    loss=fixture(0.75,5,4)
    check("reverse_direction_flip_is_preserved_failure",
          loss["delta_primary_exact"]=="-1"
          and not loss["root_CDF_FSD"]["new_first_order_dominates_A"])
    stop=fixture(0.75,0,5)
    check("STOP_mean_gain_is_not_FSD",
          stop["delta_primary_exact"]=="1/2"
          and stop["risk_delta"]["negative_probability"]=="1/4"
          and not stop["root_CDF_FSD"]["new_first_order_dominates_A"])
    charged=fixture(0.75,4,5,0.125)
    check("unchanged_prefix_charge_offsets_both_payoffs",
          charged["delta_primary_exact"]=="1"
          and charged["candidate_risk"]["mean"]=="3/8"
          and charged["unchanged_expected_stored_fee_exact"]=="1/8")
    rounded=fixture(0.1,4,5)
    check("nonzero_original_reward_roundoff_not_erased",
          F(rounded["candidate_reward_roundoff_exact"])-F(rounded["A_reward_roundoff_exact"])==F(1,1<<53)
          and F(rounded["risk_delta"]["mean"])-F(rounded["delta_primary_exact"])==F(1,1<<53))
    split=metrics({F(-1):F(1,100),F(1):F(99,100)})
    check("CVaR_boundary_atom_split_exact",split["lower_CVaR_5_percent"]==F(3,5))
    reflect=strict_reflection_survival([0.25,0.5,0.25],[-1.0,0.0,1.0])
    check("zero_atom_invalidates_naive_reflection_complement",
          reflect["S_reflected_at_threshold_exact"]=="1/4"
          and reflect["naive_complement_defect_exact"]=="-1/2")
    conflict=two_law_identifiability("2/5","3/5")
    check("two_law_minimax_and_identifiability_obstruction",
          not conflict["simultaneous_exact_calibration_possible"]
          and conflict["soft_target_squared_error_minimax_value_exact"]=="1/100"
          and conflict["expected_Bernoulli_Brier_minimax_value_exact"]=="1/4"
          and conflict["diagnostic_robust_terminal_action"]==0)
    cal=calibration([0.75,0.75],[0.5,0.5],[0.75,0.75],["1","0"],[0,6])
    raw_cal=cal["scopes"]["raw_branch"]
    check("expected_Brier_and_zero_occupancy_report",
          raw_cal["all_state_uniform"]["expected_Bernoulli_Brier"]["mean_exact"]=="1/4"
          and raw_cal["all_state_uniform"]["soft_target_squared_error"]["mean_exact"]=="1/16"
          and raw_cal["fixed_A_T6_incoming_occupancy"]["expected_Bernoulli_Brier"]["mean_exact"] is None)
    need(len(passed)==15,"fixed qualification case count")
    return {"status":"PASS_15_DETERMINISTIC_COMPONENT_QUALIFICATIONS",
      "passed":passed,"cases":15,"real_model_calls":0,"NumPy_imports":0,
      "original_input_reads":0,"H_requests":0,"graph_generation":0,
      "real_DP_or_solver_calls":0,"new_worlds_or_seeds":0,
      "synthetic_T6_terminal_substitution_calls":6,
      "scope":"scalar/byte/formula qualification only; not an actual CB85 forward or scientific result"}
if __name__=="__main__":print(json.dumps(run(),sort_keys=True),flush=True)
