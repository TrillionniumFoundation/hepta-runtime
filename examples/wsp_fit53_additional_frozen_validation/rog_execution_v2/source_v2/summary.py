"""Descriptive paired summaries: fixed candidates, no fitting or selection."""
from fractions import Fraction as F
from common import need,paired_summary
from finite_value import ARMS,CONTRASTS

CALIBRATION=("all_state_mean_expected_bernoulli_brier_exact","root_expected_bernoulli_brier_exact",
    "fixed_baseline_occupancy_expected_bernoulli_brier_exact","own_policy_occupancy_expected_bernoulli_brier_exact")
RISK=("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent")

def summarize(rows):
    need(len(rows)==32,"all32 new worlds are required")
    output={}
    for split in ("iid","ood"):
        group=[r for r in rows if r["split"]==split]
        need(len(group)==16,"all16 worlds per split")
        laws={}
        for law in ("learned","independent"):
            data=[r["laws"][law] for r in group]
            arms={};contrasts={}
            for arm in ARMS:
                aa=[r["arms"][arm] for r in data]
                rr=[r["secondary_risk"]["arms"][arm]["root"] for r in data]
                arms[arm]={"root_values":paired_summary([F(x["normalized_value"]["root_exact"]) for x in aa]),
                    "root_deltas_from_A":paired_summary([F(x["normalized_delta_from_A"]["root_exact"]) for x in aa]),
                    "all_protected_states":sum(r["states"] for r in data),
                    "all_state_negative_from_A":sum(x["normalized_delta_from_A"]["negative"] for x in aa),
                    "all_state_zero_from_A":sum(x["normalized_delta_from_A"]["zero"] for x in aa),
                    "all_state_positive_from_A":sum(x["normalized_delta_from_A"]["positive"] for x in aa),
                    "worst_state_delta_from_A_exact":str(min(F(x["normalized_delta_from_A"]["minimum_exact"]) for x in aa)),
                    "all_state_nonregression_on_this_fixed_set":all(x["normalized_delta_from_A"]["negative"]==0 for x in aa),
                    "root_expected_stored_fees":paired_summary([F(x["occupancy"]["expected_stored_fee_exact"]) for x in aa]),
                    "root_expected_terminal_rewards":paired_summary([F(x["occupancy"]["expected_terminal_reward_exact"]) for x in aa]),
                    "calibration_per_world_summaries":{k:paired_summary([F(x["calibration"][k]) for x in aa]) for k in CALIBRATION},
                    "root_risk_per_world_summaries":{scope:{k:paired_summary([F(x[scope][k]) for x in rr]) for k in RISK}
                        for scope in ("absolute_terminal_charge","future_incremental_charge")}}
            for new,old in CONTRASTS:
                key=new+"-"+old
                cc=[r["contrasts"][key] for r in data]
                riskcc=[r["secondary_risk"]["contrasts"][key] for r in data]
                contrasts[key]={"root_deltas":paired_summary([F(x["normalized_delta"]["root_exact"]) for x in cc]),
                    "all_protected_states":sum(r["states"] for r in data),
                    "all_state_negative":sum(x["normalized_delta"]["negative"] for x in cc),
                    "all_state_zero":sum(x["normalized_delta"]["zero"] for x in cc),
                    "all_state_positive":sum(x["normalized_delta"]["positive"] for x in cc),
                    "worst_state_delta_exact":str(min(F(x["normalized_delta"]["minimum_exact"]) for x in cc)),
                    "changed_actions":sum(x["action_changes"]["changed"] for x in cc),
                    "root_fee_deltas":paired_summary([F(x["expected_stored_fee_exact"]["root_exact"]) for x in riskcc]),
                    "root_calibration_deltas":{k:paired_summary([F(x["arms"][new]["calibration"][k])-F(x["arms"][old]["calibration"][k]) for x in data]) for k in CALIBRATION},
                    "root_risk_deltas":{scope:{k:paired_summary([F(x[scope][k]["root_exact"]) for x in riskcc]) for k in RISK}
                        for scope in ("absolute_terminal_charge","future_incremental_charge")}}
            laws[law]={"arms":arms,"contrasts":contrasts,
                "Q_times_B_interaction_root":paired_summary([F(x["interaction"]["normalized"]["root_exact"]) for x in data]),
                "Q_times_B_interaction_all_state_negative":sum(x["interaction"]["normalized"]["negative"] for x in data)}
        output[split]={"worlds":16,"full_states":sum(r["states"] for r in group),"laws":laws}
    qgroups=[output[split]["laws"][law]["contrasts"]["Q26-A"] for split in ("iid","ood") for law in ("learned","independent")]
    return {"by_split":output,
        "predeclared_Q26_vs_A_readout":{"all_four_mean_root_deltas_nonnegative":all(F(g["root_deltas"]["mean_exact"])>=0 for g in qgroups),
            "every_protected_state_nonnegative":all(g["all_state_negative"]==0 for g in qgroups),
            "all_states_evaluated_including_zero_source_or_candidate_occupancy":True,
            "zero_tolerance_for_exact_signed_counts":True,"automatic_candidate_acceptance":False},
        "statistics":"descriptive exact paired finite-schedule summaries; no independent-fit confidence or population significance claim",
        "risk_aggregation":"means of per-world metrics, including per-world CVaR; not CVaR of a pooled population",
        "risk_direction":{"mean":"higher","variance":"descriptive","negative_probability":"lower",
            "expected_shortfall_at_zero":"lower","lower_CVaR_5_percent":"higher"},
        "policy_uses_no_oracle_law_id":True,"law_fixed_for_whole_trajectory":True,"no_lawwise_policy_switching":True}
