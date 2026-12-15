"""Fixed-law candidate value, occupancy and risk; reuse the sealed A computation."""
from fractions import Fraction as F
import time
from common import need,digest,paired_summary
from io_contract import ARMS,LAWS
import finite_value as finite
import risk
def evaluate(world,baseline,oldrow,scores,actions,c,check,output,world_name):
    n=len(world["states"]);answer={}
    for law in LAWS:
        check();old=baseline["laws"][law];values={};metrics={};reports={};private={}
        for arm in ARMS:
            check();wall0=time.perf_counter();cpu0=time.process_time()
            c["exact_normalized_value_passes_started"]+=1
            need(c["exact_normalized_value_passes_started"]<=128,"new normalized DP bound")
            v=finite.values(world,law,actions[arm],"normalized")
            c["exact_normalized_value_passes_completed"]+=1
            c["exact_normalized_value_state_updates_completed"]+=n
            values[arm]=v
            c["exact_normalized_occupancy_passes_started"]+=1
            need(c["exact_normalized_occupancy_passes_started"]<=128,"new occupancy bound")
            occupancy,d,adv=finite.occupancy(world,law,actions[arm],old["values"],v)
            c["exact_normalized_occupancy_passes_completed"]+=1
            check()
            need(c["risk_distribution_passes"]<128,"new risk pass bound")
            rr,mm,cc=risk.evaluate(world,law,actions[arm],v,finite,c)
            c["risk_distribution_passes_completed"]+=1;metrics[arm]=mm
            calibration=finite.calibration(world,law,scores[arm],d,old["occupancy"])
            for field in ("all_state_mean_expected_bernoulli_brier_exact",
                          "root_expected_bernoulli_brier_exact",
                          "fixed_baseline_occupancy_expected_bernoulli_brier_exact",
                          "all_state_mean_soft_target_squared_error_exact",
                          "root_soft_target_squared_error_exact",
                          "fixed_baseline_occupancy_soft_target_squared_error_exact"):
                need(calibration[field]==old["public_arm"]["calibration"][field],
                     "unchanged per-state Brier at fixed A weights")
            delta=[x-y for x,y in zip(v,old["values"],strict=True)]
            reports[arm]={"measured_value_occupancy_risk_calibration_wall_seconds":time.perf_counter()-wall0,
                "measured_value_occupancy_risk_calibration_CPU_seconds":time.process_time()-cpu0,
                "normalized_value":finite.vector_report(v),
                "normalized_delta_from_A":finite.vector_report(delta),
                "action_changes_from_A":finite.transitions(baseline["actions"],actions[arm]),
                "occupancy":occupancy,"score_implied_calibration":calibration,
                "actual_returned_belief_calibration":oldrow["laws"][law]["actual_returned_belief_calibration"]["A"],
                "actual_returned_belief_metric_reuse_reason":"Every per-state returned p bit matched the retained A p; same stored posterior. No new A/calibration model call.",
                "secondary_risk":rr,"risk_delta_from_A":risk.paired(mm,old["risk_metrics"])}
            private[arm]={"normalized_values":list(map(str,v)),
                "occupancy":list(map(str,d)),"baseline_relative_advantage":list(map(str,adv)),
                "risk_all_state_metrics":mm,"risk_root_distribution":cc}
        contrast=[x-y for x,y in zip(values[ARMS[0]],values[ARMS[1]],strict=True)]
        answer[law]={"arms":reports,"LP_minus_PG":{
            "normalized_delta":finite.vector_report(contrast),
            "action_changes_PG_to_LP":finite.transitions(actions[ARMS[1]],actions[ARMS[0]]),
            "secondary_risk":risk.paired(metrics[ARMS[0]],metrics[ARMS[1]])},
            "reused_A":{"normalized_value":old["public_arm"]["normalized_value"],
                "secondary_risk":old["public_risk"],"original_A_DP_passes_this_run":0},
            "law_fixed_for_whole_trajectory":True,
            "graph_mode":"exact normalization of original stored probabilities"}
        output.save("private/"+world_name+"/"+law+"_CANDIDATE_VALUES_RISK.json",private)
    return answer

def summarize(rows):
    need(len(rows)==32,"complete cohort summary")
    groups={}
    for split in ("iid","ood"):
        selected=[r for r in rows if r["split"]==split];need(len(selected)==16,"fixed16 split")
        for law in LAWS:
            reports={}
            for arm in ARMS:
                entries=[r["laws"][law]["arms"][arm] for r in selected]
                roots=[F(e["normalized_delta_from_A"]["root_exact"]) for e in entries]
                baseline_roots=[F(r["laws"][law]["reused_A"]["normalized_value"]["root_exact"])
                                for r in selected]
                actual_roots=[F(e["normalized_value"]["root_exact"]) for e in entries]
                sign={s:sum(e["normalized_delta_from_A"][s] for e in entries)
                      for s in ("negative","zero","positive")}
                risk_means={}
                for scope in ("absolute_terminal_charge","future_incremental_charge"):
                    risk_means[scope]={}
                    for metric in ("mean","variance","negative_probability",
                                   "expected_shortfall_at_zero","lower_CVaR_5_percent"):
                        risk_means[scope][metric]=paired_summary([
                            F(e["risk_delta_from_A"][scope][metric]["root_exact"]) for e in entries])
                reports[arm]={"paired_root_delta":paired_summary(roots),
                    "root_value_mean_exact":str(sum(actual_roots,F(0))/16),
                    "reused_A_root_value_mean_exact":str(sum(baseline_roots,F(0))/16),
                    "all_state_sign_counts":sign,
                    "all_state_non_drop":sign["negative"]==0,
                    "finite_group_strict_improvement":sign["negative"]==0 and sum(roots,F(0))>0,
                    "root_risk_paired_summary":risk_means}
            contrast=[F(r["laws"][law]["LP_minus_PG"]["normalized_delta"]["root_exact"])
                      for r in selected]
            groups[split+"/"+law]={"world_count":16,"state_count":sum(r["states"] for r in selected),
                 "arms":reports,"LP_minus_PG_paired_root_delta":paired_summary(contrast)}
    overall={}
    for arm in ARMS:
        means=[F(g["arms"][arm]["paired_root_delta"]["mean_exact"]) for g in groups.values()]
        negatives=sum(g["arms"][arm]["all_state_sign_counts"]["negative"] for g in groups.values())
        overall[arm]={"equal_four_group_root_delta_exact":str(sum(means,F(0))/4),
            "law_state_comparisons":30132,"all_state_negative_count":negatives,
            "all_state_non_drop":negatives==0,
            "finite_cohort_strict_improvement":negatives==0 and sum(means,F(0))>0}
    robust={}
    for split in ("iid","ood"):
        robust[split]={}
        base=min(F(groups[split+"/"+law]["arms"][ARMS[0]]["reused_A_root_value_mean_exact"])
                 for law in LAWS)
        for arm in ARMS:
            value=min(F(groups[split+"/"+law]["arms"][arm]["root_value_mean_exact"]) for law in LAWS)
            robust[split][arm]={"minimum_of_two_fixed_law_split_mean_values_exact":str(value),
                "same_functional_reused_A_exact":str(base),"difference_exact":str(value-base),
                "rectangular_law_switching":False}
    return {"groups":groups,"overall":overall,"fixed_law_robust_diagnostic":robust,
        "risk_aggregation":"Mean/min/max/sign counts of sixteen per-world root risks; per-world CVaRs are not pooled CVaR.",
        "descriptive_only":True,"population_significance_claim":False,
        "candidate_selection":False,"production_acceptance":False}
