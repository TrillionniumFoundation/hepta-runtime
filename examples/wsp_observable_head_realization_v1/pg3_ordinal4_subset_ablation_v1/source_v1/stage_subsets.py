"""One complete physical six-subset development ablation, not a new selection."""
from fractions import Fraction as F
from common import need,canonical,identity,parse
from data import parent,load_world,baseline_values,delta_report,baseline_risk,risk_world
from finite_pool import WORLDS,LAWS,GROUPS,mixed_root_metrics
from matched_contract import acceptance
from subset_endpoint import MASKS,Endpoint
from subset_factorial import summarize
from fixed_value_core import prepare_law,evaluate
from actor import numeric_profile,original_actor,edited_model,forward_world
import legacy_finite,legacy_risk

def run(reader,pins,cfg,binding,here,evidence,cost,check,source_seal):
    original=reader.get("original_manifest");parent_raw=reader.get("parent_gzip",False)
    need(original["original_result_sha256"]==cfg["original_result_sha256"],"same original32 evidence")
    model,_,_=parent(parent_raw,cfg["parent_canonical"])
    evidence.raw("private/ORIGINAL_A.json.gz",parent_raw)
    endpoint_pins=parse((here/"ENDPOINT_PINS.json").read_bytes())
    endpoint=Endpoint(binding,endpoint_pins,cost,check)
    points,full,full_raw=endpoint.load(model);old_B=endpoint.result
    evidence.raw("private/ORIGINAL_PG4.json.gz",full_raw)
    evidence.save("ORIGINAL_PG4_BINDING.json",{"roles":endpoint_pins["roles"],
        "original_status":old_B["candidate_evaluations"]["4"]["status"],
        "source_ordinal_fixed":4,"not_reselected":True})
    evidence.zipped("private/FIXED_MASK_POINTS.json.gz",points)
    import numpy as np
    profile=numeric_profile(np,binding["numeric_profile"])
    evidence.save("NUMERIC_PROFILE_BEFORE.json",profile)
    actor_pins=parse((here/"ACTOR_SOURCE_PINS.json").read_bytes())
    Actor=original_actor(np,binding["actor_source_paths"],actor_pins["files"],cost)
    models={"A":model};identities={}
    for point in points:
        k=str(point["ordinal"]);models[k],identities[k]=edited_model(model,point,evidence,cost)
    evidence.save("CHECKPOINT_IDENTITIES.json",identities)
    roots={m:{} for m in range(8)};fees={m:{} for m in range(8)};reward={m:{} for m in range(8)}
    per_root_risk={m:{} for m in range(8)}
    rr={"A":{g:[] for g in GROUPS},**{str(i):{g:[] for g in GROUPS} for i in MASKS}}
    for w in WORLDS:
        check();x,old,summary,keys=load_world(reader,w,cost,check)
        pg4_world=endpoint.world(w)
        need(pg4_world["states"]==len(x["states"]),"same retained full PG4 state extent")
        fwd=forward_world(np,Actor,models,x,old,summary,cost,check)
        evidence.zipped("private/"+w+"/ACTUAL_FORWARD.json.gz",fwd)
        wrld=risk_world(x);law_reports={}
        for law in LAWS:
            check();base=baseline_values(reader,w,law,old,summary)
            key=w+"/"+law;group=w.split("_")[0]+"/"+law
            need(str(base[0])==old_B["baseline_roots_exact"][key],"same original physical B baseline")
            roots[0][key]=str(base[0])
            old_dist,old_metrics=baseline_risk(reader,w,law,x,summary,base,cost)
            rr["A"][group].append(old_dist)
            per_root_risk[0][key]=old_metrics[0]["absolute_terminal_charge"]
            fees[0][key]=old_metrics[0]["expected_stored_fee_exact"]
            reward[0][key]=str(base[0]+F(fees[0][key]))
            old_rep=pg4_world["laws"][law]["4"]
            need(old_rep["primary"]["root_exact"]==
                 old_B["candidate_evaluations"]["4"]["root_values_exact"][key] and
                 old_rep["original_secondary_risk"]["all_state_mean_correction_identity_pass"],
                 "fixed original full PG4 primary and risk correction evidence")
            roots[7][key]=old_rep["primary"]["root_exact"]
            root7=old_rep["original_secondary_risk"]["root"]
            per_root_risk[7][key]=root7["absolute_terminal_charge"]
            fees[7][key]=root7["expected_stored_fee_exact"]
            reward[7][key]=str(F(roots[7][key])+F(fees[7][key]))
            graph=prepare_law(x["raw"][law],x["states"],x["masks"],cost)
            tables={};values={};metrics={};dists={}
            for i in MASKS:
                check();k=str(i);acts=fwd["actions"][k]
                vv=evaluate(graph,acts,cost,384,180792)
                report,mm,dist=legacy_risk.evaluate(wrld,law,acts,vv,legacy_finite,cost)
                need(cost["risk_distribution_passes"]<=384,"fixed six-subset risk pass cap")
                roots[i][key]=str(vv[0]);rr[k][group].append(dist)
                per_root_risk[i][key]=mm[0]["absolute_terminal_charge"]
                fees[i][key]=mm[0]["expected_stored_fee_exact"]
                reward[i][key]=str(vv[0]+F(fees[i][key]))
                tables[k]={"primary":delta_report(vv,base),"original_secondary_risk":report,
                    "root_expected_stored_fee_exact":fees[i][key],
                    "root_expected_stored_terminal_reward_exact":reward[i][key]}
                values[k]=[str(z) for z in vv];metrics[k]=mm;dists[k]=dist
            evidence.zipped("private/"+w+"/"+law+"_ACTUAL_VALUES_RISK.json.gz",
                            {"values":values,"all_state_risk_metrics":metrics,"root_distributions":dists})
            law_reports[law]=tables
        evidence.save("worlds/"+w+".json",{"world":w,"states":len(x["states"]),"laws":law_reports})
        evidence.save("progress/"+w+".json",{"counts":dict(cost)})
    reader.finish(pins["summary"]);endpoint.finish()
    need(cost["state_rows_read"]==15066 and cost["candidate_value_passes"]==384 and
         cost["candidate_value_updates"]==180792 and cost["risk_distribution_passes"]==384
         and cost["actual_predict_started"]==cost["actual_predict_returned"]==105462
         and cost["candidate_checkpoint_writes_completed"]==6
         and cost["candidate_checkpoint_readbacks"]==6,"complete frozen actual subset counts")
    need(cost["baseline_risk_metric_substitutions"]==30132 and
         cost["baseline_root_risk_distribution_checks"]==64,"original A risk reused, not rerun")
    mixed_raw={name:{g:mixed_root_metrics(ds) for g,ds in groups.items()} for name,groups in rr.items()}
    need(mixed_raw["A"]==old_B["root_mixture_risk_metrics"]["A"],"same original exact A pooled risk")
    mixed={0:mixed_raw["A"],7:old_B["root_mixture_risk_metrics"]["4"],
           **{i:mixed_raw[str(i)] for i in MASKS}}
    cost["extra_root_mixture_input_terms"]=sum(m["mixture_input_terms"]
          for groups in mixed_raw.values() for m in groups.values())
    need(cost["extra_root_mixture_input_terms"]<=653184,"seven newly aggregated full root mixtures cap")
    need(roots[7]==old_B["candidate_evaluations"]["4"]["root_values_exact"]
         and roots[0]==old_B["baseline_roots_exact"],"both original endpoint root maps reused")
    flags={k:True for k in ("whole_source_and_profile_bound","parent_word_identity",
       "three_Q_bias_words_only","complete_actual_forward","baseline_full_score_word_gate",
       "whole_graph_contract","actual_value_and_legacy_risk_complete","risk_mean_correction_identity")}
    evaluation={str(i):acceptance(roots[i],roots[0],mixed[i],mixed[0],flags) for i in MASKS}
    old_full_recomputed=acceptance(roots[7],roots[0],mixed[7],mixed[0],flags)
    for key in ("status","gates","delta_J_exact","group_primary_delta_exact",
                "group_legacy_CVaR_delta_exact","group_legacy_shortfall_delta_exact"):
        need(old_full_recomputed[key]==old_B["candidate_evaluations"]["4"][key],
             "old full endpoint five gates preserved by direct substitution")
    decomposition=summarize(roots,fees,reward,mixed,per_root_risk)
    evidence.save("FACTORIAL_CONTRASTS.json",decomposition)
    evidence.zipped("private/ROOT_RISK_DISTRIBUTIONS.json.gz",rr)
    evidence.save("ROOT_ENDPOINT_AND_SUBSET_TABLES.json",
       {"root_values":roots,"expected_stored_fees":fees,"expected_stored_terminal_rewards":reward,
        "per_root_risk":per_root_risk,"mixture_risk":mixed})
    post=numeric_profile(np,binding["numeric_profile"]);need(post==profile,"same exact runtime before/after")
    evidence.save("NUMERIC_PROFILE_AFTER.json",post);check()
    return {"status":"COMPLETE_ACTUAL_PG4_SIX_WORD_SUBSETS","counts":cost,
       "fixed_source_ordinal":4,"new_subset_masks":list(MASKS),"new_candidate_count":6,
       "reused_endpoints":{"0":"original A","7":"original actual PG3 ordinal4"},
       "candidate_evaluations":evaluation,"full_endpoint_original_status":old_full_recomputed["status"],
       "full_endpoint_original_gates":old_full_recomputed,"checkpoint_identities":identities,
       "root_values_exact":roots,"root_mixture_risk_metrics":mixed,
       "factorial_report":evidence.files["FACTORIAL_CONTRASTS.json"],
       "input_pins_sha256":identity(canonical(pins))["sha256"],
       "endpoint_pins_sha256":identity(canonical(endpoint_pins))["sha256"],
       "new_reference_H_queries":0,"new_full_endpoint_or_A_value_risk_DP":0,
       "new_policy_selection":False,"production_adoption":False,
       "old_PG3_rejection_and_B4_identity_unchanged":True,
       "risk_object_not_primary_reward_fee_payoff":True,
       "all_state_or_individual_root_non_drop_gate":False,
       "cohort_scope":"already exposed development32; exact word-coordinate intervention only; no fresh holdout"}
