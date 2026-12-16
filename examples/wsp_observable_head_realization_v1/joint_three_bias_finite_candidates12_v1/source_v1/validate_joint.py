"""Finite triple-word candidates: original Actor and unchanged fixed-law value/risk objectives."""
from fractions import Fraction as F
from common import need,canonical,identity,parse
from data import parent,load_world,baseline_values,delta_report,baseline_risk,risk_world
from finite_pool import WORLDS,LAWS,GROUPS,mixed_root_metrics,aggregate_roots,rational
from fixed_value_core import prepare_law,evaluate
from actor import numeric_profile,original_actor
from candidate_actor import write_model,forward_world
from joint_authority import load as load_authority
from joint_pool import active,compare_actions
from captured_reference import load_views,actions as captured_actions
from acceptance import assess,choose,EVIDENCE_KEYS
from risk_budget import RiskCounter
from limits import MAX_VALUE_PASSES,MAX_VALUE_UPDATES,MAX_ROOT_MIXTURE_TERMS
import legacy_finite,legacy_risk

def run(reader,pins,cfg,binding,here,evidence,cost,check,source_seal):
    link=parse((here/"EXISTING_BOUND_LINK.json").read_bytes())
    auth,points,authority=load_authority(reader,pins,link)
    parent_raw=reader.get("parent_gzip",False);model,bias,_=parent(parent_raw,cfg["parent_canonical"])
    need(tuple(bias)==auth["parent_words"][:3]
         and [__import__("data").word(v) for v in model["network"]["b2"]]==list(auth["parent_words"]),
         "candidate model and prior captured box have same actual parent words")
    selected=active(points);nactive=len(selected)
    need(1<=nactive<=12,"bounded unique nonhistorical candidate list")
    evidence.save("private/REPRESENTATIVE_WORDS.json",{"schema":"joint-three-bias-fixed12-slots-v1",
        "slots":points,"scheduled_ordinals":[p["ordinal"] for p in selected],
        "alias_policy":"reuse original A/AXIS1 or first exact triple; do not fill vacancies",
        "no_outcome_adaptive_replacement":True})
    evidence.save("AUTHORITY_LINK.json",authority)
    evidence.raw("private/ORIGINAL_A.json.gz",parent_raw)
    import numpy as np
    profile=numeric_profile(np,binding["numeric_profile"])
    evidence.save("NUMERIC_PROFILE_BEFORE.json",profile)
    ap=parse((here/"ACTOR_SOURCE_PINS.json").read_bytes())
    Actor=original_actor(np,binding["actor_source_paths"],ap["files"],cost)
    models={"A":model};identities={}
    for p in selected:
        check();m,ident=write_model(model,p,evidence,cost)
        models[str(p["ordinal"])]=m;identities[str(p["ordinal"])]=ident
    evidence.save("private/CHECKPOINT_IDENTITIES.json",identities)
    public_identities={k:{n:v for n,v in ident.items() if n not in
          ("original_words","proposed_words","actual_deltas_exact")} for k,ident in identities.items()}
    evidence.save("CHECKPOINT_IDENTITIES.json",public_identities)
    names=list(identities)
    evidence.save("CANDIDATE_SET_INTENT.json",{"ordinals":[int(k) for k in names],
        "maximum_full_predict":15066*(1+nactive),"maximum_value_passes":64*nactive,
        "maximum_risk_passes":64*nactive,"maximum_value_updates":30132*nactive,
        "maximum_captured_RNE_additions":45198*nactive,"no_adaptive_replacement":True})
    roots={k:{} for k in names};old_roots={}
    rr={k:{g:[] for g in GROUPS} for k in ("A",*names)}
    rm={k:{g:[] for g in GROUPS} for k in ("A",*names)}
    disagreements={k:0 for k in names}
    for w in WORLDS:
        check();x,old,summary,_=load_world(reader,w,cost,check)
        evidence.save("intents/"+w+".json",{"world":w,"counts_before":dict(cost),
            "maximum_predict_this_world":len(x["states"])*(1+nactive),
            "maximum_new_value_passes":2*nactive,"maximum_new_risk_passes":2*nactive,
            "known_partial_failure_may_only_have_this_intent":True})
        views=load_views(reader.get(w+"/POINTS",False),w,x,old,summary,pins,auth,cost)
        reference={str(p["ordinal"]):captured_actions(views,p,cost,check) for p in selected}
        evidence.zipped("private/"+w+"/CAPTURED_REFERENCE_ACTIONS.json.gz",reference)
        fwd=forward_world(np,Actor,models,x,old,summary,cost,check)
        evidence.zipped("private/"+w+"/ACTUAL_FORWARD.json.gz",fwd)
        wrld=risk_world(x);law_reports={};comparisons={}
        for k in names:
            comparison=compare_actions(reference[k],fwd["actions"][k],x["masks"])
            comparisons[k]=comparison;disagreements[k]+=comparison["disagreements"]
        evidence.save("private/"+w+"/REFERENCE_DISAGREEMENTS.json",comparisons)
        for law in LAWS:
            check();base=baseline_values(reader,w,law,old,summary)
            need(str(base[0])==auth["baseline_roots"][w+"/"+law],"same64 original A values")
            old_roots[w+"/"+law]=str(base[0])
            old_dist,old_metrics=baseline_risk(reader,w,law,x,summary,base,cost)
            group=w.split("_")[0]+"/"+law
            rr["A"][group].append(old_dist);rm["A"][group].append(old_metrics[0]["absolute_terminal_charge"])
            graph=prepare_law(x["raw"][law],x["states"],x["masks"],cost)
            tables={};values={};metrics={};dists={}
            for k in names:
                check();acts=fwd["actions"][k]
                vv=evaluate(graph,acts,cost,MAX_VALUE_PASSES,MAX_VALUE_UPDATES)
                cost["risk_evaluator_calls_started"]=cost.get("risk_evaluator_calls_started",0)+1
                report,mm,dist=legacy_risk.evaluate(wrld,law,acts,vv,legacy_finite,RiskCounter(cost))
                cost["risk_evaluator_calls_returned"]=cost.get("risk_evaluator_calls_returned",0)+1
                roots[k][w+"/"+law]=str(vv[0]);rr[k][group].append(dist)
                rm[k][group].append(mm[0]["absolute_terminal_charge"])
                tables[k]={"primary":delta_report(vv,base),"original_secondary_risk":report,
                     "captured_reference_action_disagreements":comparisons[k]["disagreements"]}
                values[k]=[str(z) for z in vv];metrics[k]=mm;dists[k]=dist
            evidence.zipped("private/"+w+"/"+law+"_ACTUAL_VALUES_RISK.json.gz",
                {"values":values,"all_state_risk_metrics":metrics,"root_distributions":dists})
            law_reports[law]=tables
        evidence.save("worlds/"+w+".json",{"world":w,"states":len(x["states"]),"laws":law_reports})
        evidence.save("progress/"+w+".json",{"counts":dict(cost)})
    reader.finish(pins["summary"])
    need(cost["state_rows_read"]==15066 and cost["candidate_value_passes"]==64*nactive
         and cost["candidate_value_updates"]==30132*nactive
         and cost["risk_distribution_passes"]==cost["risk_evaluator_calls_returned"]==64*nactive
         and cost["actual_predict_returned"]==cost["actual_predict_started"]==15066*(1+nactive)
         and cost["captured_RNE_additions_started"]==cost["captured_RNE_additions_completed"]==45198*nactive,
         "complete scheduled model and arithmetic counts")
    need(cost["baseline_risk_metric_substitutions"]==30132
         and cost["baseline_root_risk_distribution_checks"]==64
         and cost["point_spool_gzip_decodes_completed"]==32,"complete old evidence reuse")
    need(aggregate_roots(old_roots)["equal64_mean_exact"]==str(auth["base"]),"same original target")
    mixed={k:{g:mixed_root_metrics(ds) for g,ds in groups.items()} for k,groups in rr.items()}
    need(mixed["A"]==auth["baseline_risk"],"same original sixteen-root mixture risk comparator")
    means={k:{g:{metric:str(sum((F(row[metric]) for row in rs),F(0))/16)
          for metric in ("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent")}
          for g,rs in groups.items()} for k,groups in rm.items()}
    cost["extra_root_mixture_input_terms"]=sum(v["mixture_input_terms"] for group in mixed.values() for v in group.values())
    need(cost["extra_root_mixture_input_terms"]<=MAX_ROOT_MIXTURE_TERMS,"bounded pooled original-risk arithmetic")
    post=numeric_profile(np,binding["numeric_profile"]);need(post==profile,"same original observed numeric profile before/after")
    evidence.save("NUMERIC_PROFILE_AFTER.json",post)
    flags={k:True for k in EVIDENCE_KEYS};evaluation={}
    for k in names:
        e=assess(roots[k],old_roots,mixed[k],mixed["A"],flags,auth["lower_roots"])
        e["root_values_exact"]=roots[k];e["captured_reference_action_disagreements"]=disagreements[k]
        e["reference_label_agreement_is_gate"]=False
        e["captured_prefix_value_transfer_allowed"]=(disagreements[k]==0)
        e["all_Actor_box_invariance_claimed"]=False
        e["group_risk_delta_from_AXIS1_descriptive"]={g:{
             metric:str(F(mixed[k][g][metric])-F(auth["incumbent_risk"][g][metric]))
             for metric in ("lower_CVaR_5_percent","expected_shortfall_at_zero","negative_probability","variance")}
             for g in GROUPS}
        evaluation[k]=e
    chosen=choose(evaluation,points)
    transferable={k:dict(e,eligible_new_lower=(e["eligible_new_lower"] and e["captured_prefix_value_transfer_allowed"]))
                  for k,e in evaluation.items()}
    captured_chosen=choose(transferable,points)
    evidence.zipped("private/ROOT_RISK_DISTRIBUTIONS.json.gz",rr);check()
    return {"status":"COMPLETE_FINITE_JOINT_WORD_CANDIDATES",
      "planned_slots":12,"scheduled_ordinals":[p["ordinal"] for p in selected],
      "actual_unique_new_candidates":nactive,"selected_new_lower_ordinal":chosen,
      "selected_new_captured_lower_ordinal_if_all_actions_align":captured_chosen,
      "actual_value_is_not_automatically_a_captured_prefix_lower":True,
      "incumbent_AXIS1_retained":chosen is None,"baseline_roots_exact":old_roots,
      "incumbent_AXIS1_roots_exact":auth["lower_roots"],"incumbent_AXIS1_J_exact":str(auth["lower"]),
      "candidate_evaluations":evaluation,"root_mixture_risk_metrics":mixed,
      "original_per_world_metric_means_descriptive":means,"checkpoint_identities":public_identities,
      "production_adoption":False,"risk_object_not_primary_reward_fee_payoff":True,
      "all_state_or_individual_root_non_drop_gate":False,"fresh_holdout_claim":False,
      "captured_prefix_action_equality_is_gate":False,"captured_prefix_values_DP":0,
      "all_Actor_box_invariance_claimed":False,"global_three_bias_optimum_claimed":False,
      "finite_sample_maximum_only_after_all_scheduled_points_complete":True,
      "negative_or_rejected_outputs_retained":True,
      "input_pins_sha256":identity(canonical(pins))["sha256"],"counts":cost}
