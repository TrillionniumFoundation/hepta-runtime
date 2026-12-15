"""Two fixed completed-axis proposals: original Actor, actual values and original risk."""
from fractions import Fraction as F
from common import need,canonical,identity
from data import parent,load_world,baseline_values,delta_report,baseline_risk,risk_world
from finite_pool import WORLDS,LAWS,GROUPS,mixed_root_metrics,aggregate_roots,rational
from axis_contract import acceptance,select_actual,compare_actions
from axis_link import load as load_reference
from fixed_value_core import prepare_law,evaluate
from actor import numeric_profile,original_actor,edited_model,forward_world
import legacy_finite
import legacy_risk

def run(reader,pins,cfg,binding,here,evidence,cost,check,source_seal):
    original=reader.get("original_manifest");parent_raw=reader.get("parent_gzip",False)
    need(original["original_result_sha256"]==cfg["original_result_sha256"],"same original32 evidence")
    model,bias,_=parent(parent_raw,cfg["parent_canonical"])
    reference,points,planned,link=load_reference(reader,pins,cfg,bias,cost)
    selected=[0,1]
    evidence.raw("private/ORIGINAL_A.json.gz",parent_raw);evidence.save("REFERENCE_AUTHORITY_LINK.json",link)
    need(type(binding["numeric_profile"]) is dict and
         binding["numeric_profile"].get("kind")=="root-observed-runtime-manifest" and
         type(binding["numeric_profile"].get("numerical_contract")) is dict,"actual numerical profile must be bound")
    import numpy as np
    profile=numeric_profile(np,binding["numeric_profile"])
    evidence.save("NUMERIC_PROFILE_BEFORE.json",profile)
    ap=__import__("common").parse((here/"ACTOR_SOURCE_PINS.json").read_bytes())
    Actor=original_actor(np,binding["actor_source_paths"],ap["files"],cost)
    models={"A":model};identities={}
    for i in selected:
        m,ident=edited_model(model,points[i],evidence,cost);models[str(i)]=m;identities[str(i)]=ident
    evidence.save("CHECKPOINT_IDENTITIES.json",identities)
    roots={str(i):{} for i in selected};old_roots={}
    rr={"A":{g:[] for g in GROUPS},**{str(i):{g:[] for g in GROUPS} for i in selected}}
    rm={"A":{g:[] for g in GROUPS},**{str(i):{g:[] for g in GROUPS} for i in selected}}
    disagreements={str(i):0 for i in selected}
    for w in WORLDS:
        check();x,old,summary,keys=load_world(reader,w,cost,check)
        fwd=forward_world(np,Actor,models,x,old,summary,cost,check)
        evidence.zipped("private/"+w+"/ACTUAL_FORWARD.json.gz",fwd)
        wrld=risk_world(x);law_reports={}
        for i in selected:
            expected=planned["by_world"][w][str(i)]
            comparison=compare_actions(expected,fwd["actions"][str(i)],x["masks"])
            disagreements[str(i)]+=comparison["disagreements"]
        for law in LAWS:
            check();base=baseline_values(reader,w,law,old,summary)
            old_roots[w+"/"+law]=str(base[0])
            old_dist,old_metrics=baseline_risk(reader,w,law,x,summary,base,cost)
            group=w.split("_")[0]+"/"+law;rr["A"][group].append(old_dist)
            rm["A"][group].append(old_metrics[0]["absolute_terminal_charge"])
            graph=prepare_law(x["raw"][law],x["states"],x["masks"],cost)
            tables={};values={};metrics={};dists={}
            for i in selected:
                check();k=str(i);acts=fwd["actions"][k]
                vv=evaluate(graph,acts,cost,128,60264)
                report,mm,dist=legacy_risk.evaluate(wrld,law,acts,vv,legacy_finite,cost)
                need(cost["risk_distribution_passes"]<=128,"new risk pass cap")
                roots[k][w+"/"+law]=str(vv[0]);rr[k][group].append(dist)
                rm[k][group].append(mm[0]["absolute_terminal_charge"])
                tables[k]={"primary":delta_report(vv,base),"original_secondary_risk":report,
                    "reference_action_disagreements":sum(u!=v for u,v in zip(planned["by_world"][w][k],acts,strict=True))}
                values[k]=[str(z) for z in vv];metrics[k]=mm;dists[k]=dist
            evidence.zipped("private/"+w+"/"+law+"_ACTUAL_VALUES_RISK.json.gz",
                            {"values":values,"all_state_risk_metrics":metrics,"root_distributions":dists})
            law_reports[law]=tables
        evidence.save("worlds/"+w+".json",{"world":w,"states":len(x["states"]),"laws":law_reports})
        evidence.save("progress/"+w+".json",{"counts":dict(cost)})
    reader.finish(pins["summary"])
    need(cost["state_rows_read"]==15066 and cost["candidate_value_passes"]==64*len(selected)
         and cost["candidate_value_updates"]==30132*len(selected) and
         cost["risk_distribution_passes"]==64*len(selected) and
         cost["actual_predict_returned"]==15066*(1+len(selected)),"complete actual finite counts")
    need(cost["baseline_risk_metric_substitutions"]==30132 and
         cost["baseline_root_risk_distribution_checks"]==64,"baseline risk reuse evidence")
    need(aggregate_roots(old_roots)==reference["baseline"],
         "same original cached64 A roots and reference objective")
    mixed={name:{g:mixed_root_metrics(ds) for g,ds in groups.items()} for name,groups in rr.items()}
    means={name:{g:{metric:str(sum((F(r[metric]) for r in rs),F(0))/16)
       for metric in ("mean","variance","negative_probability","expected_shortfall_at_zero","lower_CVaR_5_percent")}
       for g,rs in groups.items()} for name,groups in rm.items()}
    cost["extra_root_mixture_input_terms"]=sum(m["mixture_input_terms"] for groups in mixed.values() for m in groups.values())
    need(cost["extra_root_mixture_input_terms"]<=279936,"complete pooled risk arithmetic cap")
    post=numeric_profile(np,binding["numeric_profile"]);need(post==profile,"numeric profile before/after")
    evidence.save("NUMERIC_PROFILE_AFTER.json",post)
    flags={k:True for k in ("whole_source_and_profile_bound","parent_word_identity","single_bias_word_only",
       "complete_actual_forward","baseline_full_score_word_gate","whole_graph_contract",
       "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")}
    evaluation={}
    for i in selected:
        k=str(i);e=acceptance(roots[k],old_roots,mixed[k],mixed["A"],flags)
        e["root_values_exact"]=roots[k];e["reference_action_disagreements"]=disagreements[k]
        e["reference_equal64_mean_exact"]=points[i]["equal64_mean_exact"]
        e["actual_minus_reference_mean_exact"]=str(rational(
            aggregate_roots(roots[k])["equal64_mean_exact"])-rational(points[i]["equal64_mean_exact"]))
        e["actual_minus_reference_root_exact"]={key:str(rational(v)-rational(
            points[i]["root_values_exact"][key])) for key,v in roots[k].items()}
        e["reference_label_agreement_is_gate"]=False;evaluation[i]=e
    chosen=select_actual(evaluation,points)
    evidence.zipped("private/ROOT_RISK_DISTRIBUTIONS.json.gz",rr);check()
    return {"status":"COMPLETE_ACTUAL_AXIS_PROPOSALS","counts":cost,"fixed_reference_proposal_indices":selected,
       "accepted_reference_proposal_index":chosen,"production_adoption":False,"candidate_evaluations":evaluation,
       "baseline_roots_exact":old_roots,"root_mixture_risk_metrics":mixed,
       "original_per_world_metric_means_descriptive":means,"new_risk_aggregation_is_explicit":True,
       "no_candidate_accepted_retain_A":chosen is None,"training_steps":0,
       "risk_object_not_primary_reward_fee_payoff":True,"all_state_or_individual_root_non_drop_gate":False,
       "checkpoint_identities":identities,"reference_authority_link":link,
       "reference_risk_constrained_axis_optimum_claim":False,"fresh_holdout_claim":False,
       "input_pins_sha256":identity(canonical(pins))["sha256"]}
