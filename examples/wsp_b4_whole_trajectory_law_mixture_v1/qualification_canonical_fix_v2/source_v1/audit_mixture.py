"""Post-hoc algebra on retained A/B4 roots; no graph, weight or new policy."""
from fractions import Fraction as F
from common import need,parse,gunzip
from law_mixture import grouped,Curve,analyze,rational
SPLITS=("iid","ood")
LAWS=("independent","learned")
GROUPS=tuple(s+"/"+law for s in SPLITS for law in LAWS)
ROOTS=tuple(f"{s}_{i:02d}/{law}" for s in SPLITS for i in range(16) for law in LAWS)

def run(reader,pins,evidence,cost,check):
    complete=reader.get("original_complete")
    manifest=reader.get("original_manifest")
    result=reader.get("original_results")
    need(complete["status"]==result["status"]=="COMPLETE_ACTUAL_FIXED_POINTS"
         and complete["results"]==pins["roles"]["original_results"]
         and complete["manifest"]==pins["roles"]["original_manifest"]
         and manifest["files"]["RESULTS.json"]==pins["roles"]["original_results"]
         and manifest["files"]["private/ROOT_RISK_DISTRIBUTIONS.json.gz"]==
              pins["roles"]["original_root_distributions"],"original complete result/root chain")
    need(result["source_seal"]==pins["authority"]["producer_source_seal"]
         and result["selected_ordinals"]==[4,1] and result["accepted_pool_ordinal"]==4
         and result["production_adoption"] is False,"fixed original B4 selection; no new point")
    need(result["risk_object_not_primary_reward_fee_payoff"] is True
         and result["counts"]["actual_predict_returned"]==45198
         and result["counts"]["candidate_value_passes"]==128
         and result["counts"]["risk_distribution_passes"]==128,"retained actual scope")
    evaluation=result["candidate_evaluations"]["4"]
    need(evaluation["status"]=="LOCAL_RESEARCH_ACCEPT"
         and set(evaluation["gates"])=={"evidence_complete","strict_primary_mean_gain",
             "four_group_primary_mean_non_drop","four_group_legacy_CVaR_non_drop",
             "four_group_legacy_shortfall_non_increase"}
         and all(v is True for v in evaluation["gates"].values())
         and evaluation["reference_action_disagreements"]==0,"retain original B4 status without rewriting")
    roots={"A":result["baseline_roots_exact"],"4":evaluation["root_values_exact"]}
    primary={}
    for name,rr in roots.items():
        need(set(rr)==set(ROOTS),"complete original64 primary root identities")
        q={k:rational(v) for k,v in rr.items()}
        cost["primary_root_values_decoded"]+=len(q)
        primary[name]={g:sum((q[f"{g.split('/')[0]}_{i:02d}/{g.split('/')[1]}"]
                           for i in range(16)),F(0))/16 for g in GROUPS}
    need(cost["primary_root_values_decoded"]==128,"only A/B4 primary words")
    for g in GROUPS:
        need(primary["4"][g]-primary["A"][g]==rational(evaluation["group_primary_delta_exact"][g]),
             "original four group primary differences")
    logical=gunzip(reader.get("original_root_distributions",False),64*1024*1024)
    cost["root_distribution_logical_bytes"]=len(logical)
    raw=parse(logical)
    need(type(raw) is dict and set(raw)=={"A","1","4"},"whole original three-arm container")
    containers=0;raw_atoms=0
    for groups in raw.values():
        need(type(groups) is dict and set(groups)==set(GROUPS),"four original groups")
        for ds in groups.values():
            need(type(ds) is list and len(ds)==16,"original16 root container")
            for dist in ds:
                need(type(dist) is list and 0<len(dist)<=1458,"bounded original atom container")
                containers+=1;raw_atoms+=len(dist)
    need(containers==192 and raw_atoms<=279936,"whole container bounded; arm1 numeric work excluded")
    cost["JSON_container_root_records"]=containers;cost["JSON_container_atom_records"]=raw_atoms
    distributions={};metrics={}
    for name in ("A","4"):
        distributions[name]={};metrics[name]={}
        for g in GROUPS:
            check();d,m=grouped(raw[name][g],cost,check)
            need(m==result["root_mixture_risk_metrics"][name][g],"same exact original endpoint risk metrics")
            distributions[name][g]=d;metrics[name][g]=m
            cost["original_endpoint_metric_equalities"]+=1
    reader.finish(pins["summary"])
    need(cost["root_distributions_checked"]==128 and cost["original_endpoint_metric_equalities"]==8,
         "only complete A/B4 endpoint groups")
    reports={}
    for split in SPLITS:
        check();curves={}
        for name in ("A","4"):
            curves[name]=Curve(distributions[name][split+"/independent"],
                               distributions[name][split+"/learned"],cost,check)
        pg=tuple(primary["4"][split+"/"+law]-primary["A"][split+"/"+law] for law in LAWS)
        eg=tuple(rational(metrics["A"][split+"/"+law]["expected_shortfall_at_zero"])-
                 rational(metrics["4"][split+"/"+law]["expected_shortfall_at_zero"]) for law in LAWS)
        summary,cert=analyze(curves["A"],curves["4"],pg,eg,cost,check)
        for row,law in ((cert["points"][0],"independent"),(cert["points"][-1],"learned")):
            for name,key in (("A","A_CVaR_exact"),("4","B4_CVaR_exact")):
                need(row[key]==metrics[name][split+"/"+law]["lower_CVaR_5_percent"],
                     "all original CVaR endpoints recovered")
                cost["CDF_endpoint_value_equalities"]+=1
        evidence.zipped("private/"+split+"_CDF_PREFIX_CERTIFICATE.json.gz",{
            "split":split,"curves":{name:curve.certificate() for name,curve in curves.items()},
            "primary_group_mean_exact":{name:{law:str(primary[name][split+"/"+law]) for law in LAWS}
                                         for name in ("A","4")},
            "original_risk_endpoints":{name:{law:metrics[name][split+"/"+law] for law in LAWS}
                                       for name in ("A","4")}})
        evidence.zipped("private/"+split+"_LAMBDA_CERTIFICATE.json.gz",cert)
        evidence.save("progress/"+split+".json",{"counts":dict(cost),"summary":summary})
        reports[split]=summary
    need(cost["CDF_endpoint_value_equalities"]==8 and cost["CVaR_queries"]==
         2*cost["lambda_breakpoints_evaluated"],"complete two-policy finite grid")
    return {"status":"COMPLETE_FIXED_LATENT_LAW_MIXTURE_CERTIFICATE",
        "input_summary":pins["summary"],"fixed_candidate_ordinal":4,
        "original_checkpoint_identity":result["checkpoint_identities"]["4"],
        "original_acceptance_retained_unchanged":evaluation["status"],
        "alpha_exact":"1/20","lambda_family":"one latent law for the entire trajectory: (1-lambda)independent+lambda learned",
        "world_mix":"sixteen original roots equally mixed within each split before CVaR",
        "split_reports":reports,
        "all_splits_all_lambda_non_worsening":all(r["all_three_non_worsening_for_all_lambda"] for r in reports.values()),
        "all_splits_all_lambda_strictly_improving":all(r["all_three_strictly_improving_for_all_lambda"] for r in reports.values()),
        "primary_object":"original normalized stored reward minus per-edge fees, taken only from original primary roots",
        "risk_object":"original posterior-Bernoulli +/-1 minus terminal accumulated charges, STOP minus charges",
        "ES0_improvement_sign":"A ES0 minus B4 ES0; positive is reduction",
        "CVaR_improvement_sign":"B4 lower1/20 CVaR minus A; positive is improvement",
        "counts":cost,"post_hoc_on_exposed32_worlds":True,
        "not_established":["stepwise or history-adaptive law switching","any unknown true law",
            "arbitrary world reweighting","fresh holdout","candidate or threshold retuning","production adoption"],
        "production_adoption":False,"new_policy_or_weight_changes":0,"new_model_DP_solver_native":0}
