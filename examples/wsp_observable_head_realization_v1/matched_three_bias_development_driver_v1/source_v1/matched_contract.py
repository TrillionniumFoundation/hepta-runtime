"""Same five numerical quality gates; new editable support is precisely three Q biases."""
from finite_pool import GROUPS,rational,aggregate_roots,require

def acceptance(actual_roots,baseline_roots,actual_risk,baseline_risk,evidence):
    """Additional declared acceptance guards; neither all-state nor per-root protection."""
    require(set(actual_risk)==set(baseline_risk)==set(GROUPS),"four original risk groups")
    required=("whole_source_and_profile_bound","parent_word_identity",
              "three_Q_bias_words_only","complete_actual_forward",
              "baseline_full_score_word_gate","whole_graph_contract",
              "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")
    require(set(evidence)==set(required) and all(type(v) is bool for v in evidence.values()),
            "complete typed execution evidence, no missing-as-PASS")
    aa=aggregate_roots(actual_roots);bb=aggregate_roots(baseline_roots)
    delta=rational(aa["equal64_mean_exact"])-rational(bb["equal64_mean_exact"])
    group_delta={g:rational(aa["group_means_exact"][g])-rational(bb["group_means_exact"][g])
                 for g in GROUPS}
    cvar={g:rational(actual_risk[g]["lower_CVaR_5_percent"])-
              rational(baseline_risk[g]["lower_CVaR_5_percent"]) for g in GROUPS}
    shortfall={g:rational(actual_risk[g]["expected_shortfall_at_zero"])-
                   rational(baseline_risk[g]["expected_shortfall_at_zero"]) for g in GROUPS}
    gates=dict(evidence_complete=all(evidence.values()),strict_primary_mean_gain=delta>0,
               four_group_primary_mean_non_drop=all(v>=0 for v in group_delta.values()),
               four_group_legacy_CVaR_non_drop=all(v>=0 for v in cvar.values()),
               four_group_legacy_shortfall_non_increase=all(v<=0 for v in shortfall.values()))
    return dict(status="LOCAL_RESEARCH_ACCEPT" if all(gates.values()) else "REJECT_RETAIN_A",
                gates=gates,delta_J_exact=str(delta),
                group_primary_delta_exact={k:str(v) for k,v in group_delta.items()},
                group_legacy_CVaR_delta_exact={k:str(v) for k,v in cvar.items()},
                group_legacy_shortfall_delta_exact={k:str(v) for k,v in shortfall.items()},
                production_adoption=False,all_state_non_drop_claim=False)

def select_actual(selected_ordinals,evaluations,pool_rows):
    """Both scheduled candidates must finish; never adaptively add a third point."""
    require(len(selected_ordinals)<=2 and len(set(selected_ordinals))==len(selected_ordinals),
            "fixed at-most-two scheduled points")
    require(set(evaluations)==set(selected_ordinals),"all scheduled actual reports retained")
    accepted=[]
    for i in selected_ordinals:
        require(type(i) is int and 0<=i<12,"original pool ordinal")
        e=evaluations[i]
        if e["status"]=="LOCAL_RESEARCH_ACCEPT":
            accepted.append((rational(e["delta_J_exact"]),
                             rational(pool_rows[i]["actual_Linf_exact"]),i))
    accepted.sort(key=lambda x:(-x[0],x[1],x[2]))
    return accepted[0][2] if accepted else None
