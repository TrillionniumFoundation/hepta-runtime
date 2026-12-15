"""Twelve normalized point-law policy-value traversals; no optimization."""
from fractions import Fraction as F
from common import Refusal, write_json, write_raw
import finite_value as finite
from readout import ARMS,replay

LAWS=("learned","independent")
CONTRASTS=(("direct_lp","A"),("projected_supergradient","A"),
           ("direct_lp","projected_supergradient"))

def delta_report(new,old):
    return finite.vector_report([x-y for x,y in zip(new,old,strict=True)])

def evaluate(worlds,heads,private,counters,ledger):
    reports=[];all_values=[];baseline_alignment=True;ideal_alignment={}
    for wi,world in enumerate(worlds):
        policies,readout,details=replay(world,heads,counters)
        aligned=readout["A"]["changes_from_retained_A"]==0
        baseline_alignment=baseline_alignment and aligned
        for arm in ARMS:
            record=details[arm];score_bytes=record.pop("score_bytes")
            write_raw(private/("WORLD_"+str(wi)+"_"+arm+"_SCORES.f64"),score_bytes)
            write_json(private/("WORLD_"+str(wi)+"_"+arm+"_READOUT.json"),record)
        by_law={};group={}
        for law in LAWS:
            table={}
            for arm in ARMS:
                if counters["normalized_Bellman_passes_started"]>=12:raise Refusal("12-pass budget")
                counters["normalized_Bellman_passes_started"]+=1
                ledger.emit("value_pass_intent",world=wi,law=law,arm=arm)
                values=finite.values(world,law,policies[arm],"normalized")
                counters["normalized_Bellman_passes_completed"]+=1
                counters["normalized_Bellman_state_updates_completed"]+=len(values)
                counters["normalized_Bellman_edge_terms_completed"]+=sum(
                    len(world["raw"][law]["edges"][i][a-1])
                    for i,a in enumerate(policies[arm]) if a in (1,2,3))
                table[arm]=values
                write_json(private/("WORLD_"+str(wi)+"_"+law+"_"+arm+"_VALUES.json"),
                    {"world_id":world["world_id"],"law":law,"arm":arm,
                     "policy_kind":"observed binary64 retained-H Q readout with frozen terminal scores",
                     "normalized_values_exact":list(map(str,values))})
            for new,old in CONTRASTS:
                if policies[new]==policies[old] and table[new]!=table[old]:
                    raise AssertionError("same policy/fixed graph value identity")
            by_law[law]={
                "arms":{arm:finite.vector_report(table[arm]) for arm in ARMS},
                "contrasts":{new+"-"+old:{
                    "normalized_delta":delta_report(table[new],table[old]),
                    "action_changes":finite.transitions(policies[old],policies[new])}
                    for new,old in CONTRASTS},
                "value_semantics":"Exact normalized stored point-law expectation of terminal reward minus stored edge fees.",
                "general_NDU_claim":False}
            group[law]=table
        ideal_alignment[str(wi)]={a:readout[a]["exact_real_vs_binary64_action_disagreements"]==0 for a in ARMS}
        reports.append({"world_id":world["world_id"],"states":len(world["states"]),
            "A_replay_policy_matches_retained_A":aligned,"readout":readout,"laws":by_law})
        all_values.append(group)
    if counters["normalized_Bellman_passes_completed"]!=12 or counters["normalized_Bellman_state_updates_completed"]!=6024:
        raise Refusal("complete twelve passes required")
    arms={}
    for arm in ARMS[1:]:
        roots=[];deltas=[]
        for world in all_values:
            for law in LAWS:
                values,baseline=world[law][arm],world[law]["A"]
                roots.append(values[0]-baseline[0])
                deltas.extend(x-y for x,y in zip(values,baseline,strict=True))
        mean=sum(roots,F(0))/4;non_drop=all(x>=0 for x in deltas)
        arms[arm]={
            "four_root_deltas_exact":list(map(str,roots)),
            "four_roots_equal_weight_mean_delta_exact":str(mean),
            "minimum_root_delta_exact":str(min(roots)),
            "all_state_law_pairs":len(deltas),"all_state_negative_count":sum(x<0 for x in deltas),
            "all_state_minimum_delta_exact":str(min(deltas)),"all_state_non_drop":non_drop,
            "retained_finite_scope_gate":baseline_alignment and non_drop,
            "strict_mean_improvement_within_retained_scope":baseline_alignment and non_drop and mean>0,
            "adoption_or_full_model_acceptance":False}
    pair_roots=[w[law]["direct_lp"][0]-w[law]["projected_supergradient"][0]
                for w in all_values for law in LAWS]
    worst=[]
    for wi,world in enumerate(all_values):
        current={a:min(world[law][a][0] for law in LAWS) for a in ARMS}
        worst.append({"world_id":worlds[wi]["world_id"],
            "root_value_minimum_over_two_fixed_laws":{a:str(v) for a,v in current.items()},
            "changes_from_A":{a:str(current[a]-current["A"]) for a in ARMS[1:]},
            "scope":"Law chosen once for this root after complete policy values; no nodewise switching."})
    return {
        "worlds":reports,"arms":arms,"baseline_replay_alignment":baseline_alignment,
        "direct_minus_gradient_four_root_deltas_exact":list(map(str,pair_roots)),
        "direct_minus_gradient_equal_weight_root_mean_exact":str(sum(pair_roots,F(0))/4),
        "fixed_law_root_risk_summary":worst,"exact_real_policy_alignment":ideal_alignment,
        "exact_real_policy_value_rule":"Reuse primary values only if whole exact-real and observed policy vectors are identical; otherwise NOT_EVALUATED.",
        "no_candidate_selected_or_changed":True,
        "uncomputed_risk":{"CVaR":"NOT_RUN","payoff_distribution":"NOT_RUN","unknown_law":"NOT_PROVED"},
        "quality_gates":{"retained_readout":"COMPLETE","normalized_finite_values":"COMPLETE",
            "original_85_input_full_forward":"NOT_RUN","independent_H_audit":"NOT_RUN",
            "original_full_forward_numeric_profile":"NOT_RUN","general_NDU":"NOT_PROVED",
            "production_adoption":False,"model_quality_acceptance":False}}
