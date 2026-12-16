"""Original five numerical/evidence gates, plus separately declared improvement goal."""
from fractions import Fraction as F
from common import need
from finite_pool import GROUPS,aggregate_roots,rational
EVIDENCE_KEYS=("whole_source_and_profile_bound","parent_word_identity","three_bias_words_only",
 "complete_actual_forward","baseline_full_score_word_gate","whole_graph_contract",
 "actual_value_and_legacy_risk_complete","risk_mean_correction_identity")
def assess(roots,base_roots,risk,base_risk,evidence,incumbent_roots):
    need(set(risk)==set(base_risk)==set(GROUPS),"complete four original risk groups")
    need(set(evidence)==set(EVIDENCE_KEYS) and all(type(x) is bool for x in evidence.values()),
         "typed complete evidence; no missing-as-PASS")
    aa,bb,ii=map(aggregate_roots,(roots,base_roots,incumbent_roots))
    mean=rational(aa["equal64_mean_exact"]);delta=mean-rational(bb["equal64_mean_exact"])
    groups={g:rational(aa["group_means_exact"][g])-rational(bb["group_means_exact"][g]) for g in GROUPS}
    cv={g:rational(risk[g]["lower_CVaR_5_percent"])-rational(base_risk[g]["lower_CVaR_5_percent"]) for g in GROUPS}
    es={g:rational(risk[g]["expected_shortfall_at_zero"])-rational(base_risk[g]["expected_shortfall_at_zero"]) for g in GROUPS}
    gates={"evidence_complete":all(evidence.values()),"strict_primary_mean_gain":delta>0,
      "four_group_primary_mean_non_drop":all(v>=0 for v in groups.values()),
      "four_group_legacy_CVaR_non_drop":all(v>=0 for v in cv.values()),
      "four_group_legacy_shortfall_non_increase":all(v<=0 for v in es.values())}
    extra=mean-rational(ii["equal64_mean_exact"])
    return {"status":"LOCAL_RESEARCH_ACCEPT" if all(gates.values()) else "REJECT_RETAIN_INCUMBENT",
      "original_five_gates":gates,"evidence_support_contract":"up to b2[0:3], all other content unchanged",
      "equal64_J_exact":str(mean),"delta_J_from_A_exact":str(delta),"delta_J_from_AXIS1_exact":str(extra),
      "strictly_beats_AXIS1_primary":extra>0,"eligible_new_lower":all(gates.values()) and extra>0,
      "group_primary_delta_exact":{g:str(v) for g,v in groups.items()},
      "group_legacy_CVaR_delta_exact":{g:str(v) for g,v in cv.items()},
      "group_legacy_shortfall_delta_exact":{g:str(v) for g,v in es.items()},
      "risk_comparator":"original A, unchanged five-gate contract",
      "all_state_or_individual_root_non_drop_gate":False,"production_adoption":False}
def choose(evaluations,rows):
    required={str(r["ordinal"]) for r in rows if r["execute_new_candidate"]}
    need(set(evaluations)==required,"all scheduled new candidates complete, no best-so-far acceptance")
    selected=[(F(e["equal64_J_exact"]),F(rows[int(k)]["actual_L1_delta_exact"]),int(k))
              for k,e in evaluations.items() if e["eligible_new_lower"]]
    selected.sort(key=lambda x:(-x[0],x[1],x[2]))
    return selected[0][2] if selected else None
