"""Two immutable axis endpoints: full retained roots and risk aggregation."""
from fractions import Fraction as F
from audit_io import need,equal
from exact import ROOT,GROUP,q,roots,risk_policy,verify_gate,string_map
def run(data,risk):
    r=data["AXIS_RESULTS.json"]
    equal(r["fixed_reference_proposal_indices"],[0,1],"same two completed axis proposals")
    equal(set(r["candidate_evaluations"]),{"0","1"},"both actual candidates retained")
    equal(set(risk),{"A","0","1"},"same exact axis risk policy set")
    values={"A":roots(r["baseline_roots_exact"])}
    pools={};individual={};laws={}
    for k in ("A","0","1"):
        pools[k],individual[k],laws[k]=risk_policy(risk[k],r["root_mixture_risk_metrics"][k],
                  r["original_per_world_metric_means_descriptive"][k])
        if k!="A":values[k]=roots(r["candidate_evaluations"][k]["root_values_exact"])
    reports={};accepted=[]
    for k in ("0","1"):
        original=r["candidate_evaluations"][k]
        rec=verify_gate(original,values[k],values["A"],pools[k],pools["A"],True)
        difference=original["actual_minus_reference_root_exact"]
        equal(set(difference),set(ROOT),"whole retained actual/reference difference vector")
        diffs={x:q(difference[x]) for x in ROOT}
        dm=sum(diffs.values(),F(0))/64
        equal(dm,q(original["actual_minus_reference_mean_exact"]),"mean of all64 reference differences")
        equal(values[k][2]-q(original["reference_equal64_mean_exact"]),dm,"actual mean vs retained reference mean")
        need(original["reference_label_agreement_is_gate"] is False,"reference agreement not a gate")
        rec["reference_difference"]={"mean_exact":str(dm),"negative_root_count":sum(x<0 for x in diffs.values()),
          "positive_root_count":sum(x>0 for x in diffs.values()),"nonzero_root_ids":[x for x,v in diffs.items() if v],
          "action_disagreements_from_original_complete_execution":original["reference_action_disagreements"],
          "independent_reference_actions_recomputed":False}
        reports[k]=rec
        if rec["status"]=="LOCAL_RESEARCH_ACCEPT":
            accepted.append((values[k][2]-values["A"][2],abs(q(r["checkpoint_identities"][k]["actual_delta_exact"])),int(k)))
    accepted.sort(key=lambda x:(-x[0],x[1],x[2]))
    choice=accepted[0][2] if accepted else None
    equal(choice,r["accepted_reference_proposal_index"],"selection from recomputed actual gates")
    equal(choice is None,r["no_candidate_accepted_retain_A"],"original A-retention status")
    need(r["fresh_holdout_claim"] is False and r["reference_risk_constrained_axis_optimum_claim"] is False,"limited exposed-set scope")
    return {"candidate_audits":reports,"accepted_reference_proposal_index":choice,
            "global_NumPy_axis_risk_optimum_claim":False,"new_selection":False},values,pools,individual,laws
