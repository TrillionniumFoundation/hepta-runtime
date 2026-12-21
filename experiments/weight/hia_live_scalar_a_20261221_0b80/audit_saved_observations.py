# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read saved immutable observations; execute no model, VM or native candidate."""
from pathlib import Path
from collections import Counter
import hashlib
import json

ROOT=Path(__file__).resolve().parent
def load(name):
    return json.loads((ROOT/name).read_bytes())
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
refs=load("ARTIFACT_REFS.json")
for key,ref in refs.items():
    raw=(ROOT/("FUNCTIONAL_"+key.upper()+".json")).read_bytes()
    assert sha(raw)==ref["sha256"],key
w=load("WORKLOAD.json")
m=load("FUNCTIONAL_MEASUREMENTS.json")
e=load("FUNCTIONAL_EVALUATION.json")
c=load("FUNCTIONAL_COST.json")
p=load("CASE_PROVENANCE.json")
assert sha((ROOT/"WORKLOAD.json").read_bytes())=="4eb402ff56f2e66a1de13d332e8830ed894c604f6c8fc781d6dbee3b2ed89343"
assert sha((ROOT/"selector.hepta").read_bytes())=="b9854aa06387c267f55b202a95b3d403a864e7b004693ff78ddea99f110e5ba8"
assert len(w["cases"])==len(m["observations"])==len(p)==213
assert w["repetitions"]==1 and w["warmup_iterations"]==0
assert m["planned_cases"]==213 and m["planned_workload_complete"] is True
assert e["planned_workload_complete"] is True and e["report_complete"] is True and e["termination_confirmed"] is True
assert e["adopted"] is False and e["outcome"]=="unchanged"
assert m["baseline_artifact"]==m["candidate_artifact"]==e["baseline_artifact"]==e["candidate_artifact"]
assert e["baseline_core_sha256"]==e["candidate_core_sha256"]
native_values=[]
for i,(case,obs) in enumerate(zip(w["cases"],m["observations"])):
    assert obs["index"]==i and obs["function"]==case["function"] and obs["arguments"]==case["arguments"]
    assert len(case["arguments"])==18 and all(type(x) is int and 0<=x<2**32 for x in case["arguments"])
    expected=case["expected"]
    for channel in ["baseline_native","candidate_native","baseline_vm","candidate_vm"]:
        out=obs[channel]
        assert out["status"]==expected["status"]=="returned",(i,channel)
        assert out["values"]==expected["values"],(i,channel)
        if channel.endswith("native"):
            assert out["mismatch"] is False
        else:
            assert out["ledger"]["claims"]["finite_core_execution"] is True
            assert out["ledger"]["claims"]["backend_refinement_proved"] is False
    native_values.append(obs["candidate_native"]["values"][0])
runs={}
for side in ["baseline","candidate"]:
    run=m["native_runs"][side]["normal"]
    report=run["report"]
    assert run["started"] is True and run["returncode"]==0 and run["termination_confirmed"] is True
    assert run["status"]=="returned" and report["complete"] is True
    assert report["planned_cases"]==report["completed_cases"]==report["measured_calls"]==213
    assert report["warmup"]==0 and report["repetitions"]==1
    assert report["artifact_sha256"]==e["candidate_artifact"]["sha256"]
    assert report["observations"]==[o[side+"_native"] for o in m["observations"]]
    runs[side]={k:v for k,v in run.items() if k!="report"}
    runs[side]["report"]={k:v for k,v in report.items() if k!="observations"}
assert c["external_costs_complete"] is False and c["full_search_cost_complete"] is False
assert c["net_optimization_benefit_proved"] is False and e["net_optimization_benefit_proved"] is False
result={"schema":"hepta.wsp.live-scalar-independent-readback.v1","passed":True,
        "cases":213,"per_case_four_channels_equal_frozen_expected":213,
        "native_measured_calls":426,"native_execution_observed":True,"native_mismatches":0,
        "case_kinds":dict(Counter(x["kind"] for x in p)),
        "accepted_action_cases":sum(x<=5 for x in native_values),
        "packed_reject_cases":sum(x>5 for x in native_values),
        "rejection_status_counts":dict(Counter(str(x>>8) for x in native_values if x>5)),
        "native_runs":runs,"outcome":"unchanged","same_core_baseline_and_candidate":True,
        "scope":"Frozen finite scalar functional correctness; does not establish universal native refinement, model quality or speedup.",
        "universal_refinement_proved":False,"model_quality_claim":False,"production_admission":False,
        "all_search_cost_known":False,"net_benefit_proved":False,"new_native_calls_by_this_audit":0,
        "new_VM_calls_by_this_audit":0,"new_Actor":0,"new_DP":0,
        "retained_artifacts":refs,"context":e["context"],"core_sha256":e["candidate_core_sha256"],
        "shared_sha256":e["candidate_artifact"]["sha256"]}
(ROOT/"INDEPENDENT_READBACK.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
cost={k:v for k,v in c.items() if k!="entries"}
cost["all_retained_prefix_entries"]=len(c["entries"])
cost["current_context_entries"]=[x for x in c["entries"] if x["context_id"]==e["context"]["id"]]
cost["attribution_warning"]="Unscoped prefix entries are not uniquely attributable to this event; never charge their aggregate as this event's exact cost."
(ROOT/"COST_SUMMARY.json").write_text(json.dumps(cost,indent=2,sort_keys=True)+"\n")
print(json.dumps(result,sort_keys=True))

