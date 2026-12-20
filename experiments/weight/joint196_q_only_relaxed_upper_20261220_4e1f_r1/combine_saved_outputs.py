#!/usr/bin/env python3
"""Combine disjoint completed IID and OOD outputs; no new DP or model calls."""
from pathlib import Path
from fractions import Fraction as F
from decimal import Decimal
import hashlib,json,time
ROOT=Path(__file__).resolve().parent
IID=Path("/home/agent/wsp_q_only_relaxation_20261220_r2")
OOD=Path("/home/agent/wsp_q_only_relaxation_continuation_20261220_r3")
def require(b,m):
    if not b:raise ValueError(m)
def frac(d):
    return F(int(d["numerator_hex"],16),int(d["denominator_hex"],16))
def pack(v):
    if type(v) is F:return {"numerator_hex":hex(v.numerator),"denominator_hex":hex(v.denominator),"display_float":float(v)}
    if type(v) is dict:return {k:pack(x) for k,x in v.items()}
    if type(v) in (list,tuple):return [pack(x) for x in v]
    return v
def load(p):return json.loads(p.read_bytes())
def identity(p):
    b=p.read_bytes();return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def main():
    start=time.monotonic();cpu=time.process_time()
    first=load(IID/"SUPERVISOR_RESULT.json");second=load(OOD/"SUPERVISOR_RESULT.json")
    failure=load(IID/"run/FAILURE.json");completed=load(OOD/"run/RESULT.json")
    require(first["status"]=="INCOMPLETE" and first["identity_recheck_error"] is None,"retain first failure")
    require(second["status"]=="COMPLETE" and second["identity_recheck_error"] is None,"second complete identity")
    require(failure["world"]==8 and failure["counts"]["worlds_completed"]==8,"complete IID prefix only")
    require(completed["continuation"]["previously_completed_DP_repeated"]==0,"no repeated DP")
    reports=[];input_pins={}
    for wi in range(16):
        event=IID if wi<8 else OOD
        file=event/"run"/("WORLD_"+format(wi,"02d")+"_COMPLETE.json")
        row=load(file)
        require(row["world"]==wi and row["split"]==("iid" if wi<8 else "ood"),"unique world/domain")
        reports.append(row);input_pins[str(file)]=identity(file)
    keys=("worlds_completed","states_total","cached_action_mask_rows","baseline_residual_rows",
          "r3_upper_bound_rows","optimal_dp_passes","optimal_state_updates","original_Actor_calls",
          "RNG_calls","new_worlds","new_parameters","optimizer_calls","gradient_steps")
    counts={k:failure["counts"][k]+completed["counts"][k] for k in keys}
    require(counts["worlds_completed"]==16 and counts["states_total"]==6197 and
            counts["optimal_dp_passes"]==32 and counts["optimal_state_updates"]==12394,"full disjoint coverage")
    agg={}
    for split in ("iid","ood"):
        for law in ("learned","independent"):
            rows=[w["laws"][law] for w in reports if w["split"]==split]
            require(len(rows)==8,"eight worlds")
            gaps=[frac(r["root_parent_minus_upper"]) for r in rows]
            agg[split+"/"+law]={
              "worlds":8,"unavoidable_loss_states":sum(r["unavoidable_loss_states"] for r in rows),
              "root_unavoidable_loss_worlds":sum(g>0 for g in gaps),
              "root_equal_bound_worlds":sum(g==0 for g in gaps),
              "root_upper_above_parent_worlds":sum(g<0 for g in gaps),
              "max_state_unavoidable_loss":max(frac(r["max_unavoidable_loss"]) for r in rows),
              "root_mean_parent":sum((frac(r["root_parent"]) for r in rows),F(0))/8,
              "root_mean_R3":sum((frac(r["root_r3"]) for r in rows),F(0))/8,
              "root_mean_relaxed_upper":sum((frac(r["root_relaxed_upper"]) for r in rows),F(0))/8}
    outer1=load(IID/"OUTER_RESULT.json");outer2=load(OOD/"OUTER_RESULT.json")
    result={"status":"COMPLETE_DISJOINT_COVERAGE_WITH_PRESERVED_R2_FAILURE","posthoc":True,
      "prior_event_status":"INCOMPLETE","continuation_status":"COMPLETE",
      "counts":counts,"aggregate":agg,"worlds":reports,"source_output_pins":input_pins,
      "original_DP_repeated":0,"new_DP_in_this_combine":0,
      "cost":{"first_outer_wall_seconds":outer1["outer_wall_seconds"],
              "continuation_outer_wall_seconds":outer2["outer_wall_seconds"],
              "sum_two_distinct_outer_wall_seconds_decimal":str(Decimal(str(outer1["outer_wall_seconds"]))+Decimal(str(outer2["outer_wall_seconds"]))),
              "nested_costs_not_double_counted":True,
              "this_read_only_combine_wall_seconds":time.monotonic()-start,
              "this_read_only_combine_cpu_seconds":time.process_time()-cpu},
      "scope":"For every fixed-R3-upstream/Belief finite Q-only policy, each state value is below this law-specific relaxed optimum. A negative state gap rules out pointwise parent protection there, not recovery of the cross-world mean.",
      "not_claimed":["one shared Q147 point realizing the upper values","one policy simultaneously optimal for both laws","fresh data","new quality-admitted model"]}
    p=ROOT/"COMBINED_RESULT.json"
    with p.open("xb") as f:f.write(json.dumps(pack(result),sort_keys=True,indent=2,allow_nan=False).encode()+b"\n")
    print(json.dumps({"identity":identity(p),"counts":counts,"aggregate":pack(agg),"cost":result["cost"]},sort_keys=True))
if __name__=="__main__":main()

