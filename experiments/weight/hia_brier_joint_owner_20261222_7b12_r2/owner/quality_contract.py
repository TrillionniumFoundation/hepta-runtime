"""Consume the original sealed science archive; no model/optimizer invocation."""
import gzip,hashlib,json
from fractions import Fraction as F
from pathlib import Path

ARCHIVE_SHA="51f3014984d88263382854e8b4fa8b84f1e1d3186e8bc42bb2bf6c14f1d93fac"
PARENT_SHA="f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"
LP_SHA="6381abc8a800a586ef840e138f64be6a5599a75cec3c9896ac9a437c08998402"
PROTOCOL_SHA="f91d69794557cf03fefc9e21ecf1289c5221ca29ed18e612e687a97ca57d74b8"
LAYOUT_SHA="d2d18301e1c527c9b9537855165b5e1d4e329529022ffb19882540be1313f51e"
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def metrics(atoms):
 assert atoms and all(m>=0 for _,m in atoms)
 assert sum((m for _,m in atoms),F(0))==1
 mean=sum((x*m for x,m in atoms),F(0));left=F(1,20);tail=F(0)
 for x,m in sorted(atoms):
  take=min(left,m);tail-=x*take;left-=take
  if left==0:break
 assert left==0
 return mean,tail/F(1,20)
def quality_report(root,manifest_path,interval_result):
 root,manifest_path,interval_result=map(Path,(root,manifest_path,interval_result))
 raw=manifest_path.read_bytes();assert pin(raw)["sha256"]==ARCHIVE_SHA
 manifest=json.loads(raw);index={r["name"]:{k:r[k] for k in ("bytes","sha256")} for r in manifest["files"]};assert len(index)==3735
 bound={}
 def read(name):
  raw=(root/name).read_bytes();assert pin(raw)==index[name],name;bound[name]=pin(raw)
  return raw
 def document(name):return json.loads(read(name))
 protocol=document("FROZEN_PROTOCOL.json");assert bound["FROZEN_PROTOCOL.json"]["sha256"]==PROTOCOL_SHA
 assert protocol["source_files"]["experiment_base.py"]=={"bytes":9491,"sha256":LAYOUT_SHA}
 frozen=document("CANDIDATES_FROZEN_BEFORE_CONFIRMATION.json");assert frozen["confirmation_data_generated"] is False
 seal=document("ALL_ACTIONS_SEALED_BEFORE_EVALUATION.json");assert seal["eval_law_access_for_candidate_creation"] is False and seal["law_graphs_computed"]==0
 parent,child=read("candidates/parent.f64le"),read("candidates/lp49.f64le")
 assert pin(parent)==frozen["bodies"]["parent"] and pin(child)==frozen["bodies"]["lp49"]
 assert pin(parent)["sha256"]==PARENT_SHA and pin(child)["sha256"]==LP_SHA
 fit=document("development/fit.json");assert fit["arms"]["lp49"]["body"]==pin(child)
 worlds=document("confirmation/worlds.json");assert len(worlds)==128 and len({w["world_id"] for w in worlds})==128
 interval_raw=interval_result.read_bytes();interval=json.loads(interval_raw)
 interval_protocol_raw=(interval_result.parent/"PROTOCOL.json").read_bytes();interval_protocol=json.loads(interval_protocol_raw)
 actual=read("actual_hia_rows.json");assert interval_protocol["actual_cases"]==pin(actual)
 actual_result=[x for x in interval["cases"] if x["name"]=="actual_saved_rows"];assert len(actual_result)==1
 assert interval["passed"] and actual_result[0]["exact_proof_passes"]==actual_result[0]["f64_host_matches"]==32
 pmfs={law:{arm:[] for arm in ("parent","lp49")} for law in ("independent","learned")}
 regressions={law:{"mean":0,"cvar95":0,"brier":0} for law in pmfs}
 for i,w in enumerate(worlds):
  record=json.loads(gzip.decompress(read(f"confirmation/{i}/world_result.json.gz")))
  assert record["world_id"]==w["world_id"] and record["world_index"]==i and record["split"]==w["split"]
  for law in pmfs:
   results={}
   for arm in ("parent","lp49"):
    r=record["laws"][law]["arms"][arm];assert r["valid"] is True
    atoms=[(F(a["payoff"]),F(a["mass"])) for a in r["payoff"]];mean,cvar=metrics(atoms)
    assert mean==F(r["mean"]) and cvar==F(r["cvar95"])
    results[arm]=(mean,cvar,F(r["brier"]));pmfs[law][arm].append((w["split"],atoms))
   p,c=results["parent"],results["lp49"]
   regressions[law]["mean"]+=c[0]<p[0];regressions[law]["cvar95"]+=c[1]>p[1];regressions[law]["brier"]+=c[2]>p[2]
 pooled=[]
 for law in pmfs:
  for group in ("all","iid","ood"):
   values={}
   for arm in ("parent","lp49"):
    selected=[atoms for split,atoms in pmfs[law][arm] if group=="all" or split==group]
    assert selected
    values[arm]=metrics([(x,m/len(selected)) for atoms in selected for x,m in atoms])
   mp,cp=values["parent"];mc,cc=values["lp49"]
   pooled.append({"law":law,"domain":group,"parent_mean":str(mp),"candidate_mean":str(mc),"mean_gain":str(mc-mp),"mean_nonregression":mc>=mp,"parent_cvar95":str(cp),"candidate_cvar95":str(cc),"cvar95_change":str(cc-cp),"cvar95_nonregression":cc<=cp})
 producer=fit["arms"]["lp49"]["actual_producer_validation"]
 producer={k:producer[k] for k in ("passed","failures","full_original_Actor_forwards","cpu_seconds","wall_seconds") if k in producer}
 measured=[]
 if producer["passed"] is not True:measured.append("actual_development_producer_contract_failed")
 for law,r in regressions.items():
  for metric,n in r.items():
   if n:measured.append(law+"_"+metric+"_world_regressions")
 policy=["frozen_research_has_no_automatic_promotion","production_global_NDU_not_qualified","physical_compute_cost_unpriced"]
 report={"candidate_sha256":LP_SHA,"parent_sha256":PARENT_SHA,"evaluation_complete":True,"accepted":False,
  "actual_producer_validation":producer,"per_world_regressions":regressions,"pooled_components":pooled,
  "measured_failures":measured,"policy_reasons":policy,"policy_rejection_is_not_component_deterioration":True,
  "scope":"finite original 128-world confirmation mixture; original saved PMFs rechecked, no new model evaluation",
  "new_model_evaluation":False,"interval_proof_is_not_candidate_quality":True,"pmf_pairs_rechecked":256}
 bindings={"archive_manifest":pin(raw),"science_files":bound,"interval_result":pin(interval_raw),"interval_protocol":pin(interval_protocol_raw)}
 return report,bindings
