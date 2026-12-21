# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independently inspect saved HCSN protocol/results/weights; no study imports."""
import argparse,hashlib,json,time
from pathlib import Path

def sha(raw):return hashlib.sha256(raw).hexdigest()
def main(source,output):
 root=Path(source);begin=time.process_time();read_files={}
 def raw(name):
  value=(root/name).read_bytes();read_files[name]={"bytes":len(value),"sha256":sha(value)}
  return value
 def read(name):return json.loads(raw(name))
 study=raw("study.py");protocol=read("PROTOCOL.json");freeze=read("FREEZE.json")
 parity=read("PARITY.json");fit=read("FIT_DEV.json");test=read("TEST_RESULT.json")
 attempt=read("TEST_ATTEMPT.json")
 assert protocol["runner_sha256"]==sha(study)==freeze["runner_sha256"]
 assert freeze["protocol_sha256"]==read_files["PROTOCOL.json"]["sha256"]
 assert freeze["parity_sha256"]==read_files["PARITY.json"]["sha256"]
 assert freeze["fit_report_sha256"]==read_files["FIT_DEV.json"]["sha256"]
 assert attempt["freeze_sha256"]==read_files["FREEZE.json"]["sha256"]
 assert len(freeze["candidates"])==14
 originals={name:raw(name+".hcsnq") for name in protocol["models"]}
 for name,value in originals.items():
  assert len(value)==1526 and value[:8]==b"HCSNQ001"
  assert sha(value)==protocol["pins"][name+".hcsnq"]
 candidates=[]
 for entry in freeze["candidates"]:
  value=raw(entry["filename"]);parent=originals[entry["model"]]
  assert sha(value)==entry["sha256"] and len(value)==len(parent)==1526
  assert value[:198]==parent[:198] and value[198:806]==parent[198:806]
  arm=entry["arm"]
  if arm=="zero_edit":assert value==parent
  if arm.endswith("no_bias"):assert value[1446:1526]==parent[1446:1526]
  if arm.endswith("bias_only"):assert value[806:1446]==parent[806:1446]
  changed=sum(value[i:i+8]!=parent[i:i+8] for i in range(806,1526,8))
  candidates.append({"model":entry["model"],"arm":arm,"sha256":sha(value),
   "body76_exact_equal":True,"header_exact_equal":True,"changed_head_words":changed})
 diagnostics={}
 for model,summary in fit.items():
  diagnostics[model]={}
  for mask,selection in summary["selection"].items():
   grid=[g for g in summary["grid"] if g["mask"]==mask]
   assert len(grid)==len(protocol["lambdas"])==5
   assert [g["lambda"] for g in grid]==protocol["lambdas"]
   picked=min(enumerate(grid),key=lambda pair:(pair[1]["ridge"]["development"]["logit_mse"],pair[0]))[1]
   assert picked["lambda"]==selection["lambda"] and selection["shared_for_both_solvers"] is True
   assert all(k in picked for k in ["ridge","adam"])
   diagnostics[model][mask]={"lambda":selection["lambda"],"hessian_condition":picked["common"]["hessian_condition"],
    "ridge_gradient_l2":picked["ridge"]["gradient_l2"],"adam_gradient_l2":picked["adam"]["gradient_l2"],
    "ridge_objective":picked["ridge"]["objective"],"adam_objective":picked["adam"]["objective"],
    "adam_objective_gap":selection["adam_objective_gap"],
    "ridge_solver_seconds":picked["ridge"]["solver_seconds"],"adam_solver_seconds":picked["adam"]["solver_seconds"]}
  scores=test["models"][model]["scores"]
  assert set(scores)=={e["arm"] for e in freeze["candidates"] if e["model"]==model}
  for arm,score in scores.items():
   assert score["rows"]==3498 and abs(score["accuracy"]-score["correct"]/3498)<1e-15
  for mask,pair in test["models"][model]["paired"].items():
   assert sum(pair.values())==3498
   assert pair["ridge_only_correct"]+pair["both_correct"]==scores["ridge_"+mask]["correct"]
   assert pair["adam_only_correct"]+pair["both_correct"]==scores["adam_"+mask]["correct"]
 assert freeze["official_test_opened"] is False and test["fresh_blind_claim"] is False
 assert test["history"]=="UNKNOWN_PRIOR_EXPOSURE_NOT_EXCLUDED"
 result={"schema":"hepta.hcsn.independent-saved-artifact-review.v1","success":True,
  "source_files":read_files,"protocol_and_freeze_links_verified":True,
  "fourteen_candidate_bytes_verified":candidates,"selected_lambda_diagnostics":diagnostics,
  "all_nobias_offsets_preserved":True,"all_bias_only_readout80_preserved":True,
  "metric_and_paired_count_consistency":True,"first76_body_words_unchanged":True,
  "model_or_numpy_or_training_or_test_evaluation_calls":0,
  "checkpoint_historical_test_exposure_remains_unknown":True,"CPU_seconds":time.process_time()-begin,
  "reader_source_sha256":sha(Path(__file__).read_bytes())}
 with Path(output).open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
 print(json.dumps({k:v for k,v in result.items() if k not in {"source_files","fourteen_candidate_bytes_verified"}},sort_keys=True))
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--source",required=True);p.add_argument("--output",required=True)
 a=p.parse_args();main(a.source,a.output)
