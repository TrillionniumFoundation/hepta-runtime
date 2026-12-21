"""Audit saved outputs and emit public aggregates; no model/calibrator execution."""
from pathlib import Path
import argparse,json,hashlib,csv,os,time,resource
from datetime import datetime,timezone
from zoneinfo import ZoneInfo
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def main():
 p=argparse.ArgumentParser();p.add_argument("--root",required=True);p.add_argument("--output",required=True);a=p.parse_args();root=Path(a.root);out=Path(a.output);out.mkdir(mode=0o700);start=time.monotonic();run=root/"run"
 manifest=json.loads((run/"MANIFEST.json").read_bytes())
 for x in manifest["files"]:
  b=(run/x["path"]).read_bytes();assert len(b)==x["bytes"] and sha(b)==x["sha256"]
 rb=(run/"RESULT.json").read_bytes();assert sha(rb)=="061cd63a9bd095a9ea36a7b7b78d6ad5d53d0264f82821413fd453ae14c775aa";r=json.loads(rb);owner=json.loads((run/"OWNER_RESULT.json").read_bytes());assert owner["status"]=="COMPLETE" and owner["exit_code"]==0 and owner["identity_recheck_error"] is None and owner["terminal_parse_error"] is None
 assert r["counts"]["saved_rows_completed"]==512 and r["counts"]["calibration_apply_completed"]==512 and r["counts"]["metric_calls_completed"]==2048 and all(r["counts"][k]==0 for k in ["model_forwards","encoder_forwards","fits","gradient_steps","explicit_RNG","parameter_writes"])
 arms=["latest_raw","latest_fixed_calibrated","frozen_train_prior","uniform"];cohorts={};rowids=set();pair_agreement={};vectors_unequal={};rows_checked=0
 for name,n in [("train32",32),("other480",480)]:
  x=r["cohorts"][name];pin=x["row_details"];raw=(run/pin["name"]).read_bytes();assert len(raw)==pin["bytes"] and sha(raw)==pin["sha256"];rows=json.loads(raw)["rows"];assert len(rows)==n
  for row in rows:
   assert row["row_id"] not in rowids;rowids.add(row["row_id"]);rows_checked+=1
   for arm in arms:
    v=row["models"][arm];assert v["hit"]==(v["prediction"]==row["target_class"])
  for arm in arms:
   vals=[row["models"][arm] for row in rows];s=x["model_summaries"][arm]
   assert sum(v["hit"] for v in vals)==s["hits"]
   assert sum(v["brier"] for v in vals)/n==s["mean_brier"]
   assert sum(v["nll_is_infinite"] for v in vals)==s["infinite_nll_rows"]==0
   assert sum(v["nll"] for v in vals)/n==s["mean_nll"]
   pred=[sum(v["prediction"]==k for v in vals) for k in range(7)];truth=[sum(row["target_class"]==k for row in rows) for k in range(7)]
   assert pred==s["prediction_counts"] and truth==s["target_counts"]
  pair_agreement[name]=sum(row["models"]["latest_fixed_calibrated"]["prediction"]==row["models"]["frozen_train_prior"]["prediction"] for row in rows)
  vectors_unequal[name]=sum(row["models"]["latest_fixed_calibrated"]["probabilities"]!=row["models"]["frozen_train_prior"]["probabilities"] for row in rows)
  cohorts[name]={k:v for k,v in x.items() if k!="row_details"}
 assert len(rowids)==rows_checked==512
 old=r["historical_candidate_training_measurement_quoted_without_recompute"];mapping={"raw_child":"latest_raw","calibrated_child":"latest_fixed_calibrated","train_prior":"frozen_train_prior","uniform":"uniform"}
 for k,v in old["models"].items():
  for field in ["hits","mean_brier","mean_nll"]:assert v[field]==r["cohorts"]["train32"]["model_summaries"][mapping[k]][field]
 public={"schema":"wsp.saved-price512-fixed-calibration-public.v1","status":r["status"],"result_sha256":sha(rb),"cohorts":cohorts,"counts":r["counts"],"calibration_profile_id":r["frozen_calibration_profile_id"],"fixed_model_weight":r["frozen_model_weight"],"calibrated_prior_argmax_agreements":pair_agreement,"calibrated_prior_probability_vectors_unequal":vectors_unequal,"train32_original_saved_measurements_exactly_reproduced":True,"parent480_predictions":None,"hypothesis_tests":None,"confidence_intervals":None,"label_exposure":"ALL_PREVIOUSLY_EXPOSED_HISTORICAL_ROWS","production_or_future_quality_admission":False,"uniform_tie_rule":"lowest index0; deterministic argmax accuracy is not random-guess expected accuracy","original_AST_extraction":r["original_function_extraction"]}
 (out/"AGGREGATE_RESULT.json").write_bytes(enc(public))
 accounting={"schema":"wsp.saved-description-accounting.v1","event_key":owner["event_key"],"owner_status":owner["status"],"owner_exit_code":owner["exit_code"],"combined_CPU_sample_seconds":owner["CPU_seconds_combined"],"CPU_sample_boundary":"self+waited child through post-worker check before final identity recheck and manifest/exit cleanup; not independently timed per arm","owner_wall_seconds":owner["wall_seconds"],"owner_wall_basis":"/proc process start ticks, with clock tick quantization","worker_CPU_seconds":r["CPU_seconds"],"worker_wall_seconds":r["wall_seconds"],"worker_peak_RSS_bytes":r["peak_rss_bytes"],"wait_children_peak_RSS_bytes":owner["worker_peak_rss_wait_bytes"],"polled_RSS_max_bytes":owner["worker_peak_rss_observed_bytes"],"polled_RSS_note":"0 is no useful high-water poll observation; it is not zero resident memory","full_output_bytes":sum(p.stat().st_size for p in run.iterdir() if p.is_file()),"output_files":len([p for p in run.iterdir() if p.is_file()]),"new_model_calls":0,"new_fits":0,"new_RNG":0,"new_weight_edits":0}
 (out/"ACCOUNTING_PUBLIC.json").write_bytes(enc(accounting))
 with (out/"COHORT_TABLE.csv").open("w",newline="") as f:
  w=csv.writer(f);w.writerow(["cohort","rows","fixed_output","hits","accuracy","mean_nll","mean_brier"])
  for name,n in [("train32",32),("other480",480)]:
   for arm in arms:
    v=cohorts[name]["model_summaries"][arm];w.writerow([name,n,arm,v["hits"],v["accuracy"],v["mean_nll"],v["mean_brier"]])
 audit={"schema":"wsp.saved-description-readonly-audit.v1","status":"ALL_SAVED_OUTPUT_IDENTITIES_AND_REDUCTIONS_PASS","original_result_sha256":sha(rb),"original_run_manifest_sha256":sha((run/"MANIFEST.json").read_bytes()),"verified_manifest_files":len(manifest["files"]),"verified_row_details":512,"original_calibrator_reexecutions":0,"new_metric_function_calls":0,"new_model_calls":0,"new_fits":0,"independent_operations":"SHA/readback, counts, sums and equality on saved per-row metric values only","train32_original_measurements_exact_match":True,"CPU_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,"wall_seconds":time.monotonic()-start}
 (out/"READONLY_AUDIT.json").write_bytes(enc(audit))
 print(json.dumps({"output":str(out),"rows":512,"calibrated_prior_argmax_agreement":pair_agreement,"calibrated_prior_probability_vectors_unequal":vectors_unequal,"original_result_sha256":sha(rb),"readonly_audit_sha256":sha((out/"READONLY_AUDIT.json").read_bytes()),"new_scoring_events":0},sort_keys=True))
if __name__=="__main__":main()

