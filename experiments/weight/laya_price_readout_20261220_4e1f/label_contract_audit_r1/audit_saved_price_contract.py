#!/usr/bin/env python3
"""Read-only audit of saved PRICE labels, codec receipts, and fixed calibration.
Uses only Python standard-library parsing/identity/arithmetic. It never imports
an experiment module, tokenizer, NumPy, Torch, or any model; never makes labels.
"""
from __future__ import annotations
import argparse, ast, collections, datetime, hashlib, json, math, struct, time
from bisect import bisect_right
from decimal import Decimal
from pathlib import Path

PINS = {
 "dataset": "3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9",
 "rows": "a1197214d52300f1c5df27e39dacc10d09eb45a587e08246df35af2415d96892",
 "candidate": "4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9",
}
CAPTURE_MANIFEST = "275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180"
EDGES = [-10., -3., -1., 1., 3., 10.]
TEXTS = [
 "return below -10 basis points",
 "return at least -10 and below -3 basis points",
 "return at least -3 and below -1 basis points",
 "return at least -1 and below 1 basis point",
 "return at least 1 and below 3 basis points",
 "return at least 3 and below 10 basis points",
 "return at least 10 basis points",
]
FIELDS = ("instrument","anchor_ms","reference_mid","horizon_sec","columns","quotes","quantity")
def canonical(v):
 return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def digest(v): return sha(canonical(v))
def load_json(p, expected=None, consumed=None):
 p=Path(p); b=p.read_bytes()
 if expected is not None and sha(b)!=expected: raise ValueError("FILE_IDENTITY:"+str(p))
 if consumed is not None: consumed[str(p)]={"bytes":len(b),"sha256":sha(b)}
 return json.loads(b)
def questions(h):
 return {"t":"choice","ins":f"Which interval contains the underlying mid-price return {h} seconds after the anchor? One basis point is a fractional return of 0.0001. Predict the price outcome, not a trading action.",
         "crit":{str(i):v for i,v in enumerate(TEXTS)}}
def argmax(v): return max(range(len(v)),key=lambda i:v[i])
def counts(v): return [v.count(i) for i in range(7)]
def utc(ms):
 return datetime.datetime.fromtimestamp(ms/1000,datetime.timezone.utc).isoformat()
def ny(ms):
 from zoneinfo import ZoneInfo
 return datetime.datetime.fromtimestamp(ms/1000,ZoneInfo("America/New_York")).isoformat()
def span(v):
 return None if not v else {"min":min(v),"max":max(v)}
def check_source(root, consumed):
 root=Path(root)
 m=load_json(root/"SOURCE_MANIFEST.private.json",consumed=consumed)
 for f in m["files"]:
  p=root/f["path"]; b=p.read_bytes()
  if len(b)!=f["bytes"] or sha(b)!=f["sha256"]: raise ValueError("SOURCE_IDENTITY:"+str(p))
  consumed[str(p)]={"bytes":len(b),"sha256":sha(b)}
 trees={}
 for name in ["dataset.py","data.py"]:
  p=root/"sources/deployed"/name; t=ast.parse(p.read_text())
  values={}
  for n in t.body:
   if isinstance(n,ast.Assign):
    for target in n.targets:
     if isinstance(target,ast.Name) and target.id in ["HORIZONS","BIN_EDGES_BPS","BIN_TEXT","CAUSAL_STATE_FIELDS","TTL_MS","MAX_GAP_MS"]:
      values[target.id]=ast.literal_eval(n.value)
  trees[name]=values
 if list(trees["dataset.py"]["BIN_EDGES_BPS"])!=EDGES or list(trees["dataset.py"]["BIN_TEXT"])!=TEXTS:
  raise ValueError("BIN_SOURCE_CHANGED")
 if tuple(trees["dataset.py"]["CAUSAL_STATE_FIELDS"])!=FIELDS:raise ValueError("STATE_SOURCE_CHANGED")
 if trees["dataset.py"]["HORIZONS"]!=(300,900) or trees["data.py"]["HORIZONS"]!=(300,900):raise ValueError("HORIZON_SOURCE_CHANGED")
 if trees["data.py"]["TTL_MS"]!=5000 or trees["data.py"]["MAX_GAP_MS"]!=30000:raise ValueError("TIME_SOURCE_CHANGED")
 return {"files":len(m["files"]),"bytes":sum(f["bytes"] for f in m["files"]),"literal_constants":trees}
def run(a):
 cpu=time.process_time(); wall=time.monotonic(); consumed={}; failures=[]
 def check(ok,kind,**detail):
  if not ok: failures.append({"kind":kind,**detail})
 src=check_source(a.sources,consumed)
 dataset=load_json(a.dataset,PINS["dataset"],consumed)
 derived=load_json(a.rows,PINS["rows"],consumed)
 candidate=load_json(a.candidate,PINS["candidate"],consumed)
 rows=derived["rows"]; samples=dataset["samples"]; cutoff=candidate["window"]["training_end_ms"]
 check(dataset["schema"]=="heptatrader.neuron-dataset.v1" and dataset["source_kind"]=="REAL_PAPER_RUNTIME","DATASET_SCHEMA")
 check(dataset["frozen_at_ms"]==cutoff,"DATASET_CUTOFF")
 check(derived["dataset_sha256"]==PINS["dataset"] and candidate["dataset_file_sha256"]==PINS["dataset"],"DATASET_REFERENCES")
 check(len(samples)==512 and len(rows)==512,"ROW_COUNT")
 by_sample={s["sample_id"]:s for s in samples}
 check(len(by_sample)==len(samples),"DUPLICATE_SAMPLE")
 by_receipt={}; quote_conflicts=[]
 for s in samples:
  for q in s["input_snapshot"]["quotes"]:
   key=q["receipt"]
   if key in by_receipt and by_receipt[key]!=q:quote_conflicts.append(key)
   else:by_receipt[key]=q
 check(not quote_conflicts,"QUOTE_RECEIPT_CONFLICT",count=len(quote_conflicts))
 record_rows=[]; by_row={}; all_labels=[]; boundary=[]; delays=[]; availability=[]; known_delays=[]; gaps=[]; n_endpoint=0; endpoint_errors=[]; bps_round_diffs=[]
 for r in rows:
  sid=r["sample_id"]; s=by_sample[sid]; h=r["horizon_sec"]; o=s["outcome_receipts"][0]; state=r["state"]; key=digest([sid,h,r["outcome_receipt_digest"]])
  check(key not in by_row,"DUPLICATE_ROW",row_id=key);by_row[key]=r
  check(h==300 and state["horizon_sec"]==300,"PRIMARY_HORIZON",row_id=key)
  check(r["anchor_ms"]==state["anchor_ms"]==s["anchor_ms"],"ANCHOR_JOIN",row_id=key)
  check(s["scope"]==dataset["scope"]==s["input_snapshot"]["scope"],"SCOPE",row_id=key)
  check(digest(s["input_snapshot"])==sid,"SAMPLE_IDENTITY",row_id=key)
  check(s["label_reasons"][0]=="OBSERVED" and not s["input_gap"] and isinstance(o,dict),"OBSERVED_LABEL",row_id=key)
  check(o["horizon_sec"]==h,"RECEIPT_HORIZON",row_id=key)
  check(r["outcome_receipt_digest"]==digest(o),"OUTCOME_DIGEST",row_id=key)
  check(float(s["targets"][0])==float(o["target_scaled"]),"TARGET_RECEIPT_VALUE",row_id=key)
  check(abs(float(s["targets"][0]))<=8,"TARGET_RANGE",row_id=key)
  due=s["anchor_ms"]+h*1000
  check(due<=o["observed_at_ms"]<=due+5000,"OUTCOME_TIME",row_id=key)
  check(o["observed_at_ms"]<=o["available_at_ms"]<=cutoff,"OUTCOME_AVAILABLE",row_id=key)
  check(s["anchor_ms"]<=s["known_at_ms"]<=min(cutoff,s["anchor_ms"]+60000),"INPUT_AVAILABLE",row_id=key)
  q=s["input_snapshot"]["quotes"];anchor=s["anchor_ms"]
  check(6<=len(q)<=24 and q[-1]["t"]==anchor,"HISTORY_SIZE_ANCHOR",row_id=key)
  check(all(x["t"]<=anchor and x.get("known_at_ms",x["t"])<=s["known_at_ms"] for x in q),"CAUSAL_HISTORY",row_id=key)
  qg=[b["t"]-aa["t"] for aa,b in zip(q,q[1:])];gaps.extend(qg)
  check(all(0<x<=30000 for x in qg),"HISTORY_GAPS",row_id=key)
  mid=(Decimal(str(q[-1]["bid"]))+Decimal(str(q[-1]["ask"])))/2
  expected={"instrument":dataset["instrument"],"anchor_ms":anchor,"reference_mid":str(mid),"horizon_sec":h,
            "columns":["offset_ms","bid","ask"],"quotes":[[x["t"]-anchor,str(x["bid"]),str(x["ask"])] for x in q],
            "quantity":"underlying MID return; not execution profit"}
  check(abs(float(mid)-float(s["reference_mid"]))<=1e-12,"ANCHOR_MID",row_id=key)
  check(set(state)==set(FIELDS) and state==expected,"CAUSAL_STATE_RENDERING",row_id=key)
  check(r["question"]==questions(h) and list(r["question"]["crit"])==[str(i) for i in range(7)],"QUESTION_AND_ORDER",row_id=key)
  value=float(o["target_scaled"])*100
  label=bisect_right(EDGES,value);all_labels.append(label)
  check(label==r["target_class"],"BIN_LABEL",row_id=key)
  check(r["teacher_probs"] is None,"NO_TEACHER_THIS_POPULATION",row_id=key)
  boundary.append(min(abs(value-e) for e in EDGES))
  delays.append(o["observed_at_ms"]-due);availability.append(o["available_at_ms"]-o["observed_at_ms"]);known_delays.append(s["known_at_ms"]-anchor)
  endpoint=by_receipt.get(o["source_receipt"]); outcome_check=None
  if endpoint is not None:
   n_endpoint+=1
   v=(float(endpoint["mid"])/float(s["reference_mid"])-1)*10000
   scaled=10000*(float(endpoint["mid"])/float(s["reference_mid"])-1)/100
   okay=(endpoint["t"]==o["observed_at_ms"] and endpoint["known_at_ms"]==o["available_at_ms"] and scaled==o["target_scaled"] and bisect_right(EDGES,v)==label)
   outcome_check={"quote_receipt_recovered":True,"exact_original_scaled_formula_match":scaled==o["target_scaled"],
     "direct_bps_label":bisect_right(EDGES,v),"stored_bps_label":label,"bps_double_round_difference":value-v,"all_checks":okay}
   bps_round_diffs.append(abs(value-v))
   if not okay:endpoint_errors.append(key)
   check(okay,"INDEPENDENT_SAVED_QUOTE_RETURN",row_id=key)
  record_rows.append({"row_id":key,"sample_id":sid,"anchor_ms":anchor,"horizon_sec":h,"input_id":digest(state),
      "target_class":label,"target_scaled":o["target_scaled"],"return_bps":value,
      "outcome_observed_at_ms":o["observed_at_ms"],"outcome_available_at_ms":o["available_at_ms"],
      "distance_to_nearest_edge_bps":boundary[-1],"saved_endpoint_quote":outcome_check})
 wanted=candidate["row_accounting"]["applied_row_ids"]
 check(len(wanted)==32 and len(set(wanted))==32 and set(wanted)<=set(by_row),"TRAINING32_MEMBERSHIP")
 check(candidate["training_episode"]["training_row_ids_digest"]==digest(sorted(wanted)),"TRAINING32_DIGEST")
 final={x["training_row_id"]:x for x in candidate["final_price_raw_forward_receipts"]}
 parent={x["training_row_id"]:x for x in candidate["parent_price_forward_receipts"]}
 check(set(final)==set(parent)==set(wanted),"FORWARD_RECEIPT_POPULATION")
 actual_by_row={x["row_id"]:x for x in record_rows}
 selected=[]
 for key in wanted:
  r=by_row[key];x=actual_by_row[key];f=final[key];p=parent[key]
  check(f["target_class"]==r["target_class"] and f["anchor_ms"]==r["anchor_ms"] and f["outcome_available_at_ms"]==x["outcome_available_at_ms"],"FINAL_RECEIPT_LABEL",row_id=key)
  check(f["price_input_id"]==p["price_input_id"]==digest(r["state"]),"PARENT_CHILD_INPUT_ID",row_id=key)
  check(f["price_input_profile"]==p["price_input_profile"]==candidate["price_input_profile"]=="LEGACY_RAW_CAUSAL_QUOTES_V1","RAW_PROFILE",row_id=key)
  selected.append(x)
 check(counts([r["target_class"] for r in selected])==candidate["price_calibration"]["real_target_class_counts"],"CALIBRATION_COUNTS")
 cap=Path(a.capture)
 cm=load_json(cap/"MANIFEST.json",CAPTURE_MANIFEST,consumed);index={x["name"]:x for x in cm["records"]}
 def capfile(name):
  if name not in index:raise ValueError("CAPTURE_RECORD_NOT_LISTED:"+name)
  b=(cap/name).read_bytes();rec=index[name]
  if len(b)!=rec["bytes"] or sha(b)!=rec["sha256"]:raise ValueError("CAPTURE_IDENTITY:"+name)
  consumed[str(cap/name)]={"bytes":len(b),"sha256":sha(b)}
  return b
 def tensor(j,name):
  q=j["tensors"][name];b=capfile(q["name"])
  if len(b)!=q["bytes"] or sha(b)!=q["sha256"]:raise ValueError("CAPTURE_RECEIPT_TENSOR:"+name)
  return b
 marker_profiles=collections.Counter();head_hashes=collections.Counter();token_lengths=[];raw_predictions=[];capture_labels=[];head_last=None
 for i in range(72):
  j=json.loads(capfile(f"{i:03}_receipt.json"))
  mp=struct.unpack("<7q",tensor(j,"input_marker_pos"));mask=tensor(j,"input_marker_mask")
  qt=struct.unpack("<q",tensor(j,"input_qtype"))[0]; ib=tensor(j,"input_input_ids");ids=struct.unpack("<"+"q"*(len(ib)//8),ib)
  at=tensor(j,"input_attention_mask");am=struct.unpack("<"+"q"*(len(at)//8),at)
  check(list(mask)==[1]*7 and qt==0,"CAPTURE_MASK_TYPE",index=i)
  check(tuple(sorted(set(mp)))==mp and len(mp)==7 and mp[-1]<len(ids),"CAPTURE_MARKER_ORDER",index=i)
  check(len(am)==len(ids) and set(am)=={1},"CAPTURE_ATTENTION_MASK",index=i)
  marker_profiles[mp]+=1;token_lengths.append(len(ids))
  # Boundary token is read from the original stored sequence, not retokenized.
  separator_id=ids[mp[0]-1];head_end=ids.index(separator_id,mp[-1]+1)+1
  head_hashes[sha(ib[:head_end*8])]+=1;head_last=head_end
  check(len({tuple(ids[left:right]) for left,right in zip(mp,list(mp[1:])+[head_end-1])})==7,"CAPTURE_DISTINCT_OPTION_SPANS",index=i)
  check(len({ids[x] for x in mp})==1,"CAPTURE_MARKER_TOKEN",index=i)
  if i<32:
   key=j["row_id"];check(j["kind"]=="PRICE" and key==wanted[i],"CAPTURE_TRAIN32_ORDER",index=i)
   check(j["input_id"]==actual_by_row[key]["input_id"] and j["target_class"]==actual_by_row[key]["target_class"],"CAPTURE_LABEL_JOIN",index=i)
   logits=struct.unpack("<7f",tensor(j,"price_logits"));raw_predictions.append(argmax(logits));capture_labels.append(j["target_class"])
 check(len(marker_profiles)==1 and len(head_hashes)==1,"FIXED_CAPTURE_QUESTION_PREFIX")
 old_parent_preds=[argmax(parent[k]["raw_probs"]) for k in wanted]
 old_child_preds=[argmax(final[k]["raw_probs"]) for k in wanted]
 check(old_child_preds==raw_predictions==old_parent_preds,"SAVED_RAW_CLASS_VECTOR_UNCHANGED")
 cp=candidate["price_calibration"];cal_predictions=[]
 for k in wanted:
  raw=final[k]["raw_probs"];total=sum(raw);raw=[v/total for v in raw]
  values=[p-cp["model_weight"]*m+cp["model_weight"]*v for p,m,v in zip(cp["train_prior_probs"],cp["mean_training_raw_probs"],raw)]
  check(all(v>=0 and math.isfinite(v) for v in values),"FROZEN_CALIBRATION_SIMPLEX",row_id=k)
  cal_predictions.append(argmax(values))
 cal_hits=sum(a==b for a,b in zip(cal_predictions,capture_labels))
 check(cal_hits==candidate["price_calibration_training_measurement"]["models"]["calibrated_child"]["hits"],"CALIBRATED_SAVED_HITS")
 scope={
 "audit_kind":"Saved data/source/codec consistency only; no new learned model result",
 "all512_exposure":"Previously exposed historical training-pool data; not a holdout or future market evaluation",
 "source_prefixes_not_reread":True,"underlying_future_quote_coverage":n_endpoint,
 "missing_endpoint_raw_quote_count":len(rows)-n_endpoint,
 "endpoint_limit":"Only quote receipts already present in this immutable dataset's historical input snapshots are independently recomputed; no missing endpoint is inferred from its own label.",
 "full_tokenizer_vocabulary_redecoded":False,
 "tokenizer_limit":"Original complete input IDs and marker layout compared; original pinned source establishes semantic order. No new tokenizer constructor or re-encoding.",
 "production_or_active_service_identity_claimed":False,
 "new_framework_imports":0,"new_model_or_encoder_forwards":0,"new_fits_or_optimizer_steps":0,"new_rng_calls":0}
 result={
 "schema":"wsp.price.label_contract.readonly_audit.v1","status":"PASS_WITH_STATED_SOURCE_COVERAGE" if not failures else "SEMANTIC_MISMATCH",
 "completed_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"pins":PINS,
 "source_verification":src,"scope":scope,"failures":failures,
 "data":{"samples":len(samples),"primary_rows":len(rows),"derived_exclusions":derived.get("excluded_by_original_function"),"teacher_rows":sum(r["teacher_probs"] is not None for r in rows),
 "labels512":counts(all_labels),"training32_labels":counts(capture_labels),"unselected480_labels":counts([x["target_class"] for x in record_rows if x["row_id"] not in set(wanted)]),
 "anchor_range_utc":[utc(min(r["anchor_ms"] for r in rows)),utc(max(r["anchor_ms"] for r in rows))],
 "anchor_range_new_york":[ny(min(r["anchor_ms"] for r in rows)),ny(max(r["anchor_ms"] for r in rows))],
 "training_cutoff_utc":utc(cutoff),"training_cutoff_new_york":ny(cutoff),
 "outcome_lag_after_due_ms":span(delays),"outcome_availability_lag_ms":span(availability),"input_known_lag_after_anchor_ms":span(known_delays),"selected_history_gaps_ms":span(gaps),
 "minimum_distance_to_bin_edge_bps":min(boundary),"labels_exactly_on_edge":sum(x==0 for x in boundary),
 "saved_raw_endpoint_quote_recomputation":{"matched_rows":n_endpoint,"mismatches":len(endpoint_errors),"maximum_stored_vs_direct_bps_round_difference":max(bps_round_diffs,default=None)}},
 "codec":{"classes":7,"index_order":list(range(7)),"bin_edges_bps":EDGES,"bin_convention":"[-inf,-10),[-10,-3),[-3,-1),[-1,1),[1,3),[3,10),[10,inf)",
 "all72_marker_positions":[{"positions":list(k),"rows":v} for k,v in marker_profiles.items()],
 "question_prefix_hashes":[{"sha256":k,"rows":v} for k,v in head_hashes.items()],"head_prefix_token_count":head_last,
 "input_length_range":span(token_lengths),"qtype":0,"all7_markers_active":True,
 "shared_scorer":"One shared 1x768 scorer.3 row applies to seven marker features; no seven independent class rows."},
 "training32_saved_outputs":{"raw_parent_predictions":counts(old_parent_preds),"raw_final_child_predictions":counts(old_child_preds),"raw_old_capture_predictions":counts(raw_predictions),
 "raw_correct":sum(a==b for a,b in zip(raw_predictions,capture_labels)),"frozen_calibrated_predictions":counts(cal_predictions),"frozen_calibrated_correct":cal_hits,
 "fixed_calibration_weight":cp["model_weight"],"calibration_reestimated":False,
 "calibration_scope":"Read-only reapplication of already stored fixed coefficients for class-index consistency, not a new fitted experiment; all original train-only limits retained.",
 "original_calibrated_measurement":candidate["price_calibration_training_measurement"]},
 "scientific_execution_counts":{"model_forwards":0,"tokenizer_calls":0,"framework_imports":0,"new_training_or_calibration_fits":0,"weight_edits":0,"rng_calls":0},
 }
 out=Path(a.output);out.mkdir(parents=True,exist_ok=False)
 for name,obj in [("AUDIT_SUMMARY.json",result),("ROWS.private.json",{"schema":"wsp.price.label_contract.row_audit.v1","rows":record_rows}),("INPUT_MANIFEST.private.json",{"files":[{"path":k,**v} for k,v in sorted(consumed.items())]})]:
  (out/name).write_bytes(canonical(obj)+b"\n")
 cost={"scope":"Local standard-library saved-byte consistency audit only, excludes original remote IO","process_cpu_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-wall,"consumed_files":len(consumed),"consumed_unique_file_bytes":sum(x["bytes"] for x in consumed.values()),"scientific_execution_counts":result["scientific_execution_counts"]}
 (out/"AUDIT_COST.json").write_bytes(canonical(cost)+b"\n")
 print(json.dumps({"status":result["status"],"failures":len(failures),"labels512":result["data"]["labels512"],"endpoint_quote_rows":n_endpoint,"training32":result["training32_saved_outputs"],"cost":cost},sort_keys=True))
 return 0 if not failures else 1
def main():
 p=argparse.ArgumentParser()
 for k in ["dataset","rows","candidate","capture","sources","output"]:p.add_argument("--"+k,required=True)
 a=p.parse_args();return run(a)
if __name__=="__main__":raise SystemExit(main())
