"""Pinned read-only data accounting, with no model or collector imports.
The calculations were performed as inline read-only Python during the audit.
This consolidated helper was prepared during an executor interruption. Its
actual execution status is recorded separately in the delivery manifest. It never observes new labels or selects a new split.
"""
import argparse, bisect, collections, datetime, gzip, hashlib, json
from pathlib import Path
from zoneinfo import ZoneInfo

PINS = {
 "dataset": "3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9",
 "candidate": "4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9",
 "closed": "89c1b3beb091aefe437704e3a6bbe450f298b5c07cc10eb441cfbf75a18c9ce6",
 "capture": "36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2",
 "control": "bc95e8c9dedbcaf17ed54a156e25d9a3909136695913e79b5cbbd1755e0714a1",
}

def check(condition, reason):
 if not condition: raise ValueError(reason)

def digest(value):
 return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()

def stamp(value):
 d=datetime.datetime.fromtimestamp(value/1000,datetime.timezone.utc)
 return {"ms":value,"utc":d.isoformat(timespec="milliseconds"),
         "new_york":d.astimezone(ZoneInfo("America/New_York")).isoformat(timespec="milliseconds")}

def run(a):
 data={}; pins={}
 for name,expected in PINS.items():
  raw=Path(getattr(a,name)).read_bytes()
  check(hashlib.sha256(raw).hexdigest()==expected,"INPUT_SHA:"+name)
  payload=gzip.decompress(raw) if name in ("closed","capture") else raw
  data[name]=json.loads(payload)
  pins[name]={"bytes":len(raw),"sha256":expected}
  if name=="closed":
   check(hashlib.sha256(payload).hexdigest()=="450f0903302ff5d187d888e32a8aac69bfe8cb00eeaaa8c523cb8c11d1e41e19","CLOSED_RAW_SHA")
 d,c,closed,cap,ctl=(data[n] for n in PINS)
 check(digest(d)==c["dataset_id"],"DATASET_ID")
 check(c["dataset_file_sha256"]==PINS["dataset"],"DATASET_FILE_BINDING")
 check(d["frozen_at_ms"]==c["window"]["training_end_ms"],"CUTOFF")
 check(digest({k:v for k,v in closed.items() if k!="source_id"})==closed["source_id"],"CLOSED_SOURCE_ID")
 rows=closed["closed_source"]["rows"]; selected=set(closed["calibration_row_ids"])
 check(closed["closed_source"]["manifest"]["rows_digest"]==digest(rows),"CLOSED_ROWS")
 check(selected=={r["row_id"] for r in cap["rows"] if r["kind"]=="ACT"},"CAPTURE_ACT40")
 check(all((max(range(7),key=lambda k:r["frozen_parent_probs"][k])==r["target_class"])==r["parent_correct"] for r in rows),"ORIGINAL_PARENT_CORRECTNESS")
 rem=[r for r in rows if r["row_id"] not in selected]
 def closed_stats(items):
  return {"rows":len(items),"correct":sum(r["parent_correct"] for r in items),
   "wrong":sum(not r["parent_correct"] for r in items),
   "unique_inputs":len({r["input_id"] for r in items}),
   "unique_rows":len({r["row_id"] for r in items}),
   "plans_with_rows":len({r["plan_id"] for r in items}),
   "anchor_range":[stamp(min(r["anchor_ms"] for r in items)),stamp(max(r["anchor_ms"] for r in items))],
   "target_counts":dict(sorted(collections.Counter(r["target_class"] for r in items).items()))}
 primary=[]
 for s in d["samples"]:
  o=s["outcome_receipts"][0]
  check(digest(s["input_snapshot"])==s["sample_id"],"SAMPLE_ID")
  check(s["label_reasons"][0]=="OBSERVED" and o["horizon_sec"]==300,"ORIGINAL_PRIMARY_LABEL")
  check(o["target_scaled"]==s["targets"][0],"ORIGINAL_TARGET_IDENTITY")
  primary.append({"id":digest([s["sample_id"],300,digest(o)]),"anchor":s["anchor_ms"],
   "end":o["observed_at_ms"],"available":o["available_at_ms"],
   "history_start":min(q["t"] for q in s["input_snapshot"]["quotes"]),
   "target":bisect.bisect_right((-10.,-3.,-1.,1.,3.,10.),s["targets"][0]*100)})
 allids={r["id"] for r in primary}; trainids=set(c["row_accounting"]["applied_row_ids"])
 check(len(allids)==len(primary)==512,"UNIQUE_PRICE512")
 check(digest(sorted(allids))==c["selection_context"]["pool_row_ids_digest"],"POOL_DIGEST")
 check(len(trainids)==32 and trainids<=allids,"TRAIN32")
 for key in ("reserved_row_ids","measurement_row_ids","gradient_attempted_row_ids"):
  check(set(c["row_accounting"][key])==trainids,"TRAINING_EXPOSURE_SET:"+key)
 check({r["row_id"] for r in cap["rows"] if r["kind"]=="PRICE"}==trainids,"CAPTURE_PRICE32")
 check(digest(sorted(trainids))==c["price_calibration"]["training_row_ids_digest"]==
       c["parent_calibration_comparator"]["calibration"]["training_row_ids_digest"],"BOTH_CALIBRATIONS32")
 for key in ("parent_price_forward_receipts","initial_child_price_forward_receipts","final_price_raw_forward_receipts"):
  check(len(c[key])==32 and {r["training_row_id"] for r in c[key]}==trainids,"SAVED_PRICE_FORWARDS32:"+key)
 tr=[r for r in primary if r["id"] in trainids]; other=[r for r in primary if r["id"] not in trainids]
 def price_stats(items):
  return {"rows":len(items),"unique_anchors":len({r["anchor"] for r in items}),
   "target_counts":dict(sorted(collections.Counter(r["target"] for r in items).items())),
   "anchor_range":[stamp(min(r["anchor"] for r in items)),stamp(max(r["anchor"] for r in items))],
   "available_range":[stamp(min(r["available"] for r in items)),stamp(max(r["available"] for r in items))]}
 overlap=lambda start:sum(any(r[start]<=t["end"] and t[start]<=r["end"] for t in tr) for r in other)
 old=ctl["latest_candidate_registration"]; current=ctl["training_window_preflight"]
 start,end=old["calendar"]["plan_interval_ms"]
 day=datetime.datetime.fromtimestamp(start/1000,datetime.timezone.utc).astimezone(ZoneInfo("America/New_York"))
 close=int(day.replace(hour=17,minute=0,second=0,microsecond=0).timestamp()*1000)
 result={"schema":"wsp.frozen-input-accounting.v1","pins":pins,
  "closed_ACT":{"all":closed_stats(rows),"selected40":closed_stats([r for r in rows if r["row_id"] in selected]),
   "remaining354":closed_stats(rem),"labels_seen_by_original_selection":394,
   "remaining354_capture72_input_overlap":len({r["input_id"] for r in rem}&{r["input_id"] for r in cap["rows"]}),
   "saved_neural_fields":sorted({k for r in rows for k in r if any(v in k.lower() for v in ("hidden","logit","embed","pooled"))}),
   "holdout":False,"two_class_auc_supported_on_remaining354":False},
  "PRICE":{"all":price_stats(primary),"trained32":price_stats(tr),"remaining480":price_stats(other),
   "all_latest_exposure_sets_match":True,"both_calibrations_same32":True,
   "actual_closed_target_intervals_overlap_train32":overlap("anchor"),
   "actual_closed_target_intervals_disjoint_from_train32":len(other)-overlap("anchor"),
   "actual_input_through_outcome_intervals_overlap_train32":overlap("history_start"),
   "actual_input_through_outcome_intervals_disjoint_from_train32":len(other)-overlap("history_start"),
   "intervals":"Inclusive; endpoint is the existing observed_at_ms, not a freshly measured target.",
   "new_split":False,"independence_proven":False,"fresh_holdout":False,
   "other_historical_research_exposure_fully_audited":False,
   "raw_feature_dimensions":sorted({len(s["raw_features"]) for s in d["samples"]}),
   "raw_features_are_neural_hidden":False,
   "saved_900s_reasons":dict(collections.Counter(s["label_reasons"][1] for s in d["samples"])),
   "source_prefixes":len(d["source_prefixes"]),"external_prefix_bytes_reverified":False},
  "window":{"old_checked_at":stamp(old["checked_at_ms"]),
   "old_plan":[stamp(start),stamp(end)],"old_end_past_1700_ms":end-close,
   "old_end_past_last_open_millisecond":end-(close-1),
   "old_validation_remaining_after_1715_ms":old["candidate_window"]["validation_end_ms"]-(close+900000),
   "old_retryable":old["registration_retryable"],"old_future_observations":old["future_observations"],
   "current_control_record_at":stamp(ctl["at_ms"]),
   "current_reason":current["calendar"]["reason"],
   "current_full_forward_ms":current["calendar"]["length_ms"],
   "lead_ms":current["calendar"]["lead_ms"],"training_budget_ms":current["training_budget_ms"],
   "next_training_is_advisory":True,"next_training_at":stamp(current["next_training_at_ms"]),
   "feasible_forward_start_intervals_ms":current["calendar"]["feasible_start_intervals_ms"]},
  "new_model_forwards":0,"new_labels":0,"optimizer_steps":0,"new_splits":0,
  "native_owner_calls":0,"production_changes":0}
 check(result["closed_ACT"]["remaining354"]["correct"]==0,"ALL_CORRECT_ALREADY_IN_SELECTED40")
 return result

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in PINS:p.add_argument("--"+key,required=True)
 p.add_argument("--output",required=True)
 a=p.parse_args(); result=run(a)
 raw=json.dumps(result,sort_keys=True,indent=2,allow_nan=False).encode()+b"\n"
 with Path(a.output).open("xb") as f:f.write(raw)
 print(json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"model_forwards":0}))
if __name__=="__main__":main()
