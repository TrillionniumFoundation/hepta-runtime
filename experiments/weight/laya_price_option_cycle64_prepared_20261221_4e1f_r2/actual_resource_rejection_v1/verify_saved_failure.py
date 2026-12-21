#!/usr/bin/env python3
"""Verify saved failure bytes only. No model imports, remote calls, or owner execution."""
import argparse,hashlib,json
from pathlib import Path

def main():
    ap=argparse.ArgumentParser();ap.add_argument("root",type=Path);a=ap.parse_args()
    p=a.root
    r=json.loads((p/"actual/ACTUAL_EVENT_RESULT_PUBLIC.json").read_text())
    assert r["status"]=="REFUSED_BEFORE_MODEL_WORKER_DISPATCH"
    assert r["job_id"]=="1a296fc9f28-d253-25a1" and r["exit_code"]==1
    assert r["request_sha256"]=="fdf2b1c497409478386dc3e70b478d5299bdddfcadd24385911237a08108b96e"
    assert hashlib.sha256((p/"final/REQUEST.json").read_bytes()).hexdigest()==r["request_sha256"]
    for q in r["original_terminal_files"]:
        b=(p/"actual"/q["path"]).read_bytes()
        assert len(b)==q["bytes"] and hashlib.sha256(b).hexdigest()==q["sha256"],q["path"]
    assert len(r["original_terminal_files"])==9
    f=json.loads((p/"actual/owner/FAILURE.json").read_text())
    assert f["worker_dispatch_entered"] is False and f["worker_handle_returned"] is False
    assert f["model_forwards_started"]==0 and f["model_forwards_upper_bound"]==0
    assert r["admission"]["reasons"]==["HOST_FULL_MEMORY_PSI_PRESSURE"]
    assert r["counts"]["scientific_owner_dispatches"]==1
    for k in ["model_worker_dispatches","model_load_path_entered","NOOP_forwards","CYCLE_forwards","all_model_forwards","gradient_steps","new_weight_candidates","scientific_automatic_retries"]:
        assert r["counts"][k]==0,k
    assert len((p/"actual/durable.stdout").read_bytes())==0
    assert len((p/"actual/durable.stderr").read_bytes())==1868
    assert r["cost"]["whole_scientific_event_CPU_seconds"] is None
    assert r["quality"]["NOOP_accuracy"] is None and r["quality"]["CYCLE_accuracy"] is None
    print(json.dumps({"status":"SAVED_BYTES_VERIFIED","original_terminal_files":9,"new_model_forwards":0,"new_owner_calls":0,"new_remote_calls":0},sort_keys=True))
if __name__=="__main__":main()
