"""Summarize retained artifacts only; zero model or framework execution."""
from pathlib import Path
import csv
import hashlib
import json
import math
import shutil

ROOT = Path(__file__).resolve().parent
EVENT = ROOT / "actual/complete"
OUT = ROOT / "public"
OUT.mkdir()

def pin(path):
    b = path.read_bytes()
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}

def save(name, value):
    with (OUT / name).open("x") as f:
        json.dump(value, f, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        f.write("\n")

rp = EVENT / "run/RESULT.json"
op = EVENT / "execution/OWNER_RESULT.json"
assert pin(rp) == {"bytes": 18196, "sha256": "f9b54608d2f8c27b56bd4d35619e2a0e0de4f4b987db4f690d58df5ce989d95a"}
assert pin(op) == {"bytes": 17018, "sha256": "26e52d78ba1c130d42654fe8beb946baffde28754ee8c476cdb292ce41f410b6"}
r = json.loads(rp.read_bytes())
o = json.loads(op.read_bytes())
p = json.loads((EVENT / "preparation/PROTOCOL_FROZEN.private.json").read_bytes())
outer = json.loads((EVENT / "OUTER_TERMINAL.json").read_bytes())
w = json.loads((EVENT / "run/WORKER_TERMINAL.json").read_bytes())
assert o["status"] == "COMPLETE" and r["qualified"] is True and r["quality_admission"] is False
assert all(x["passed"] for x in o["final_identity_checks"]) and all(o["final_resource_acceptance"].values())
assert (r["samples"], r["arms"], r["forward_calls"], r["law_steps"], r["training_steps"]) == (1495, 16, 23920, 1913600, 0)
assert r["prior_reference_words_checked"] == 53820 and r["prior_reference_word_mismatches"] == 0
assert r["same_dynamics_rows"] == [1495]*4 and w["forward_attempted"] == w["forward_returned"] == 23920
rows = r["results"]
assert [x["name"] for x in rows] == p["arms"] and sum(r["label_counts"]) == 1495
recalls = []
for x in rows:
    m = x["confusion"]
    assert [sum(line) for line in m] == r["label_counts"]
    assert [sum(line[j] for line in m) for j in range(10)] == x["prediction_counts"]
    assert sum(m[j][j] for j in range(10)) == x["correct"]
    v = [m[j][j]/r["label_counts"][j] for j in range(10)]
    assert math.isclose(sum(v)/10, x["macro_recall_present_classes"], rel_tol=0, abs_tol=1e-15)
    recalls.append(v)
for i in range(16):
    for j in range(16):
        assert r["pair_wins"][i][j]-r["pair_wins"][j][i] == rows[i]["correct"]-rows[j]["correct"]
        assert r["pair_prediction_changes"][i][j] == r["pair_prediction_changes"][j][i]
        assert r["pair_wins"][i][j]+r["pair_wins"][j][i] <= r["pair_prediction_changes"][i][j] <= 1495
raw = (EVENT / "inputs/trained_raw.hcsnq").read_bytes()
anchor = (EVENT / "inputs/trained_anchored_folded.hcsnq").read_bytes()
assert len(raw) == len(anchor) == 1526 and raw[:198] == anchor[:198]
models = []
for name, mask in zip(p["arms"], p["anchor_group_masks"]):
    expected = bytearray(raw)
    for index, group in enumerate(p["group_layout"]):
        first, last = 198+8*group["first_parameter"], 198+8*group["end_exclusive"]
        if mask & (1 << index): expected[first:last] = anchor[first:last]
    path = EVENT / "run" / (name+".hcsnq")
    assert path.read_bytes() == expected
    models.append({"name": name, "anchor_mask": mask, **pin(path)})
for i, c in enumerate(r["group_endpoint_contrasts"]):
    a = rows[2+i]["correct"]-rows[0]["correct"]
    leave = rows[1]["correct"]-rows[9+i]["correct"]
    assert (a, leave, leave-a) == (c["add_one_delta_correct"], c["leave_one_cost_correct"], c["context_gap_correct"])
save("SAVED_EVIDENCE_AUDIT.json", {"status": "PASS", "result": pin(rp), "owner": pin(op), "model_byte_checks": models,
     "confusion_matrices_checked": 16, "paired_matrix_cells_checked": 256, "model_forwards": 0, "framework_imports": 0,
     "scope": "post-execution byte/aggregate audit only; class recall derived from retained counts"})
summary = {"status": "COMPLETE", "quality_admission": False, "old_dev_rows": 1495, "official_test_used": False,
 "event_key": p["execution_key"], "host": "desktop", "h_job_id": "1a29736976a-d253-283b", "h_exit_code": 0,
 "result": pin(rp), "owner": pin(op), "protocol": pin(EVENT/"preparation/PROTOCOL_FROZEN.private.json"),
 "forward_calls": 23920, "law_steps": 1913600, "cell_updates": 15308800, "training_steps": 0, "scientific_runs": 1,
 "reference_words_checked": 53820, "reference_word_mismatches": 0, "same_dynamics_pair_rows": 5980,
 "owner_CPU_seconds": o["total_CPU_seconds"], "owner_wall_seconds": o["wall_seconds"], "owner_timing_scope": o["timing_scope"],
 "commands": [{k: c[k] for k in ("label", "exit_code", "wall_seconds", "reaped_children_CPU_seconds")} for c in o["attempted_commands"]],
 "outer_wrapper_CPU_seconds": outer["outer_wrapper_CPU_seconds"], "outer_wall_seconds_before_artifact": outer["outer_wall_seconds_before_artifact"],
 "outer_timing_scope": outer["outer_timing_scope"], "nested_wall_times_must_not_be_added": True,
 "final_resource_acceptance": o["final_resource_acceptance"], "all_postexecution_identity_checks_passed": True,
 "complete_archive": {"bytes": 5161623, "sha256": "07abd7e92d6015fd196f0db2396cabbfc71344460e0dbcbd5c1876102f4cbcd1", "members": 83},
 "library_id": "libfile_fde3_f-709acc6867608191ac8e2185d08a7f39_8da960a3c0b48191a74898256d846263"}
save("EXECUTION_SUMMARY.json", summary)
(OUT/"source").mkdir()
for source in (EVENT/"source").iterdir(): shutil.copyfile(source, OUT/"source"/source.name)
shutil.copyfile(Path(__file__), OUT/"summarize_saved_evidence.py")
for src, dst in [(rp, "RESULT.json"), (EVENT/"METHOD_ZH.md", "METHOD_ZH.md"),
                 (EVENT/"preparation/ROOT_RELEASE.json", "ROOT_RELEASE.json"),
                 (EVENT/"preparation/independent_review/INDEPENDENT_STATIC_REVIEW.json", "INDEPENDENT_STATIC_REVIEW.json"),
                 (EVENT/"preparation/independent_review/INDEPENDENT_STATIC_REVIEW_ZH.md", "INDEPENDENT_STATIC_REVIEW_ZH.md")]:
    shutil.copyfile(src, OUT/dst)
projection = {k:v for k,v in p.items() if k not in {"pins", "environment", "source_root", "event_root", "binary_path", "commands", "ssh_target_alias"}}
projection["projection_only"] = True
projection["full_frozen_protocol_pin"] = pin(EVENT/"preparation/PROTOCOL_FROZEN.private.json")
projection["data_inputs"] = [{"name":Path(x["path"]).name,"bytes":x["bytes"],"sha256":x["sha256"]} for x in p["pins"] if "/inputs/" in x["path"]]
save("PROTOCOL_PUBLIC_PROJECTION.json", projection)
with (OUT/"ARM_SUMMARY.csv").open("x",newline="") as f:
    writer=csv.writer(f);writer.writerow(["arm","correct","samples","accuracy","cross_entropy","brier_sum","macro_recall","max_mass_error"])
    for x in rows: writer.writerow([x["name"],x["correct"],1495,x["correct"]/1495,x["cross_entropy"],x["brier_sum"],x["macro_recall_present_classes"],x["max_mass_error"]])
with (OUT/"CLASS_RECALL.csv").open("x",newline="") as f:
    writer=csv.writer(f);writer.writerow(["arm"]+["class_"+str(i) for i in range(10)])
    for row, values in zip(rows,recalls): writer.writerow([row["name"]]+values)
with (OUT/"GROUP_ENDPOINTS.csv").open("x",newline="") as f:
    writer=csv.DictWriter(f,fieldnames=list(r["group_endpoint_contrasts"][0]));writer.writeheader();writer.writerows(r["group_endpoint_contrasts"])
print(json.dumps({"status":"PASS","public_root":str(OUT),"model_forwards":0,"framework_imports":0}))
