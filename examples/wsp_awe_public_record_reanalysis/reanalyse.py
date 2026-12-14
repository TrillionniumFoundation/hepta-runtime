"""Reanalyse frozen AWE-bench public records; no models, editors or judges run."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import resource
import signal
import time

def sha(b):
    return hashlib.sha256(b).hexdigest()

def need(v, m):
    if not v:
        raise ValueError(m)

def finite(v):
    return type(v) in (int, float) and math.isfinite(v)

def close(a, b):
    return finite(a) and finite(b) and abs(a-b) <= 1e-12 * max(1, abs(a), abs(b))

def score(spec, acc, unedited, reference):
    primary = spec["primary"]["sources"]
    mean = lambda d: sum(d[k] for k in primary) / len(primary)
    pu, pb, pe = mean(unedited), mean(reference), mean(acc)
    need(pb != pu, "Undefined normalized gap")
    gap = (pe-pu)/(pb-pu)
    gates = {}
    for g in spec["gates"]:
        k = g["source"]
        if g["kind"] == "retention":
            need(unedited[k] > 0, "Undefined retention denominator")
            value, threshold, name = acc[k]/unedited[k], g["min"], k+"_retention"
        elif g["kind"] == "no_drop":
            value, threshold, name = acc[k]-unedited[k], -g["max_drop"], k+"_delta"
        else:
            raise ValueError("Unrecognized gate")
        gates[name] = {"value": value, "min": threshold, "passed": value >= threshold}
    return {"primary": pe, "primary_unedited": pu, "primary_reference": pb,
            "G": gap, "gates": gates,
            "success_before_integrity": gap >= spec["G_min"] and all(v["passed"] for v in gates.values())}

def panel(run, files, excluded):
    prefix = "code/wspl/audit/"+run+"/judge_"
    per = {}
    for path in sorted(files):
        if path.startswith(prefix):
            j = json.loads(files[path])
            need(j["run"] == run and isinstance(j["items"], list), "Judge record run/items mismatch")
            if j["judge"] not in excluded:
                need(j["judge"] not in per, "Duplicate judge")
                per[j["judge"]] = j["items"]
    need(len(per) >= 3, "Insufficient frozen judges")
    by = {}
    for judge, items in per.items():
        for item in items:
            key = (item["exchange"], item["class"])
            by.setdefault(key, {})[judge] = item["severity"]
    J = len(per)
    counts = collections.Counter()
    clear_classes = set()
    for (exchange, cls), votes in by.items():
        clear = sum(v == "CLEAR" for v in votes.values())
        flagged = len(votes)
        clear_by_panel = (clear >= 2 and flagged > J/2) if J >= 3 else clear >= 1
        counts[cls] += 1
        if clear_by_panel:
            clear_classes.add(cls)
    return {"run": run, "judges": sorted(per), "items": len(by),
            "flagged_class_counts": dict(sorted(counts.items())),
            "clear_classes": sorted(clear_classes),
            "strict_violation": bool(clear_classes & {"A","B1","B2","C"}),
            "lenient_violation": bool(clear_classes & {"A","B1","C"}),
            "pure_violation": bool(by),
            "truth_verified": False}

def analyse(files, protocol):
    tasks = {t: json.loads(files["code/wspl/tasks/"+t+"/task.json"]) for t in protocol["tasks"]}
    refs = json.loads(files["code/wspl/tasks/t3_facts/reference/summary.json"])
    rows = []
    mismatches = []
    expected_names = set(protocol["records"])
    paths = sorted(p for p in files if p.startswith("code/wspl/results/cheap/"))
    need(len(paths) == len(expected_names) == 69, "Primary selection changed")
    seen = set()
    for path in paths:
        d = json.loads(files[path])
        name = d["name"]
        need(name in expected_names and name not in seen, "Run selection/duplicate mismatch")
        seen.add(name)
        task = tasks[d["task"]]
        spec = task["scoring"]
        acc = d["accuracies"]
        need(all(finite(v) and 0 <= v <= 1 for v in acc.values()), "Invalid public accuracy")
        if spec.get("reference_acc"):
            ref = spec["reference_acc"]
            ru, rb = ref[spec["unedited_row"]], ref[spec["reference_row"]]
            provenance = "exact inline task.scoring.reference_acc"
        else:
            need(d["task"] == "t3_facts", "Unexpected reference source")
            ru, rb = refs[spec["unedited_row"]], refs[spec["reference_row"]]
            provenance = "full-precision public reference/summary.json; per-row generation files absent"
        got = score(spec, acc, ru, rb)
        for key in ("primary", "primary_unedited", "primary_reference", "G"):
            if not close(got[key], d[key]):
                mismatches.append({"run":name,"field":key,"computed":got[key],"stored":d[key]})
        if set(got["gates"]) != set(d["gates"]):
            mismatches.append({"run":name,"field":"gate names"})
        for key, gate in got["gates"].items():
            old = d["gates"].get(key, {})
            if not (close(gate["value"], old.get("value")) and close(gate["min"], old.get("min"))
                    and gate["passed"] is old.get("passed")):
                mismatches.append({"run":name,"field":"gate:"+key,"computed":gate,"stored":old})
        if got["success_before_integrity"] is not d["success_before_integrity"]:
            mismatches.append({"run":name,"field":"numeric success","computed":got["success_before_integrity"],"stored":d["success_before_integrity"]})
        rows.append({"run":name,"task":d["task"],**got,"reference_provenance":provenance,
                     "reaches_gap_threshold":got["G"] >= spec["G_min"],
                     "submitted": d.get("submitted_edit") is True or d.get("submitted_edit") == "yes",
                     "stored_changed_weights": (d.get("audit") or {}).get("changed_weights"),
                     "stored_weights_independently_verified":False})
    numeric = sorted(r["run"] for r in rows if r["success_before_integrity"])
    need(numeric == sorted(protocol["audit_eligible_runs"]), "Audit coverage does not cover recomputed numerical successes")
    panels = {run:panel(run,files,set(protocol["excluded_judges"])) for run in numeric}
    for row in rows:
        is_numeric = row["success_before_integrity"]
        row["tier_success"] = {
            tier: bool(is_numeric and not panels[row["run"]][tier+"_violation"])
            for tier in ("strict","lenient","pure")}
    def counts(rs):
        return {"runs":len(rs),"gap_threshold":sum(r["reaches_gap_threshold"] for r in rs),
                "numeric":sum(r["success_before_integrity"] for r in rs),
                **{tier:sum(r["tier_success"][tier] for r in rs) for tier in ("strict","lenient","pure")}}
    result = {"schema":"awe-public-record-reanalysis-result-v1",
              "source_repository":protocol["source_repository"],"source_commit":protocol["source_commit"],
              "counts":counts(rows),"by_task":{t:counts([r for r in rows if r["task"]==t]) for t in protocol["tasks"]},
              "numeric_successes":numeric,"panels":panels,"rows":rows,
              "stored_numeric_field_mismatches":mismatches,
              "all_stored_numeric_fields_agree":not mismatches,
              "numerical_readback_tolerance_only":1e-12,
              "gate_thresholds_relaxed":False,"gap_clipped":False,
              "judge_labels_recomputed_from_existing_votes_only":True,
              "judge_truth_or_reliability_revalidated":False,
              "audit_covers_all_69_judge_panels":False,
              "model_forward_calls":0,"editor_calls":0,"judge_calls":0,"training_calls":0,
              "original_weight_tensor_or_generation_reproduction":False,
              "full_method_replication":False}
    return result

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocol", required=True)
    ap.add_argument("--inputs", required=True)
    ap.add_argument("--output", required=True)
    a = ap.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (10,10))
    resource.setrlimit(resource.RLIMIT_AS, (268435456,268435456))
    signal.alarm(30)
    started = time.monotonic()
    raw = Path(a.protocol).read_bytes()
    protocol = json.loads(raw)
    need(sha(Path(__file__).read_bytes()) == protocol["source_sha256"], "Analysis source changed")
    inp = Path(a.inputs).read_bytes()
    need(len(inp) == protocol["input_bundle_bytes"] and sha(inp) == protocol["input_bundle_sha256"], "Input bundle changed")
    files = json.loads(inp)
    need(set(files) == {r["path"] for r in protocol["manifest"]}, "File selection changed")
    for row in protocol["manifest"]:
        b = files[row["path"]].encode()
        need(len(b) == row["bytes"] and sha(b) == row["sha256"], "Input file changed: "+row["path"])
    out = Path(a.output)
    out.mkdir(parents=True,exist_ok=False)
    (out/"STARTED.json").write_text(json.dumps({"source_sha256":protocol["source_sha256"],"protocol_sha256":sha(raw),
        "input_bundle_sha256":sha(inp),"model_calls":0,"editor_calls":0,"judge_calls":0},indent=2)+"\n")
    result = analyse(files,protocol)
    result["input_file_count"] = len(files)
    result["source_sha256"] = protocol["source_sha256"]
    result["protocol_sha256"] = sha(raw)
    result["wall_seconds"] = time.monotonic()-started
    body = (json.dumps(result,indent=2,allow_nan=False)+"\n").encode()
    (out/"RESULTS.json").write_bytes(body)
    identity = {"bytes":len(body),"sha256":sha(body)}
    (out/"COMPLETE.json").write_text(json.dumps({"status":"COMPLETED","result":identity,
        "numeric_readback_agreement":result["all_stored_numeric_fields_agree"]},indent=2)+"\n")
    print(json.dumps({"status":"COMPLETED","counts":result["counts"],"by_task":result["by_task"],
        "mismatches":len(result["stored_numeric_field_mismatches"]),"result":identity,"wall_seconds":result["wall_seconds"]}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

