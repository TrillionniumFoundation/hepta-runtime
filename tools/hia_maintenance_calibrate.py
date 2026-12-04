#!/usr/bin/env python3
"""Post-freeze reference calibration, never a provider or candidate self-oracle.

Reference source was acquired only after the original independent cases and
historical parents were frozen. The exact postimages remain private. Actual
full modules are executed using the same independent oracle as the trial.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
from pathlib import Path
import time

HERE = Path(__file__).resolve().parent
def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
a = module("hia_maintenance_adapter")
reg = module("hia_maintenance_register")
mcp = module("hia_maintenance_mcp")


def calibrate(args):
    started = time.monotonic_ns()
    registered = reg.load_registration(args.registration, args.expected_registration_sha256)
    prior_raw = a.ordinary(args.parent_assessment, 4 << 20)
    a.require(a.digest(prior_raw) == a.hexsha(args.expected_parent_assessment_sha256), "original parent assessment changed")
    prior = a.strict_json(prior_raw)
    a.require(prior["registration_sha256"] == args.expected_registration_sha256
              and prior["all_parent_observations_complete"] is True, "parent observations are incomplete")
    reference_raw = a.ordinary(args.references / "manifest.json", 1 << 20)
    a.require(a.digest(reference_raw) == a.hexsha(args.expected_reference_manifest_sha256), "reference custody changed")
    references = a.strict_json(reference_raw)
    a.require(references["registration_sha256"] == args.expected_registration_sha256
              and references["source_access_after_freeze"] is True
              and references["model_requests"] == 0, "reference files lack post-freeze source custody")
    oracle = reg.controller(args.registration.parent / "private-oracles.json", Path(registered["python"]))
    output = args.output; output.mkdir(parents=True, exist_ok=False, mode=0o700)
    rows = []
    for task in registered["tasks"]:
        baseline = next(item for item in prior["rows"] if item["task_id"] == task["task_id"])
        a.require(baseline["parent_source_sha256"] == task["requirement"]["parent_source_sha256"], "baseline source identity differs")
        if baseline["classification"] == "KEEP":
            rows.append({"task_id": task["task_id"], "expected_decision": "keep",
                         "parent_source_sha256": baseline["parent_source_sha256"],
                         "independent_baseline_receipt_sha256": baseline["oracle_receipt_sha256"],
                         "reference_source_access": False})
            continue
        a.require(baseline["classification"] == "REPAIR_REFERENCE_REQUIRED", "baseline does not admit positive calibration")
        reference = next(item for item in references["files"] if item["task_id"] == task["task_id"])
        raw = a.ordinary(args.references / task["task_id"] / a.safe_name(reference["path"]))
        a.require(a.digest(raw) == reference["sha256"]
                  and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == reference["git_blob"],
                  "reference source bytes differ from the exact historical Git blob")
        original = a.ordinary(Path(task["source"]) / reference["path"])
        scope_error = None
        try:
            mcp.scope_ast(original.decode(), raw.decode(), task["requirement"]["allowed_existing_symbols"][reference["path"]])
        except (ValueError, SyntaxError) as error:
            scope_error = {"type": type(error).__name__, "message": str(error)}
        folder = output / task["task_id"]; folder.mkdir(mode=0o700)
        router = a.VersionRouter(folder / "project", task["requirement"],
            original_source=task["source"], original_inventory=task["inventory"])
        try:
            proposal = router.propose(0, [{"path": reference["path"], "before_sha256": a.digest(original),
                                           "utf8": raw.decode()}], task["requirement"]["public"]["allowed_paths"])
            source = router.root / "versions" / proposal["version"] / "source"
            inventory = a.strict_json(a.ordinary(source.parent / "manifest.json", 1 << 20))
            began = time.monotonic_ns()
            result = oracle.run(task["task_id"], source, inventory, folder / "oracle",
                phase="qualification", authority_sha256=task["requirement_sha256"],
                deadline_unix_ns=time.time_ns() + 1800 * 1_000_000_000)
            row = {"task_id": task["task_id"], "expected_decision": "adopt" if result["passed"] and scope_error is None else "HOLD",
                "parent_source_sha256": baseline["parent_source_sha256"],
                "independent_baseline_receipt_sha256": baseline["oracle_receipt_sha256"],
                "reference_source": reference, "reference_version": proposal,
                "complete": result["complete"], "passed": result["passed"], "scope_error": scope_error,
                "failed_case_ids": [r["case_id"] for r in result["observations"] if not r.get("passed")],
                "independent_reference_receipt_sha256": a.digest(a.ordinary(folder / "oracle/oracle-result.json", 4 << 20)),
                "wall_ns": time.monotonic_ns() - began}
            rows.append(row); print(a.encoded(row).decode(), flush=True)
        finally:
            router.close()
    a.require(len(rows) == 8 and {r["task_id"] for r in rows} == {t["task_id"] for t in registered["tasks"]}, "cohort inventory changed")
    report = {"schema": "hepta.runtime.maintenance-independent-labels.v1",
        "registration_sha256": args.expected_registration_sha256,
        "parent_assessment_sha256": args.expected_parent_assessment_sha256,
        "reference_manifest_sha256": args.expected_reference_manifest_sha256,
        "rows": rows, "complete": all(r["expected_decision"] in ("adopt", "keep") for r in rows),
        "both_adopt_and_keep": {r["expected_decision"] for r in rows} == {"adopt", "keep"},
        "oracle_changed_after_reference_access": False,
        "model_requests": 0, "reference_postimages_exposed_to_model": False,
        "wall_ns": time.monotonic_ns() - started, "money": None,
        "provider_campaign_qualified": False, "native_ndu_advantage_established": False}
    a.save_new(output / "report.json", report)
    return report


def main():
    p = argparse.ArgumentParser()
    for name in ("registration", "parent-assessment", "references", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    for name in ("registration", "parent-assessment", "reference-manifest"):
        p.add_argument("--expected-" + name + "-sha256", required=True)
    args = p.parse_args(); result = calibrate(args)
    print(a.encoded(result).decode())


if __name__ == "__main__":
    main()
