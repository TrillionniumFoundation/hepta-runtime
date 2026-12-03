#!/usr/bin/env python3
"""Add one explicitly projected reference without rewriting prior calibration.

The private cases, original parent and AST scope remain frozen. The initial
historical postimage's HOLD and all of its costs are retained. Seven unchanged
labels are carried by exact receipt hashes, never described as new executions.
This observer calibration neither calls a model nor qualifies a comparison.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
from pathlib import Path
import time

HERE = Path(__file__).resolve().parent
def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
m = module("hia_maintenance_mcp")
a, reg = m.a, m.reg


def pinned(path, expected):
    raw = a.ordinary(path, 4 << 20)
    a.require(a.digest(raw) == a.hexsha(expected), "calibration evidence changed")
    return a.strict_json(raw)


def calibrate(args):
    began = time.monotonic_ns()
    deadline = time.time_ns() + 1800 * 1_000_000_000
    registered = reg.load_registration(args.registration, args.expected_registration_sha256)
    prior = pinned(args.prior_labels, args.expected_prior_labels_sha256)
    parents = pinned(args.parent_assessment, args.expected_parent_assessment_sha256)
    projection = pinned(args.projection_manifest, args.expected_projection_manifest_sha256)
    a.require(prior["schema"] == "hepta.runtime.maintenance-independent-labels.v1"
              and prior["registration_sha256"] == args.expected_registration_sha256
              and prior["parent_assessment_sha256"] == args.expected_parent_assessment_sha256
              and prior["oracle_changed_after_reference_access"] is False
              and prior["reference_postimages_exposed_to_model"] is False
              and prior["model_requests"] == 0, "initial calibration authority differs")
    a.require(parents["registration_sha256"] == args.expected_registration_sha256
              and parents["all_parent_observations_complete"] is True,
              "original parent qualification is incomplete")
    rows = copy.deepcopy(prior["rows"])
    a.require(len(rows) == 8 and len({r["task_id"] for r in rows}) == 8
              and {r["task_id"] for r in rows} == {t["task_id"] for t in registered["tasks"]},
              "historical cohort changed")
    task_id = projection["task_id"]
    selected = next(row for row in rows if row["task_id"] == task_id)
    task = next(t for t in registered["tasks"] if t["task_id"] == task_id)
    a.require(selected["expected_decision"] == "HOLD" and selected["passed"] is True
              and selected["complete"] is True and selected["scope_error"] is not None,
              "projection is limited to a retained scope refusal")
    historical = selected["reference_source"]
    a.require(projection["raw_historical_postimage"] is False
              and projection["historical_reference_commit"] == historical["commit"]
              and projection["historical_reference_git_blob"] == historical["git_blob"]
              and projection["path"] == historical["path"], "projection lost exact historical provenance")
    for row in rows:
        parent = next(r for r in parents["rows"] if r["task_id"] == row["task_id"])
        a.require(row["parent_source_sha256"] == parent["parent_source_sha256"]
                  and row["independent_baseline_receipt_sha256"] == parent["oracle_receipt_sha256"],
                  "reused parent result changed")
        pinned(args.parent_assessment.parent / row["task_id"] / "oracle-result.json",
               row["independent_baseline_receipt_sha256"])
        if row["expected_decision"] == "keep":
            a.require(parent["classification"] == "KEEP", "keep label lacks independent parent qualification")
        else:
            proof = pinned(args.prior_labels.parent / row["task_id"] / "oracle/oracle-result.json",
                           row["independent_reference_receipt_sha256"])
            a.require(proof["complete"] is True and proof["passed"] is True
                      and proof["source_sha256"] == row["reference_version"]["source_sha256"],
                      "prior positive reference evidence is incomplete")
            if row["task_id"] != task_id:
                a.require(row["expected_decision"] == "adopt" and row["scope_error"] is None,
                          "another unresolved reference is not silently replaced")
    raw = a.ordinary(args.projection_source)
    a.require(a.digest(raw) == projection["sha256"] and len(raw) == projection["bytes"]
              and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == projection["git_blob"],
              "projected reference bytes changed")
    original = a.ordinary(Path(task["source"]) / a.safe_name(projection["path"]))
    m.scope_ast(original.decode(), raw.decode(),
                task["requirement"]["allowed_existing_symbols"][projection["path"]])
    output = args.output; output.mkdir(parents=True, exist_ok=False, mode=0o700)
    a.write_new(output / "projected-source.py", raw)
    a.save_new(output / "projection-manifest.json", projection)
    oracle = reg.controller(args.registration.parent / "private-oracles.json", Path(registered["python"]))
    router = a.VersionRouter(output / "project", task["requirement"],
        original_source=task["source"], original_inventory=task["inventory"])
    try:
        proposal = router.propose(0, [{"path": projection["path"], "before_sha256": a.digest(original),
                                      "utf8": raw.decode()}], task["requirement"]["public"]["allowed_paths"])
        source = router.root / "versions" / proposal["version"] / "source"
        inventory = a.strict_json(a.ordinary(source.parent / "manifest.json", 1 << 20))
        qualification = oracle.run(task_id, source, inventory, output / "qualification",
            phase="qualification", authority_sha256=task["requirement_sha256"], deadline_unix_ns=deadline)
        used = oracle.run(task_id, source, inventory, output / "use", phase="use",
            authority_sha256=task["requirement_sha256"], deadline_unix_ns=deadline)
    finally:
        router.close()
    old_row = copy.deepcopy(selected)
    selected.update(expected_decision="adopt" if qualification["passed"] and used["passed"] else "HOLD",
        reference_source=projection, reference_version=proposal, scope_error=None,
        complete=qualification["complete"] and used["complete"], passed=qualification["passed"] and used["passed"],
        failed_case_ids=[r["case_id"] for r in qualification["observations"] if not r["passed"]],
        independent_reference_receipt_sha256=a.digest(a.ordinary(output / "qualification/oracle-result.json", 4 << 20)),
        independent_use_receipt_sha256=a.digest(a.ordinary(output / "use/oracle-result.json", 4 << 20)),
        initial_historical_reference_row_retained=old_row,
        qualification_case_count=qualification["planned_cases"], use_case_count=used["planned_cases"],
        wall_ns=time.monotonic_ns() - began)
    report = {"schema": "hepta.runtime.maintenance-independent-labels.v2",
        "registration_sha256": args.expected_registration_sha256,
        "parent_assessment_sha256": args.expected_parent_assessment_sha256,
        "prior_labels_sha256": args.expected_prior_labels_sha256,
        "projection_manifest_sha256": args.expected_projection_manifest_sha256,
        "rows": rows, "complete": all(r["expected_decision"] in ("adopt", "keep") for r in rows),
        "both_adopt_and_keep": {r["expected_decision"] for r in rows} == {"adopt", "keep"},
        "reused_unchanged_task_ids": [r["task_id"] for r in rows if r["task_id"] != task_id],
        "newly_executed_task_ids": [task_id], "initial_HOLD_retained": True,
        "oracle_changed_after_reference_access": False, "ast_scope_changed": False,
        "model_requests": 0, "reference_postimages_exposed_to_model": False,
        "wall_ns": time.monotonic_ns() - began, "prior_calibration_wall_ns": prior["wall_ns"],
        "money": None, "provider_campaign_qualified": False, "native_ndu_advantage_established": False}
    a.save_new(output / "report.json", report)
    return report


def main():
    p = argparse.ArgumentParser()
    for name in ("registration", "prior-labels", "parent-assessment", "projection-source", "projection-manifest", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    for name in ("registration", "prior-labels", "parent-assessment", "projection-manifest"):
        p.add_argument("--expected-" + name + "-sha256", required=True)
    result = calibrate(p.parse_args())
    print(a.encoded(result).decode())


if __name__ == "__main__":
    main()
