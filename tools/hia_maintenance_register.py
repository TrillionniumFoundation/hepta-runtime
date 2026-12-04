#!/usr/bin/env python3
"""Freeze genuine historical requests and independently assess their parents.

The selected public history is provenance, not an adopt/keep oracle.  The
private case set and execution components are pinned before solution access.
No model or credentials are accessed by this command.
"""
from __future__ import annotations
import argparse
import datetime
import importlib.util
import os
from pathlib import Path
import platform
import sys
import time

HERE = Path(__file__).resolve().parent
def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
a = module("hia_maintenance_adapter")
o = module("hia_maintenance_oracles")

MODEL = "gpt-6.1-sol"
PYTHON_SHA256 = "5ebcd7993f0e40cb4b16e15d2c4c3c343ecad419966299b8e8f6f9e6a36bf779"
SELECTED = (877, 826, 814, 375, 298, 297, 199, 81)
SYMBOLS = {
    "hepta-pr-877": {"hepta/packages.py": ["package_snapshot"]},
    "hepta-pr-826": {"tools/measure_hia_scalar_controller_controls.py": ["audit_outer_cpu"]},
    "hepta-pr-814": {"tools/measure_hia_scalar_controller_controls.py": ["results_summary", "audit_completed"]},
    "hepta-pr-375": {"tools/audit_parallel_prs.py": ["git"]},
    "hepta-pr-298": {"hepta/resource_ir.py": ["read_resource_ir"]},
    "hepta-pr-297": {"tools/audit_hsir_wire.py": ["_read_pinned_hsir", "load"]},
    "hepta-pr-199": {"hepta/hia_program_llvm.py": ["_read_artifact"]},
    "hepta-pr-81": {"hepta/c_project.py": ["invoke"], "hepta/bounded_process.py": ["run_bounded"],
                     "hepta/c_migrate.py": ["_run"]},
}


def protocol():
    return {"schema": "hepta.runtime.maintenance-protocol.v1", "model": MODEL,
        "reasoning_effort": "high", "arms": ["ordinary", "ndu"], "tasks": 8, "cells": 16,
        "cell_wall_seconds": 1800, "cleanup_seconds": 3,
        "tokens_per_cell": 125000, "tokens_total": 2000000,
        "decision_rounds_per_cell": 4, "maximum_mcp_calls_per_cell": 80,
        "budget_reallocation": False, "failed_attempt_replacement": False,
        "same_initial_information": True, "same_public_feedback_access": True,
        "ordinary_policy": "same actual model, adaptive read/probe/check/repair/keep decisions across four rounds",
        "ndu_policy": "same model proposals; exact original HIA-native scalar evaluator selects the continuation",
        "native_evaluator_sha256": a.NATIVE_BINARY_SHA256,
        "native_build_receipt_sha256": a.NATIVE_BUILD_SHA256,
        "recursive_ndu_utility_qualified": False,
        "native_advice_is_adoption_authority": False,
        "hidden_feedback": "one terminal qualification after irrevocable model adopt/keep decision; never returned to model",
        "initial_parent_classification": "complete independent private oracle; failed parent needs separately validated repair reference",
        "model_training_exposure": "unknown", "evaluator_prior_history_exposure": "not independently certified",
        "token_accounting": "retain all raw provider usage; conservative input+output+reasoning, cached input never subtracted",
        "unknown_or_excess_usage": "HOLD; retain all spent cost; no retry or replacement cell",
        "provider_request_admission": "HOLD until a verified bound on the largest in-flight request is registered",
        "product_scope": a.PRODUCT_SCOPE,
        "original_hia_11_tool_contract_changed": False,
        "money_unknown_is_zero": False, "whole_product_qualification": False}


def component_inventory():
    names = ["hia_maintenance_adapter.py", "hia_maintenance_isolation.py",
             "hia_maintenance_oracle_worker.py", "hia_maintenance_oracles.py",
             "hia_maintenance_materialize.py", "hia_maintenance_register.py"]
    return {name: a.digest(a.ordinary(HERE / name)) for name in names}


def controller(private, python):
    worker = HERE / "hia_maintenance_oracle_worker.py"
    return o.OracleController(private, a.digest(a.ordinary(private)), worker,
                             a.digest(a.ordinary(worker)), python, PYTHON_SHA256)


def freeze(args):
    started = time.monotonic_ns()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    selection_raw, public_raw, private_raw = map(a.ordinary, (args.selection, args.public, args.private))
    selection, public, private = map(a.strict_json, (selection_raw, public_raw, private_raw))
    predecessor = None
    if args.predecessor is not None:
        predecessor_raw = a.ordinary(args.predecessor, 4 << 20)
        a.require(a.digest(predecessor_raw) == a.hexsha(args.expected_predecessor_sha256), "original registration changed")
        predecessor = a.strict_json(predecessor_raw)
        a.require(predecessor["private_cases_sha256"] == a.digest(private_raw),
                  "a resumed cohort must keep every original private input and expected byte")
        old = predecessor["protocol"]
        a.require((old["model"], old["reasoning_effort"], old["cells"], old["tokens_per_cell"],
                   old["total_tokens"], old["decision_rounds_per_cell"], old["wall_seconds_per_cell"], old["cleanup_seconds"])
                  == (MODEL, "high", 16, 125000, 2000000, 4, 1800, 3), "resumption changed the original model or budget")
    selected = selection["resolved"]
    a.require([item["number"] for item in selected] == list(SELECTED), "historical cohort was changed or reordered")
    a.require(all(item["solution_patch_read"] is False for item in selected), "solution exposure predates registration")
    a.require(set(public["tasks"]) == set(private["tasks"]) == {item["task_id"] for item in selected},
              "public/private task inventory differs")
    # Store private cases separately from every model-visible project/source.
    a.write_new(output / "private-oracles.json", private_raw)
    a.write_new(output / "public-requirements.json", public_raw)
    a.write_new(output / "historical-selection.json", selection_raw)
    oracle = controller(output / "private-oracles.json", args.python)
    tasks = []
    for item in selected:
        task_id = item["task_id"]
        folder = args.parents / task_id
        manifest = a.strict_json(a.ordinary(folder / "source-manifest.json", 1 << 20))
        a.require(manifest["commit"] == item["parent_sha"], "materialized historical parent changed")
        inventory = [{k: row[k] for k in ("path", "sha256", "bytes", "mode")} for row in manifest["files"]]
        if predecessor is not None:
            prior = next(t for t in predecessor["tasks"] if t["task_id"] == task_id)
            a.require(prior["source_inventory"] == inventory
                      and prior["public_requirement"]["text"] == public["tasks"][task_id]["requirement"]
                      and prior["public_requirement"]["allowed_paths"] == public["tasks"][task_id]["allowed_paths"],
                      "resumption changed the original source or public requirement")
        source = (folder / "source").resolve(strict=True)
        a.verify_inventory(source, inventory)
        requirement = {"schema": "hepta.runtime.maintenance-requirement.v1", "task_id": task_id,
            "parent_commit": item["parent_sha"], "parent_tree": manifest["tree"],
            "parent_source_sha256": a.digest(inventory), "oracle_sha256": oracle.oracle_sha256,
            "protocol_sha256": a.digest(protocol()), "public": public["tasks"][task_id],
            "allowed_existing_symbols": SYMBOLS[task_id],
            "new_helpers_and_imports_allowed": True,
            "existing_unrelated_top_level_ast_must_be_preserved": True}
        a.require(set(requirement["public"]["allowed_paths"]) == set(SYMBOLS[task_id]), "patch scope changed")
        family, cases = oracle.cases(task_id, "qualification")
        a.require(family == public["tasks"][task_id]["family"], "oracle callable family differs")
        a.require(oracle.private["tasks"][task_id]["public"]
                  and all(type(c["timeout_s"]) is int and 0 < c["timeout_s"] <= 10 for c in cases),
                  "oracle bound is missing")
        tasks.append({"task_id": task_id, "source": str(source), "inventory": inventory,
                      "requirement": requirement, "requirement_sha256": a.digest(requirement),
                      "qualified_parent_classification": None})
    registration = {"schema": "hepta.runtime.real-maintenance-registration.v1",
        "frozen_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "frozen_unix_ns": time.time_ns(), "host": platform.node(), "platform": platform.platform(),
        "python": str(args.python.resolve(strict=True)), "python_sha256": PYTHON_SHA256,
        "components": component_inventory(), "protocol": protocol(), "tasks": tasks,
        "selection_sha256": a.digest(selection_raw), "public_requirements_sha256": a.digest(public_raw),
        "private_oracles_sha256": a.digest(private_raw), "oracle_sha256": oracle.oracle_sha256,
        "model_requests": 0, "solution_files_or_diffs_accessed": False,
        "predecessor_registration_sha256": args.expected_predecessor_sha256,
        "prior_preparation_evidence_retained": predecessor is not None,
        "resumption_change": "same original sources/cases/requirements/budgets; executable MCP binding and explicit preservation of unrelated AST",
        "source_materialization_costs_zero": False,
        "model_execution_admitted": False, "admission_blocker": "largest in-flight provider request bound is not yet verified"}
    a.save_new(output / "registration.json", registration)
    receipt = {"schema": "hepta.runtime.maintenance-freeze-receipt.v1",
        "registration_sha256": a.digest(a.ordinary(output / "registration.json", 4 << 20)),
        "private_oracles_sha256": a.digest(private_raw), "oracle_sha256": oracle.oracle_sha256,
        "wall_ns": time.monotonic_ns() - started, "model_requests": 0,
        "solution_source_access": False, "money": None}
    a.save_new(output / "freeze-receipt.json", receipt)
    return receipt


def load_registration(path, expected):
    raw = a.ordinary(path, 4 << 20)
    a.require(a.digest(raw) == a.hexsha(expected), "registration changed")
    value = a.strict_json(raw)
    a.require(value["schema"] == "hepta.runtime.real-maintenance-registration.v1"
              and value["protocol"] == protocol() and value["components"] == component_inventory(),
              "frozen protocol or executable observer changed")
    return value


def assess(args):
    value = load_registration(args.registration, args.expected_registration_sha256)
    folder = args.registration.parent
    oracle = controller(folder / "private-oracles.json", Path(value["python"]))
    a.require(oracle.oracle_sha256 == value["oracle_sha256"], "oracle authority changed")
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False, mode=0o700)
    started = time.monotonic_ns()
    rows = []
    for task in value["tasks"]:
        # Baseline assessment is recorded observer cost before either arm.
        # It does not grant either strategy additional feedback or a retry.
        result = oracle.run(task["task_id"], task["source"], task["inventory"], output / task["task_id"],
            phase="qualification", authority_sha256=task["requirement_sha256"],
            deadline_unix_ns=time.time_ns() + 1800 * 1_000_000_000)
        classification = ("KEEP" if result["passed"] else "REPAIR_REFERENCE_REQUIRED") if result["complete"] else "HOLD"
        row = {"task_id": task["task_id"], "parent_source_sha256": result["source_sha256"],
               "classification": classification, "complete": result["complete"], "passed": result["passed"],
               "failed_case_ids": [r["case_id"] for r in result["observations"] if not r.get("passed")],
               "oracle_receipt_sha256": a.digest(a.ordinary(output / task["task_id"] / "oracle-result.json", 4 << 20)),
               "wall_ns": result["wall_ns"]}
        rows.append(row); print(a.encoded(row).decode(), flush=True)
    report = {"schema": "hepta.runtime.maintenance-parent-assessment.v1",
        "registration_sha256": args.expected_registration_sha256, "rows": rows,
        "wall_ns": time.monotonic_ns() - started, "model_requests": 0,
        "all_parent_observations_complete": all(row["complete"] for row in rows),
        "all_adopt_keep_labels_complete": all(row["classification"] == "KEEP" for row in rows),
        "repair_references_still_required": any(row["classification"] == "REPAIR_REFERENCE_REQUIRED" for row in rows),
        "adopt_label_inferred_from_history": False, "money": None}
    a.save_new(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="operation", required=True)
    p = sub.add_parser("freeze")
    for name in ("selection", "public", "private", "parents", "python", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--predecessor", type=Path)
    p.add_argument("--expected-predecessor-sha256")
    p = sub.add_parser("assess")
    for name in ("registration", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--expected-registration-sha256", required=True)
    args = parser.parse_args()
    print(a.encoded(freeze(args) if args.operation == "freeze" else assess(args)).decode())


if __name__ == "__main__":
    main()
