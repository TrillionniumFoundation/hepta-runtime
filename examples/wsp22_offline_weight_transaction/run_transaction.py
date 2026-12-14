"""Offline native write -> actual forward/value gate -> automatic inverse.

This is a research controller for two already exposed finite worlds. It never
changes a live model or repository checkpoint. A rejected staged candidate is
kept for audit; the returned model is reconstructed from native inverse bytes.
The host performs semantic admission, complete forward and exact value checks.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import hashlib
import importlib
import json
import os
import struct
import sys
import time

for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[key] = "1"

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def save(path, value):
    with path.open("xb") as f:
        f.write(json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode() + b"\n")


def rebuild(base, head):
    values = struct.unpack("<196d", head)
    model = copy.deepcopy(base)
    for row in range(4):
        model["network"]["w2"][row] = list(values[row * 49:row * 49 + 48])
        model["network"]["b2"][row] = values[row * 49 + 48]
    return model


def validate_model(model, base, candidate_identity, record_count, cap, Actor, worlds, module):
    import numpy as np
    if sha(encode(model)) != candidate_identity:
        raise ValueError("whole checkpoint differs after native write and serialization")
    expected = copy.deepcopy(model)
    expected["network"]["w2"][:3] = copy.deepcopy(base["network"]["w2"][:3])
    expected["network"]["b2"][:3] = copy.deepcopy(base["network"]["b2"][:3])
    if encode(expected) != encode(base):
        raise ValueError("fields outside Q147 changed")
    old = np.c_[np.asarray(base["network"]["w2"], dtype=np.float64),
                np.asarray(base["network"]["b2"], dtype=np.float64)]
    new = np.c_[np.asarray(model["network"]["w2"], dtype=np.float64),
                np.asarray(model["network"]["b2"], dtype=np.float64)]
    exact_squared = sum(((F(float(y)) - F(float(x))) ** 2
                         for x, y in zip(old[:3].ravel(), new[:3].ravel())), F(0))
    cap_pass = exact_squared <= cap * cap
    actor = Actor(model)
    world_records = []
    negative_count = 0
    for world in worlds:
        rows = np.asarray([actor.predict(world["public"], state)["q"] for state in world["states"]])
        if rows.shape != (len(world["states"]), 6) or not np.isfinite(rows).all():
            raise ArithmeticError("nonfinite or malformed full forward")
        selected = np.argmax(np.where(world["masks"], rows, -np.inf), axis=1).astype(np.int64)
        local = [world["action_map"][i].index(int(a)) for i, a in enumerate(selected)]
        baseline = [world["action_map"][i].index(int(a)) for i, a in enumerate(world["baseline_actions"])]
        evaluations = {}
        for law, point in world["points"].items():
            report = module.follow.value_report(point, world["raw"][law], local, baseline, world["action_map"])
            negative_count += report["all_state_negative_count"]
            evaluations[law] = report
        world_records.append(dict(world_id=world["public"]["id"], states=len(selected),
            action_changes=int(np.count_nonzero(selected != world["baseline_actions"])),
            action_hash=sha(selected.tobytes()), evaluations=evaluations))
    return dict(accepted=bool(cap_pass and negative_count == 0),
        exact_cap_squared_passed=bool(cap_pass), exact_squared_norm=str(exact_squared),
        complete_original_forward=True, actual_changed_words=record_count,
        summed_negative_state_law_pairs=negative_count, worlds=world_records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-root", type=Path, required=True)
    parser.add_argument("--private-out", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=HERE / "RESULTS.json")
    args = parser.parse_args()
    start_cpu, start_wall = time.process_time(), time.perf_counter()
    protocol_bytes = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    audit_root, private = args.audit_root.resolve(), args.private_out.resolve()
    if private.exists() or private.is_relative_to(HERE.parents[1]) or args.report.exists():
        raise ValueError("create-only private directory must be outside this repository; report must be new")
    for name, digest in protocol["audit_source_sha256"].items():
        if sha((audit_root / name).read_bytes()) != digest:
            raise ValueError("audit source drift: " + name)
    native_dir = HERE.with_name("wsp18_native_word_patch")
    qual = json.loads((native_dir / "evidence/qualification.json").read_bytes())
    if qual["status"] != "pass" or qual["native_image_sha256"] != protocol["source"]["native_image_sha256"]:
        raise ValueError("unqualified native patch")
    for name, digest in qual["source_sha256"].items():
        if sha((native_dir / name).read_bytes()) != digest:
            raise ValueError("qualified patch source drift: " + name)
    sys.path.insert(0, str(native_dir))
    from qualify import NativePatch, head_bytes, patch, unpack_words
    engine = NativePatch(native_dir / "target/r1")
    if engine.receipt["build"]["artifact_sha256"] != protocol["source"]["native_image_sha256"]:
        raise ValueError("unexpected native executable identity")
    transport = HERE.with_name("wsp19_checkpoint_research") / "neuron/fresh_compile_holdout_v3"
    sys.path.insert(0, str(transport))
    from apply_weight_program import apply_program
    programs_bytes = (transport / "PATCH_PROGRAMS.json").read_bytes()
    if sha(programs_bytes) != protocol["source"]["patch_programs_sha256"]:
        raise ValueError("frozen parameter program drift")
    programs = json.loads(programs_bytes)["programs"]
    original_path = audit_root / "fit53_historical/value_edit/inputs/fit_53_A.json.gz"
    original_gzip = original_path.read_bytes()
    original_raw = gzip.decompress(original_gzip)
    if sha(original_raw) != protocol["source"]["raw_A_sha256"]:
        raise ValueError("baseline raw identity differs")
    base = json.loads(original_raw)
    if sha(encode(base)) != protocol["source"]["canonical_A_sha256"]:
        raise ValueError("baseline complete canonical identity differs")
    base_head = head_bytes(base)
    sys.path.insert(0, str(audit_root / "guard_weight_compile"))
    module = importlib.import_module("run_compile")
    ctx = module.audit.p.load_context(module.audit.SOURCE / "vendor/frozen_joint")
    Actor = module.actual_policy_class(ctx)
    previous = json.loads((audit_root / "robust_law_followup/RESULTS.json").read_bytes())
    schedules = json.loads((audit_root / "fresh_law_audit/FRESH_SCHEDULES.json").read_bytes())
    by_id = {item["public"]["id"]: item["public"] for item in schedules}
    worlds = [module.prepare_world(ctx, Actor, base, by_id[row["world_id"]], row) for row in previous["worlds"]]
    if len(worlds) != 2 or sum(len(w["states"]) for w in worlds) != 1004:
        raise ValueError("old-state support differs")
    if any(w["baseline_arithmetic_action_mismatches"] for w in worlds):
        raise ValueError("baseline actual forward differs from bound old profile")
    private.mkdir(parents=True, exist_ok=False)
    save(private / "RUN_STARTED.json", dict(protocol_sha256=sha(protocol_bytes),
        script_sha256=sha(Path(__file__).read_bytes()), utc=datetime.datetime.now(datetime.timezone.utc).isoformat()))
    reports, calls = [], 0
    for case in protocol["cases"]:
        expected, _receipt = apply_program(base, programs[case["program"]])
        expected_head = head_bytes(expected)
        records = [(i, x, y) for i, (x, y) in enumerate(zip(unpack_words(base_head), unpack_words(expected_head))) if x != y]
        if any(i >= 147 for i, _, _ in records):
            raise ValueError("prohibited head word")
        directory = private / case["name"]
        directory.mkdir(exist_ok=False)
        phases = ["source_bound", "candidate_program_admitted"]
        staged_head = engine.apply(base_head, patch(records)); calls += 1
        phases.append("hia_candidate_written")
        native_model = rebuild(base, staged_head)
        (directory / "staged_candidate.json").write_bytes(encode(native_model))
        accepted, validation, validation_error = False, None, None
        try:
            # Even a validator failure after a successful native write must
            # enter the same rollback path; this declared case tests that path.
            if case["inject_validator_error"]:
                raise RuntimeError("declared validator-error workflow control")
            validation = validate_model(json.loads(encode(native_model)), base,
                programs[case["program"]]["result_canonical_sha256"], len(records),
                F(protocol["cap"]), Actor, worlds, module)
            accepted = validation["accepted"]
            phases.append("quality_accepted" if accepted else "quality_rejected")
        except Exception as exc:
            validation_error = dict(type=type(exc).__name__, message=str(exc))
            phases.append("validation_exception")
        if accepted:
            returned_head = staged_head
            status = "accepted_isolated_artifact"
        else:
            phases.append("automatic_native_inverse_started")
            returned_head = engine.apply(staged_head, patch([(i, y, x) for i, x, y in records])); calls += 1
            if returned_head != base_head or encode(rebuild(base, returned_head)) != encode(base):
                raise ArithmeticError("automatic inverse failed: staged artifact requires quarantine")
            phases.append("all_parent_bytes_restored")
            status = "rolled_back_validation_exception" if validation_error else "rolled_back_quality_rejection"
        returned_model = rebuild(base, returned_head)
        (directory / "returned_model.json").write_bytes(encode(returned_model))
        report = dict(name=case["name"], status=status, expected=case["expected"],
            expected_outcome_matched=status == case["expected"], phases=phases,
            declared_exception_control=case["inject_validator_error"], actual_changed_words=len(records),
            staged_canonical_sha256=sha(encode(native_model)), returned_canonical_sha256=sha(encode(returned_model)),
            returned_head_sha256=sha(returned_head), parent_head_sha256=sha(base_head),
            returned_all_196_head_words_equal_parent=returned_head == base_head,
            returned_whole_canonical_model_equal_parent=encode(returned_model) == encode(base),
            automatic_native_inverse_used=not accepted, validation=validation, validation_error=validation_error,
            rejected_staged_artifact_retained_for_audit=not accepted, no_live_pointer=True)
        save(directory / "TRANSACTION.json", report)
        reports.append(report)
    if original_path.read_bytes() != original_gzip:
        raise ArithmeticError("input checkpoint mutated")
    result = dict(schema="wsp22-offline-transaction-result-v1", status="pass" if all(r["expected_outcome_matched"] for r in reports) else "fail",
        protocol_sha256=sha(protocol_bytes), script_sha256=sha(Path(__file__).read_bytes()),
        native_image_sha256=protocol["source"]["native_image_sha256"], successful_native_calls=calls,
        full_source_checkpoint_unchanged=True, cases=reports, boundary=protocol["boundary"],
        total_cpu_seconds=time.process_time()-start_cpu, total_wall_seconds=time.perf_counter()-start_wall)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    save(args.report, result)
    print(json.dumps(dict(status=result["status"], successful_native_calls=calls,
        cases=[dict(name=r["name"],status=r["status"]) for r in reports])))
    if result["status"] != "pass":
        raise RuntimeError("frozen workflow expectations were not met; result retained")


if __name__ == "__main__":
    main()
