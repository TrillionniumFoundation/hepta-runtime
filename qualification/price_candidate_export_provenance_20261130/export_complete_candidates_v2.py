# SPDX-License-Identifier: Apache-2.0
"""Verify retained four-arm bytes and export all three proposals; no model execution."""
import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import time

EXPECTED = {
    "protocol_sha256": "112ff03acf945e64701133fc2fe45620e9d47944a5c7a447be81ca30e93184e2",
    "expected_payload_sha256": "0723878bb50d3be41ade2a8c9951cbc8d27f2c4d1f2947a52d85e8cac91ea779",
    "payload_sha256": "0723878bb50d3be41ade2a8c9951cbc8d27f2c4d1f2947a52d85e8cac91ea779",
    "input_manifest_sha256": "9eacbf7aad55bd97822691c907b8134fb80f1d555a001f9c3febe77df01a8830",
    "kernel_source_sha256": "d83e314c8f1bec705c3515bb22b81c298bf1c8abb908b941fd3bb40d2f5fd65b",
    "control_source_sha256": "030af38998e632839ec49a2f45755a6ce9d2f1753b41f88d6596d1d6b7bb0f63",
}
ARMS = ("RIDGE_SVD_BALL", "PGD_RIDGE128", "PGD_CE128")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON member")
        value[key] = item
    return value

def require(ok, message):
    if not ok:
        raise ValueError(message)

def put(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def finite_words(data, width):
    require(len(data) % width == 0, "whole finite words")
    format_code = "<f" if width == 4 else "<d"
    require(all(math.isfinite(item[0]) for item in struct.iter_unpack(format_code, data)), "finite retained numeric words")

def snapshot(value):
    require(value["dtype"] == "<f8" and value["shape"] == [768] and value["bytes"] == 6144, "fixed delta snapshot extent")
    raw = base64.b64decode(value["data_base64"], validate=True)
    require(len(raw) == 6144 and sha(raw) == value["sha256"], "delta retained bytes/hash")
    finite_words(raw, 8)
    return {"bytes": len(raw), "sha256": sha(raw)}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    start_cpu, start_wall = time.process_time(), time.monotonic()
    source = Path(args.input)
    require(source.is_file() and not source.is_symlink(), "regular retained result")
    require(source.stat().st_size <= 1048576, "bounded retained result")
    raw = source.read_bytes()
    require(sha(raw) == args.expected_sha256, "external collected result SHA")
    result = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    require(result["schema"] == "hepta-price-row-cloud-four-arm-result-v2", "result schema")
    require(result["status"] == "COMPLETED_NUMERIC_PROPOSALS_PENDING_ORIGINAL_F32_VALIDATION" and result["phase"] == "COMPLETE", "complete original four-arm result; incomplete prefix is preserved, never exported as complete")
    for key, value in EXPECTED.items():
        require(result[key] == value, "fixed source/input binding: " + key)
    require(result["actual_payload_decoded"] is True and result["actual_kernel_invocations"] == 1, "one actual fitting kernel")
    require(result["original_torch_model_or_hidden_calls"] == 0 and result["fresh_samples"] == 0 and result["entropy_draws"] == 0, "frozen cached input scope")
    require(result["no_candidate_chosen_by_quality"] is True, "no result-driven candidate selection")
    for scope in ("runtime",):
        pools = result[scope]["threadpools"]
        require(bool(pools) and all(type(p["num_threads"]) is int and p["num_threads"] == 1 for p in pools), "actual parent single-thread libraries")
    qualification = result["qualification"]
    controls = qualification["complete_result"]
    require(qualification["returncode"] == 0 and controls["status"] == "PASS" and len(controls["checks"]) == 9, "all nine manufactured control groups")
    require(controls["kernel_sha256"] == EXPECTED["kernel_source_sha256"] and controls["control_source_sha256"] == EXPECTED["control_source_sha256"], "executed qualification source bindings")
    require(all(controls[key] == 0 for key in ("actual_private_inputs_read", "actual_model_calls", "actual_fitting_calls")), "manufactured qualification scope")
    pools = controls["threadpools"]
    require(bool(pools) and all(type(p["num_threads"]) is int and p["num_threads"] == 1 for p in pools), "actual child single-thread libraries")
    controls_raw = json.dumps(controls, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    require(len(controls_raw) == qualification["result_bytes"] and sha(controls_raw) == qualification["result_sha256"], "complete original control bytes")
    require(math.isfinite(result["CPU_seconds"]) and 0 <= result["CPU_seconds"] <= 120, "combined parent and child CPU bound")
    require(math.isfinite(result["wall_seconds"]) and 0 <= result["wall_seconds"] <= 120, "observed main wall bound")
    require(0 <= qualification["child_CPU_seconds_including_imports"] <= result["CPU_seconds"], "child cost included")
    body = result["partial_or_complete_result"]
    require(set(body["arms"]) == {"KEEP", *ARMS}, "all four fixed arms exactly")
    require(body["all_predeclared_arms_returned_no_best_selection"] is True, "complete fixed arm report")
    for name, count in {"svd_calls": 1, "ridge_gradient_calls": 128, "ce_gradient_calls": 128, "metric_readouts": 9, "storage_diagnostic_readouts": 3, "new_original_model_or_hidden_calls": 0, "optimizer_hyperparameter_searches": 0, "randomness_or_entropy_calls": 0}.items():
        require(type(body["work"][name]) is int and body["work"][name] == count, "complete fixed work: " + name)
    keep = body["arms"]["KEEP"]
    require(keep["updates"] == 0 and set(keep["metrics_by_update"]) == {"0"}, "original KEEP retained")
    keep_delta = snapshot(keep["ideal_delta_f64"])
    fixed_B_raw = bytes.fromhex("5107e93b")
    require(struct.unpack("<f", fixed_B_raw)[0] == body["geometry"]["fixed_B"], "original fixed B word")
    require(sha(fixed_B_raw) == keep["stored_B_f32_le_sha256"], "KEEP fixed B exact SHA")
    prepared = []
    reports = {}
    for name in ARMS:
        arm = body["arms"][name]
        require(arm["status"] == "COMPLETE", "complete arm: " + name)
        if name == "RIDGE_SVD_BALL":
            require(arm["updates"] == 0 and arm["one_svd_closed_form_multiplier_solve"] is True, "fixed direct arm")
            deltas = {"solve": snapshot(arm["delta_f64"])}
            metrics = {"0": keep["metrics_by_update"]["0"], "solve": arm["metrics_after_solve"]}
        else:
            require(arm["updates"] == 128 and arm["completed_updates"] == 128 and arm["full_batch_examples"] == 32, "fixed complete gradient arm")
            require(set(arm["metrics_by_update"]) == {"0", "32", "128"}, "all frozen gradient milestones")
            require(set(arm["delta_f64_by_update"]) == {"0", "32", "128"} and arm["delta_f64_by_update"]["0"] == {"alias": "KEEP/ideal_delta_f64"}, "all retained update deltas")
            deltas = {step: snapshot(arm["delta_f64_by_update"][step]) for step in ("32", "128")}
            metrics = arm["metrics_by_update"]
        candidate = arm["stored_candidate"]
        data = base64.b64decode(candidate["A_f32_le_base64"], validate=True)
        require(candidate["A_shape"] == [1, 768] and candidate["A_bytes"] == 3072 and len(data) == 3072, "stored A extent")
        require(sha(data) == candidate["A_sha256"] and candidate["B_sha256_unchanged"] == sha(fixed_B_raw), "stored exact A/B")
        finite_words(data, 4)
        require(candidate["post_quantization_rescaling_or_selection"] is False and candidate["requires_original_torch_norm_and_tail_qualification"] is True, "pending original F32 validation scope")
        filename = name + ".A.f32le"
        prepared.append((filename, data))
        reports[name] = {"A_file": filename, "A_bytes": len(data), "A_sha256": sha(data), "B_sha256_unchanged": sha(fixed_B_raw), "metrics": metrics, "retained_delta_snapshots": deltas, "stored_A_ideal_f64_diagnostic": candidate["ideal_stored_row_f64_diagnostic"], "cpu_seconds": arm["cpu_seconds"], "wall_seconds": arm["wall_seconds"]}
        if "kkt" in arm:
            reports[name]["kkt"] = arm["kkt"]
    destination = Path(args.output)
    destination.mkdir(parents=False, exist_ok=False)
    put(destination / "ORIGINAL_RESULT.json", raw)
    for name, data in prepared:
        put(destination / name, data)
    receipt = {
        "schema": "hepta-price-row-complete-candidate-export-v2",
        "status": "COMPLETE_BYTES_VERIFIED_EXTERNAL_ATTESTATION_REQUIRED_PENDING_ORIGINAL_TORCH_VALIDATION",
        "original_result": {"bytes": len(raw), "sha256": sha(raw)},
        "frozen_bindings": EXPECTED, "KEEP": {"metrics": keep["metrics_by_update"]["0"], "A_sha256": keep["stored_A_f32_le_sha256"], "B_sha256": keep["stored_B_f32_le_sha256"], "delta": keep_delta},
        "all_three_candidates": reports, "geometry": body["geometry"], "svd": body["svd"], "work": body["work"],
        "controls": controls, "qualification_child_CPU_seconds": qualification["child_CPU_seconds_including_imports"],
        "total_parent_plus_child_CPU_seconds": result["CPU_seconds"], "worker_wall_seconds": result["wall_seconds"],
        "runtime": result["runtime"], "CPU_scope": result["CPU_scope"], "wall_scope": result["wall_scope"],
        "external_collector_or_provider_attestation_checked_by_this_script": False,
        "requires_external_verified_provider_binding_before_claiming_cloud_provenance": True,
        "this_script_does_not_independently_authenticate_provider_identity": True,
        "original_Torch_forward_calls_in_this_export": 0,
        "new_fitting_or_candidate_selection_in_this_export": 0,
        "export_CPU_seconds": time.process_time() - start_cpu, "export_wall_seconds": time.monotonic() - start_wall,
        "claims": "Existing 32-example training-cache F64 proposal comparison; no held-out/model-quality claim until all three stored A programs pass the unchanged original Torch norm and complete 72-row tail evaluation."
    }
    put(destination / "EXPORT_RESULT.json", (json.dumps(receipt, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())
    descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    print(json.dumps({"status": receipt["status"], "output": str(destination), "source_result_sha256": sha(raw), "all_three_A_sha256": {name: report["A_sha256"] for name, report in reports.items()}}, sort_keys=True))

if __name__ == "__main__":
    main()
