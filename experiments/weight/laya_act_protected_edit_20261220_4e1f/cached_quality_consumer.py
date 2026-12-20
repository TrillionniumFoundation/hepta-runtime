#!/usr/bin/env python3
"""Retrospective cached ACT gate using the unchanged qualified native owner.

No model, norm evaluator, artifact publisher, journal or tensor kernel is added.
Cached original recommendations and labels determine cost. Rejected edits use
the actual returned artifact_id for native restore. Passing artifacts stay isolated.
"""
from __future__ import annotations
import argparse
import base64
from fractions import Fraction
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time
import types

SOURCE_SHA = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
CANDIDATE_SHA = "b8ed910f31b153e3de09efb87e095b368be866986718d392c349084aa737fef5"
HELPER_SHA = "b9cdb95d6fd796723d499f076859b8f543e2587aca84c0f143168be4ced72f5f"
OBJECTIVE_SHA = "d2ad754a6b95552c51690a3ee5a1836099c48908ee63bbdcae9c01dd3ec8daa2"
PROFILE_ID = "dde97cdc565f3e5b976fb4c2768a7dd15ea678dd0faa8dbba1520160912f82ed"
CACHE_PINS = {
 "RESULT.json": "ec669f9b5606550f7153fb6c0b25dc043fda536be185a59b3fd130fa9ca9cabb",
 "DETAILS.private.json": "2291b2e6433187b1b7473c6ad4726db6aee768cc213942d6daabc8935a7d05dd",
 "FROZEN_INPUTS.json": "8d9af71c4cd5316121ec024d74f35006132ab36be23296632c6662c6c2abc5c6",
 "capture.private.json.gz": "36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2",
 "SOURCE_BINDINGS.json": "82dbe108d5957c253f5d198e55859bb361ef6ba235c5fdb31708ac57ce199b52",
 "MANIFEST.json": "1616fd793dd7328364d0c854152231712320af3f6299ee05389c7f5a0913d8ac",
 "candidate_manifest.private.json": "4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9",
 "original_config.private.json": "ffde1187e1fc0d28c893328920ae0f6a6a70615adad51fadcdfc85287bd54527",
}
MAX_CALLS, CALL_TIMEOUT, TOTAL_SECONDS = 2, 20, 90
RECOMMENDATIONS = {"RESEARCH_ONLY_ACT_CANDIDATE", "ESCALATE_RESEARCH_ONLY",
 "ESCALATE_OOD_ACTION_LOGIT_SHIFT", "ESCALATE_ONLY_NO_BALANCED_TRAINING"}

def load_helper(spec):
    raw = Path(spec["path"]).read_bytes()
    if spec["sha256"] != HELPER_SHA or hashlib.sha256(raw).hexdigest() != HELPER_SHA:
        raise ValueError("original helper identity")
    module = types.ModuleType("authenticated_original_native_helper")
    module.__file__ = spec["path"]
    exec(compile(raw, spec["path"], "exec"), module.__dict__)
    module.pinned(spec, 262144)
    return module

def fraction_record(v):
    return {"numerator": str(v.numerator), "denominator": str(v.denominator), "approximate": float(v)}

def candidate_plan(h, source, candidate):
    h.need(h.sha(source) == SOURCE_SHA and h.sha(candidate) == CANDIDATE_SHA, "protected identities")
    old, origin, header = h.parse_adapter(source)
    new, new_origin, new_header = h.parse_adapter(candidate)
    h.need(old == new and origin == new_origin and header == new_header
           and source[:origin] == candidate[:origin], "unchanged adapter layout")
    rebuilt, members, budgets, total = bytearray(source), [], [], Fraction()
    for name in sorted(old):
        start, end = old[name]["data_offsets"]
        left, right = source[origin+start:origin+end], candidate[origin+start:origin+end]
        if name not in h.ACT_NAMES:
            h.need(left == right, "unlisted scorer word changed")
            continue
        edits, square = [], Fraction()
        for index in range(len(left)//4):
            a, b = left[4*index:4*index+4], right[4*index:4*index+4]
            if a != b:
                edits.append({"index": index, "expected_hex": a.hex(), "replacement_hex": b.hex()})
                square += (h.exact_value(b)-h.exact_value(a))**2
                at = origin+start+4*index
                rebuilt[at:at+4] = b
        h.need(len(edits) == (64 if name == h.ACT_NAMES[0] else 2), "protected edit count")
        report = h.budget(square, len(edits))
        members.append({"tensor_name": name, "edits": edits, "maximum_update_l2_norm": report["maximum_update_l2_norm"]})
        budgets.append({"tensor_name": name, **report})
        total += square
    h.need(bytes(rebuilt) == candidate and len(members) == 2, "complete protected reconstruction")
    return members, {"member_budgets": budgets, "global_budget": h.budget(total, 66),
                    "tensor_map_sha256": h.sha(header), "factor_word_budget_is_effective_BA_budget": False}

def recompute_cost(rows, recommendations):
    if len(rows) != len(recommendations):
        raise ValueError("recommendation order/length")
    correct, wrong, escalated = 0, 0, 0
    for row, rec in zip(rows, recommendations):
        if rec not in RECOMMENDATIONS:
            raise ValueError("unknown original recommendation")
        if row["kind"] != "ACT":
            continue
        if type(row["parent_correct"]) is not bool:
            raise ValueError("ACT correctness label type")
        if rec == "RESEARCH_ONLY_ACT_CANDIDATE":
            if row["parent_correct"]: correct += 1
            else: wrong += 1
        else: escalated += 1
    count = correct+wrong+escalated
    if count == 0: raise ValueError("no ACT rows")
    return {"mean": Fraction(6*wrong+escalated, 2*count), "rows": count,
            "correct_accept": correct, "incorrect_accept": wrong,
            "escalate": escalated, "ACT_count": correct+wrong}

def verify_cache(h, p, source, candidate):
    """Authenticate original cache; no model or norm recomputation occurs."""
    pins, raw = p["cache"], {}
    h.need(set(CACHE_PINS).issubset(pins), "missing cache inputs")
    for name, expected in CACHE_PINS.items():
        h.need(pins[name]["sha256"] == expected, "unexpected cache hash: "+name)
        raw[name] = h.pinned(pins[name], 2*1024*1024)
    result, detail = h.decoded(raw["RESULT.json"]), h.decoded(raw["DETAILS.private.json"])
    frozen, binding = h.decoded(raw["FROZEN_INPUTS.json"]), h.decoded(raw["SOURCE_BINDINGS.json"])
    original, files = detail["original_runtime_binding"], frozen["original_runtime"]["sources"]
    h.need(set(pins) == set(CACHE_PINS) | {"sources/"+n for n in files}, "exact cache file set")
    h.need(len(files) == 5 and binding["source_files"] == files, "five original deployed sources")
    for filename, expected in files.items():
        pin = pins["sources/"+filename]
        h.need(pin["sha256"] == expected, "source pin disagreement")
        h.pinned(pin, 131072)
        record = original["sources"][filename[:-3]]
        h.need(record["sha256"] == expected and record["original_bytes_executed"] is True, "original executed source")
    h.need(result["schema"] == "hepta.laya-act.torch-four-arm-validation.v1"
           and result["passed"] is True and result["test_count"] == 20 and result["test_skips"] == 0, "Torch qualification")
    h.need(result["details_sha256"] == CACHE_PINS["DETAILS.private.json"]
           and result["manifest_sha256"] == detail["manifest_sha256"] == CACHE_PINS["FROZEN_INPUTS.json"], "RESULT/DETAILS/freeze chain")
    h.need(result["capture_sha256"] == CACHE_PINS["capture.private.json.gz"]
           and result["full_global_budget_verified"] is True and result["original_deployment_source_bound"] is True
           and result["original_inference_function_executed"] is True, "original evaluation coverage")
    h.need(detail["source_recheck"]["source_and_profile_paths_still_match_frozen_sha256"] is True, "original recheck")
    config = h.decoded(raw["original_config.private.json"])
    metadata = h.decoded(raw["candidate_manifest.private.json"])
    profile = config["profile"]
    h.need(profile == metadata["profile"] and config["objective"] == metadata["objective"], "original config/candidate mismatch")
    # Original integrity.digest hashes canonical JSON WITHOUT a trailing newline.
    h.need(h.sha(h.encoded(config["objective"])[:-1]) == OBJECTIVE_SHA
           and original["candidate_objective_digest"] == original["config_objective_digest"] == OBJECTIVE_SHA, "objective identity")
    h.need(original["candidate_manifest_sha256"] == result["candidate_manifest_sha256"] == CACHE_PINS["candidate_manifest.private.json"]
           and original["config_sha256"] == CACHE_PINS["original_config.private.json"], "metadata chain")
    h.need(original["profile_id"] == result["original_action_profile_id"] == binding["action_profile_id"]
           == frozen["original_runtime"]["action_profile_id"] == PROFILE_ID, "action profile identity")
    h.need(profile["action_cost_wrong"] == 3.0 and profile["action_cost_escalate"] == .5
           and profile["action_target_is_trade_permission"] is False, "cost/trade semantics")
    h.need(profile["per_layer_relative_limit"] == .005 and profile["global_relative_limit"] == .0025, "full-model profile limits")
    snapshot = h.decoded(raw["MANIFEST.json"])
    h.need(original["snapshot"]["manifest_sha256"] == CACHE_PINS["MANIFEST.json"] and len(snapshot["tensors"]) == 9, "snapshot provenance")
    for tensor in snapshot["tensors"]:
        h.need({k:tensor[k] for k in ("bytes", "shape", "sha256")} == original["snapshot"]["tensors"][tensor["name"]], "snapshot descriptor")
    capture_raw = gzip.decompress(raw["capture.private.json.gz"])
    h.need(len(capture_raw) <= 2*1024*1024, "capture size")
    capture, ci = h.decoded(capture_raw), detail["capture_identity"]
    rows = capture["rows"]
    h.need(h.sha(capture_raw) == ci["json_sha256"] and h.sha(h.encoded(rows)) == ci["row_order_sha256"], "capture JSON/row-order identity")
    h.need(ci["input_sha256"] == CACHE_PINS["capture.private.json.gz"]
           and ci["head_manifest_sha256"] == capture["head_manifest_sha256"] == CACHE_PINS["MANIFEST.json"], "capture provenance")
    h.need(len(rows) == 72 and [r["index"] for r in rows] == list(range(72))
           and sum(r["kind"] == "ACT" for r in rows) == 40 and sum(r["kind"] == "PRICE" for r in rows) == 32, "ACT40/PRICE32 order")
    hidden = base64.b64decode(capture["hidden_f32le_b64"], validate=True)
    logits = base64.b64decode(capture["logits_f32le_b64"], validate=True)
    h.need(len(hidden) == 72*256*4 and h.sha(hidden) == ci["hidden_sha256"]
           and len(logits) == 72*2*4 and h.sha(logits) == ci["logits_sha256"], "capture arrays")
    h.need(len(capture["source_record_hashes"]) == 72, "source record count")
    for index, rec in enumerate(capture["source_record_hashes"]):
        h.need(h.sha(hidden[index*1024:(index+1)*1024]) == rec["hidden_sha256"]
               and h.sha(logits[index*8:(index+1)*8]) == rec["logits_sha256"], "row cache alignment")
    h.need(base64.b64decode(capture["latest_adapter_safetensors_b64"], validate=True) == source
           and h.sha(source) == SOURCE_SHA and h.sha(candidate) == CANDIDATE_SHA, "adapter/cache binding")
    h.need(frozen["files"]["inputs/source.safetensors"]["sha256"] == SOURCE_SHA
           and frozen["files"]["inputs/direct_protected.safetensors"]["sha256"] == CANDIDATE_SHA, "frozen candidate identities")
    summaries = {a["arm"]: a for a in result["arms"]}
    arms, protected_words = {}, {}
    for name, expected in (("noop", SOURCE_SHA), ("direct_protected", CANDIDATE_SHA)):
        a, summary = detail["arms"][name], summaries[name]
        h.need(a["candidate_sha256"] == summary["candidate_sha256"] == expected, "arm identity")
        h.need(a["global_budget_complete"] is True and a["original_norm_report_executed"] is True, "original complete norm execution")
        norm = a["original_norm_report"]
        h.need(norm["basis"] == "EFFECTIVE_PRETRAINED_WEIGHT_NOT_LORA_FACTOR_NORM"
               and set(norm["layers"]) == {"scorer.1", "scorer.3", "act_head.2"}, "three-layer norm scope")
        values = [norm["global_relative_l2"]] + [n["relative_l2"] for n in norm["layers"].values()]
        h.need(all(isinstance(x, (int, float)) and math.isfinite(x) and x >= 0 for x in values), "norm finiteness")
        within = norm["global_relative_l2"] <= profile["global_relative_limit"] and all(
            v["relative_l2"] <= profile["per_layer_relative_limit"] for v in norm["layers"].values())
        h.need(within == norm["within_profile"] == summary["original_within_profile"]
               and norm["global_relative_l2"] == summary["original_global_relative_l2"], "original budget consistency")
        decision, inference = a["decisions"], a["decisions"]["inference"]
        h.need(decision["original_v2_action_inference_executed"] is True and decision["PRICE_labels_used"] is False
               and inference["frozen_profile_id"] == PROFILE_ID and inference["model_or_trade_permission"] is False, "original inference semantics")
        costs = recompute_cost(rows, inference["recommendations"])
        h.need(costs["rows"] == decision["rows"] == 40 and costs["ACT_count"] == decision["ACT_count"] == summary["ACT_count"]
               and float(costs["mean"]) == decision["mean_cost"] == summary["mean_cost"], "recomputed cost mismatch")
        words = bytes.fromhex(a["unmerged_logits_f32le_hex"])
        h.need(len(words) == 576 and a["independent_Torch_graph_vs_original_class"]["word_mismatches"] == 0, "original two-linear F32 coverage")
        protected_words[name] = b"".join(words[8*i:8*(i+1)] for i,r in enumerate(rows) if r["kind"] == "PRICE")
        arms[name] = {**costs, "budget_passed": within, "original_global_relative_l2": norm["global_relative_l2"]}
    left, right = protected_words["noop"], protected_words["direct_protected"]
    mismatches = sum(left[i:i+4] != right[i:i+4] for i in range(0, len(left), 4))
    h.need(len(left) == len(right) == 256 and mismatches == detail["arms"]["direct_protected"]["protected_ACT_outputs_on_PRICE_inputs"]["word_mismatches"]
           == summaries["direct_protected"]["protected_word_mismatches"], "actual protected words")
    return {"arms": arms, "protected_word_mismatches": mismatches, "protected_words_compared": 64,
            "protected_PRICE_inputs": 32, "row_order_sha256": ci["row_order_sha256"], "cache_cost_rows_recomputed": 80,
            "new_model_calls": 0, "norm_recomputations": 0, "fresh_holdout_rows": 0}

def quality_decision(cache):
    baseline, candidate = cache["arms"]["noop"], cache["arms"]["direct_protected"]
    same_rows = candidate["rows"] == baseline["rows"] and candidate["rows"] > 0
    strict = candidate["mean"] < baseline["mean"]
    protected = cache["protected_word_mismatches"] == 0
    budget = candidate["budget_passed"] and baseline["budget_passed"]
    accepted = same_rows and strict and protected and budget
    return {"decision": "KEEP_ISOLATED_ARTIFACT_ONLY" if accepted else "REJECT_AND_RESTORE",
            "same_nonempty_ACT_rows": same_rows, "strict_cost_improvement": strict,
            "protected_output_words_unchanged": protected, "original_full_budget_passed": budget,
            "noop_cost": fraction_record(baseline["mean"]), "candidate_cost": fraction_record(candidate["mean"]),
            "ACT_rows": candidate["rows"], "computed_from_cached_original_recommendations_and_labels": True,
            "cached_quality_admission_flag_used": False, "retrospective_exposed_cache": True,
            "new_model_calls": 0, "norm_recomputations": 0, "fresh_holdout_rows": 0,
            "production_eligible": False, "trade_permission": False}

def cache_receipt(cache):
    return {**cache, "arms": {name: {**arm, "mean": fraction_record(arm["mean"])}
                              for name, arm in cache["arms"].items()}}

def dependency_document(p):
    return {"schema": "hepta.act.cached-consumer-dependencies.v1", "owner": p["owner"],
            "qualification": p["owner_qualification"], "profile": p["profile"], "kernel": p["kernel"],
            "helper": p["helper"], "consumer_sha256": p["consumer_sha256"], "cache": p["cache"],
            "quality_policy": "STRICT_CACHED_COST_IMPROVEMENT_AND_WORD_PROTECTION_AND_ORIGINAL_FULL_BUDGET"}

def identity(h, p, factors):
    return {"code_sha256": CACHE_PINS["SOURCE_BINDINGS.json"], "tensor_map_sha256": factors["tensor_map_sha256"],
            "data_manifest_sha256": CACHE_PINS["capture.private.json.gz"], "objective_sha256": OBJECTIVE_SHA,
            "dependency_manifest_sha256": h.sha(h.encoded(dependency_document(p)))}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    started = time.monotonic()
    # Authenticate protocol before executing its pinned original helper.
    protocol_raw = args.protocol.read_bytes()
    if len(protocol_raw) > 65536 or hashlib.sha256(protocol_raw).hexdigest() != args.protocol_sha256:
        raise ValueError("protocol pin")
    tentative = json.loads(protocol_raw)
    h = load_helper(tentative["helper"])
    p = h.decoded(h.regular(args.protocol.absolute(), 65536))
    h.need(p == tentative and h.sha(h.encoded(p)) == args.protocol_sha256, "canonical immutable protocol")
    h.need(p["schema"] == "hepta.act.cached-quality-consumer.protocol.v1", "protocol schema")
    h.need(h.sha(h.regular(Path(__file__).absolute(), 262144)) == p["consumer_sha256"], "consumer self pin")
    h.need(p["maximum_owner_calls"] == MAX_CALLS and p["per_call_timeout_seconds"] == CALL_TIMEOUT
           and p["total_soft_seconds"] == TOTAL_SECONDS, "fixed call budget")
    source, candidate = h.pinned(p["source"], 16384), h.pinned(p["candidate"], 16384)
    members, factors = candidate_plan(h, source, candidate)
    cache = verify_cache(h, p, source, candidate)
    owner = h.pinned(p["owner"])
    profile = h.decoded(h.pinned(p["profile"], 65536))
    h.pinned(p["kernel"], 16*1024*1024)
    h.need(profile["kernel_sha256"] == p["kernel"]["sha256"], "profile kernel binding")
    q = h.decoded(h.pinned(p["owner_qualification"], 65536))
    h.need(q.get("ok") is True and q.get("owner_sha256") == h.sha(owner) and q.get("owner_calls") == 12
           and q.get("native_output_consumed") is True and q.get("exact_native_reverse_verified") is True
           and q.get("same_request_retries_preserve_artifact_identity") is True, "qualified owner required")
    ident = identity(h, p, factors)
    h.need(p["identity"] == ident and set(ident) == h.IDENTITY_FIELDS, "five identity fields")
    if not args.execute:
        # No output directory or native call is created by read-only preflight.
        print(json.dumps({"status": "PREFLIGHT_ONLY", "owner_calls": 0,
                          "cache": cache_receipt(cache), "factors": factors}, sort_keys=True))
        return
    out = Path(p["output_directory"])
    h.need(out.is_absolute() and out.parent.resolve(strict=True) == Path(p["allowed_output_parent"]).resolve(strict=True), "isolated output parent")
    out.mkdir(mode=0o700, exist_ok=False)
    h.write_new(out/"FROZEN.json", {"schema": "hepta.act.cached-quality-freeze.v1", "protocol_sha256": args.protocol_sha256,
                "consumer_sha256": p["consumer_sha256"], "identity": ident, "factor_budgets": factors,
                "scope": "RETROSPECTIVE_EXPOSED_CACHE_NO_NEW_MODEL", "maximum_owner_calls": 2})
    h.write_new(out/"DEPENDENCIES.json", dependency_document(p))
    h.write_new(out/"CACHE_VERIFICATION.json", cache_receipt(cache))
    config = {"state_dir": str(out/"owner-state"), "controller_workspace_roots": [str(Path(p["source"]["path"]).parent)],
              "hosts": {"fixture": {"ssh_target": "unused-never-contacted", "remote_state_dir": str(out/"unused-host-state"),
                                    "allow_execute": False, "allow_write": False}}}
    config_path = out/"runtime-config.json"
    config_pin = h.write_new(config_path, config)
    fixed_pins = [p[k] for k in ("owner", "owner_qualification", "profile", "kernel", "source", "candidate", "helper")]
    fixed_pins += list(p["cache"].values())
    transcript = []

    def immutable():
        for pin in fixed_pins:
            h.pinned(pin)
        h.need(h.sha(h.regular(config_path, 65536)) == config_pin["sha256"], "config changed")
        h.need(h.regular(Path(p["source"]["path"]), 16384) == source, "source changed")
        h.need(h.sha(h.regular(Path(__file__).absolute(), 262144)) == p["consumer_sha256"], "consumer changed")

    def call(label, request):
        h.need(len(transcript) < MAX_CALLS and time.monotonic()-started < TOTAL_SECONDS-CALL_TIMEOUT, "call budget")
        immutable()
        raw = h.encoded(request)
        h.write_new(out/"calls"/(label+".request.json"), raw)
        argv = [p["owner"]["path"], str(config_path), p["profile"]["path"], p["profile"]["sha256"], p["kernel"]["path"]]
        receipt = {"label": label, "argv": argv, "request_sha256": h.sha(raw), "attempted": True}
        transcript.append(receipt)
        tick = time.monotonic()
        try:
            run = subprocess.run(argv, input=raw, capture_output=True, timeout=CALL_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            h.write_new(out/"calls"/(label+".stdout"), exc.stdout or b"")
            h.write_new(out/"calls"/(label+".stderr"), exc.stderr or b"")
            receipt.update(timeout=True, wall_seconds=time.monotonic()-tick)
            h.write_new(out/"calls"/(label+".receipt.json"), receipt)
            raise
        h.write_new(out/"calls"/(label+".stdout"), run.stdout)
        h.write_new(out/"calls"/(label+".stderr"), run.stderr)
        receipt.update(exit_code=run.returncode, stdout_sha256=h.sha(run.stdout), stderr_sha256=h.sha(run.stderr), wall_seconds=time.monotonic()-tick)
        h.write_new(out/"calls"/(label+".receipt.json"), receipt)
        immutable()
        h.need(run.returncode == 0, "owner exit failure")
        response = h.decoded(run.stdout)
        h.need(isinstance(response, dict) and response.get("ok") is True and isinstance(response.get("result"), dict), "owner response")
        return response["result"]

    def artifact(result, expected):
        h.need(isinstance(result.get("artifact_id"), str) and re.fullmatch(r"wc1_[0-9a-f]{64}", result["artifact_id"]), "returned cohort artifact identity")
        path = Path(result["artifact_path"])
        h.need(path.resolve(strict=True).is_relative_to((out/"owner-state"/"weight-artifacts-v1").resolve(strict=True)), "artifact containment")
        actual = h.regular(path, 16384)
        h.need(actual == expected and h.sha(actual) == result["sha256"], "complete native artifact bytes")
        for flag in ("source_modified", "incumbent_pointer_modified", "production_eligible", "behavior_evaluated"):
            h.need(result.get(flag) is False, "native isolation: "+flag)
        native = result["hia_patch"]
        h.need(native["ffi_return_word"] == 0 and native["batch_records"] == 66, "native 66-word output consumption")
        h.need(native["identity"]["profile_sha256"] == p["profile"]["sha256"], "native profile identity")
        h.check_native_budget(result["global_budget"], factors["global_budget"])
        manifest_path = Path(result["manifest_path"])
        h.need(manifest_path.resolve(strict=True).is_relative_to(path.parent.resolve(strict=True)), "native manifest containment")
        manifest = h.decoded(h.regular(manifest_path, 262144))
        h.need(manifest["request"]["identity"] == ident and len(manifest["member_budgets"]) == 2, "native manifest identity")
        for found, expected_budget in zip(manifest["member_budgets"], factors["member_budgets"]):
            h.check_native_budget(found, expected_budget)
        return {"artifact_id": result["artifact_id"], "sha256": h.sha(actual), "bytes": len(actual),
                "native_identity": native["identity"], "reused": result["reused"]}

    params = {"path": p["source"]["path"], "expected_sha256": SOURCE_SHA, "identity": ident,
              "members": members, "maximum_update_l2_norm": factors["global_budget"]["maximum_update_l2_norm"],
              "training": {"policy": "inference_only"}}
    params["request_id"] = h.sha(h.encoded({"domain": "hepta.act.cached-gate-patch.v1",
                                           "protocol_sha256": args.protocol_sha256, "params": params}))
    patch = {"op": "patch", "params": params}
    h.write_new(out/"PATCH_REQUEST.json", patch)
    forward, restored = None, None
    try:
        patched = call("01_patch", patch)
        forward = artifact(patched, candidate)
        h.need(patched["reused"] is False, "new isolated patch reused")
        # Only after native candidate byte identity is verified is its cached gate applied.
        gate = quality_decision(cache)
        gate.update(artifact_id=forward["artifact_id"], candidate_sha256=forward["sha256"],
                    source_sha256=SOURCE_SHA, protocol_sha256=args.protocol_sha256,
                    original_details_sha256=CACHE_PINS["DETAILS.private.json"])
        gate_pin = h.write_new(out/"GATE_DECISION.json", gate)
        if gate["decision"] == "REJECT_AND_RESTORE":
            restore = {"op": "restore", "params": {
                "request_id": h.sha(h.encoded({"domain": "hepta.act.cached-gate-reject-restore.v1",
                    "protocol_sha256": args.protocol_sha256, "artifact_id": patched["artifact_id"], "gate_sha256": gate_pin["sha256"]})),
                "artifact_id": patched["artifact_id"]}}
            h.write_new(out/"RESTORE_REQUEST.json", restore)
            back = call("02_quality_reject_restore", restore)
            restored = artifact(back, source)
            h.need(back["hia_patch"]["identity"] == patched["hia_patch"]["identity"] and back["reused"] is False, "native restore identity")
            status = "REJECTED_AND_NATIVE_RESTORED"
        else:
            status = "ACCEPTED_FOR_ISOLATED_RETENTION_ONLY"
        immutable()
        result = {"schema": "hepta.act.cached-quality-consumer.result.v1", "status": status,
                  "owner_calls": len(transcript), "source_sha256": SOURCE_SHA, "candidate_sha256": CANDIDATE_SHA,
                  "protocol_sha256": args.protocol_sha256, "consumer_sha256": p["consumer_sha256"],
                  "owner_sha256": p["owner"]["sha256"], "patch": forward, "restore": restored,
                  "gate": gate, "gate_sha256": gate_pin["sha256"],
                  "automatic_restore_triggered_by_computed_gate": restored is not None,
                  "complete_source_restored": restored is not None, "original_source_unchanged": True,
                  "complete_candidate_bytes_verified": True, "native_exact_factor_budgets_verified": True,
                  "cache_cost_rows_recomputed": cache["cache_cost_rows_recomputed"],
                  "protected_words_compared": 64, "protected_word_mismatches": cache["protected_word_mismatches"],
                  "new_model_calls": 0, "norm_recomputations": 0, "new_training_steps": 0,
                  "fresh_holdout_rows": 0, "new_publisher_or_journal_implementation": False,
                  "production_changed": False, "trade_permission": False, "wall_seconds": time.monotonic()-started}
        h.write_new(out/"RESULT.json", result)
        print(json.dumps(result, sort_keys=True))
    except BaseException as exc:
        h.write_new(out/"FAILED.json", {"status": "FAILED_PRESERVED_NO_BLIND_RETRY", "owner_calls_attempted": len(transcript),
                    "known_validated_forward": forward, "known_validated_restore": restored,
                    "exception_type": type(exc).__name__, "error": str(exc), "all_previous_requests_preserved": True,
                    "guessed_artifact_id": False, "production_changed_by_consumer": False})
        raise

if __name__ == "__main__":
    main()
