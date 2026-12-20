#!/usr/bin/env python3
"""Actual HIA quality gate with unchanged qualified cohort ownership.

Python's exact cached-cost predicate is an independent comparison. Native errors
reject explicitly; a Python fallback is never reported as a native execution.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import types

SOURCE_SHA="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
CANDIDATE_SHA="b8ed910f31b153e3de09efb87e095b368be866986718d392c349084aa737fef5"
CACHED_CONSUMER_SHA="8767b7c627181daf9145bdb6a571992646a580ac22c4b44a5d903b926d61209d"
DETAILS_SHA="2291b2e6433187b1b7473c6ad4726db6aee768cc213942d6daabc8935a7d05dd"
HIA_LIBRARY_SHA="e0771b2e10a8eff25718c12b8d1df6b331dbd1e63db0588986747801099d53be"
HIA_SOURCE_SHA="c957573d4e6d918c57600c3e40fa69f95e10ca1d36d15cca392e4e84adac64a4"
HIA_CORE_SHA="fac8a50d162b1d43070813b62d248917ab852379ca2995376f94734120a33475"
MAX_CALLS,CALL_TIMEOUT,TOTAL_SECONDS=2,20,90

def load_cached_consumer(spec):
    raw=Path(spec["path"]).read_bytes()
    if spec["sha256"]!=CACHED_CONSUMER_SHA or hashlib.sha256(raw).hexdigest()!=CACHED_CONSUMER_SHA:
        raise ValueError("frozen cache-validator source identity")
    c=types.ModuleType("authenticated_cached_quality_consumer");c.__file__=spec["path"]
    exec(compile(raw,spec["path"],"exec"),c.__dict__)
    return c

def dependency_document(p):
    return {"schema":"hepta.act.native-quality-dependencies.v2",
            **{k:p[k] for k in ("owner","owner_qualification","profile","kernel","helper","cached_consumer",
                                "consumer_sha256","cache","native_quality")},
            "policy":"ACTUAL_HIA_RETURN_WITH_INDEPENDENT_PYTHON_EXACT_COMPARISON",
            "guard_basis":"BOUND_CACHE_IDENTITIES_ORIGINAL_FULL_NORM_ACT_OUTPUT_WORDS"}

def identity(h,p,factors):
    return {"code_sha256":"82dbe108d5957c253f5d198e55859bb361ef6ba235c5fdb31708ac57ce199b52",
            "tensor_map_sha256":factors["tensor_map_sha256"],
            "data_manifest_sha256":"36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2",
            "objective_sha256":"d2ad754a6b95552c51690a3ee5a1836099c48908ee63bbdcae9c01dd3ec8daa2",
            "dependency_manifest_sha256":h.sha(h.encoded(dependency_document(p)))}

def verify_native_qualification(h,p):
    spec=p["native_quality"]
    h.need(set(spec)=={"library","source","core","qualification","validation","validation_protocol","runner"},"quality file-pin domain")
    raw={name:h.pinned(pin,65536) for name,pin in spec.items()}
    h.need(spec["library"]["sha256"]==HIA_LIBRARY_SHA and len(raw["library"])==13720
           and spec["source"]["sha256"]==HIA_SOURCE_SHA and spec["core"]["sha256"]==HIA_CORE_SHA,"exact HIA implementation")
    q,v=h.decoded(raw["qualification"]),h.decoded(raw["validation"])
    h.need(q["status"]=="INDEPENDENT_SMT_VALIDATED_AND_NATIVE_CASES_PASSED"
           and q["native_sha256"]==HIA_LIBRARY_SHA and q["source_sha256"]==HIA_SOURCE_SHA and q["core_sha256"]==HIA_CORE_SHA,"quality identities")
    h.need(q["validation_sha256"]==spec["validation"]["sha256"] and q["protocol_sha256"]==spec["validation_protocol"]["sha256"],"qualification chain")
    h.need(q["native_calls"]==q["case_count"]==len(q["cases"])==20 and all(x["passed"] is True and x["native"]==x["expected"] for x in q["cases"]),"20 original native cases")
    h.need(q["producer_modules_imported_by_independent_checker"] is False and v["ok"] is True and v["complete"] is True
           and v["status"]=="smt_validated" and v["validation_mode"]=="independent_supplied_bytes","independent supplied-image validation")
    h.need(v["subject"]["final_image_sha256"]==v["image_binding"]["final_image_sha256"]==HIA_LIBRARY_SHA
           and v["core_sha256"]==HIA_CORE_SHA and v["function"]==v["image_binding"]["entry_symbol"]=="act_quality_gate","validated image/entry")
    h.need(p["maximum_native_gate_calls"]==1 and p["native_gate_timeout_seconds"]==10,"one bounded native call")
    return {"native_sha256":HIA_LIBRARY_SHA,"qualification_sha256":spec["qualification"]["sha256"],
            "validation_sha256":spec["validation"]["sha256"],"independent_validation_consumed":True,
            "new_validation_runs":0,"old_native_cases_not_recounted":20,
            "external_guards_and_model_quality_proved_by_HIA":False}

def native_arguments(cache):
    b,c=cache["arms"]["noop"],cache["arms"]["direct_protected"]
    same=b["rows"]==c["rows"] and b["rows"]>0
    same=same and cache["row_order_sha256"]=="da3d799c8415bf0662a622c5290b8c9bda207635f7415fc2a911266613487d13"
    # Called only after the authenticated original verify_cache has succeeded.
    guards=int(same)|(2 if b["budget_passed"] and c["budget_passed"] else 0)|(4 if cache["protected_word_mismatches"]==0 else 0)
    args=[c["incorrect_accept"],c["escalate"],b["incorrect_accept"],b["escalate"],c["rows"],guards]
    if not all(type(x) is int and 0<=x<2**32 for x in args):raise ValueError("six actual u32 values")
    return args

def reconcile_native(c,cache,value,completed,error=None):
    ref=c.quality_decision(cache)
    expected=int(ref["decision"]=="KEEP_ISOLATED_ARTIFACT_ONLY")
    if completed and value in (0,1) and value!=expected and error is None:error="NATIVE_PYTHON_DISAGREEMENT"
    verified=completed and error is None and value in (0,1) and value==expected
    keep=verified and value==1
    return {**ref,"decision":"KEEP_ISOLATED_ARTIFACT_ONLY" if keep else "REJECT_AND_RESTORE",
            "decision_authority":"ACTUAL_HIA_RETURN_OR_EXPLICIT_FAIL_CLOSED_ERROR",
            "native_return":value,"native_gate_verified":verified,"native_calls_completed":int(completed),
            "python_exact_reference_return":expected,"native_python_agree":completed and value==expected,
            "native_error":error,"python_fallback_claimed_as_native":False}

def native_decision(c,h,p,cache,out,artifact,protocol_sha):
    args=native_arguments(cache)
    request={"schema":"hepta.act.native-quality-call.v1","arguments":args,"protocol_sha256":protocol_sha,
             "candidate_sha256":artifact["sha256"],"artifact_id":artifact["artifact_id"],"scope":"CACHED_ORIGINAL_ACT40_NO_NEW_MODEL"}
    path=out/"NATIVE_GATE_REQUEST.json";pin=h.write_new(path,request)
    spec=p["native_quality"]
    argv=[sys.executable,spec["runner"]["path"],"--request",str(path),"--request-sha256",pin["sha256"],
          "--library",spec["library"]["path"],"--library-sha256",spec["library"]["sha256"],
          "--protocol-sha256",protocol_sha,"--self-sha256",spec["runner"]["sha256"]]
    value,completed,error=None,False,None
    receipt={"argv":argv,"request_sha256":pin["sha256"],"native_gate_processes_attempted":1,"native_gate_processes_started":False}
    tick=time.monotonic()
    try:
        run=subprocess.run(argv,capture_output=True,timeout=p["native_gate_timeout_seconds"])
        receipt["native_gate_processes_started"]=True
        h.write_new(out/"NATIVE_GATE.stdout",run.stdout);h.write_new(out/"NATIVE_GATE.stderr",run.stderr)
        receipt.update(exit_code=run.returncode,stdout_sha256=h.sha(run.stdout),stderr_sha256=h.sha(run.stderr))
        returned=h.decoded(run.stdout)
        h.need(run.returncode==0 and returned["status"]=="RETURNED" and returned["native_calls"]==1,"native child failed")
        h.need(returned["arguments"]==args and returned["library_sha256"]==HIA_LIBRARY_SHA
               and returned["request_sha256"]==pin["sha256"] and returned["protocol_sha256"]==protocol_sha,"native child binding")
        value=returned["native_return"];h.need(type(value) is int and value in (0,1,2),"native result domain")
        completed=True
        if value==2:error="NATIVE_INPUT_INVALID"
    except subprocess.TimeoutExpired as exc:
        h.write_new(out/"NATIVE_GATE.stdout",exc.stdout or b"");h.write_new(out/"NATIVE_GATE.stderr",exc.stderr or b"")
        error="NATIVE_GATE_TIMEOUT";receipt["timed_out"]=True;receipt["native_gate_processes_started"]=True
    except Exception as exc:
        error=type(exc).__name__+": "+str(exc)
    receipt.update(wall_seconds=time.monotonic()-tick,native_call_completed=completed,native_return=value,error=error)
    h.write_new(out/"NATIVE_GATE_RECEIPT.json",receipt)
    gate=reconcile_native(c,cache,value,completed,error)
    gate["native_gate_processes_started"]=int(receipt["native_gate_processes_started"])
    gate["native_arguments"]=args;gate["native_receipt_sha256"]=h.sha(h.encoded(receipt))
    return gate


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
    c = load_cached_consumer(tentative["cached_consumer"])
    h = c.load_helper(tentative["helper"])
    p = h.decoded(h.regular(args.protocol.absolute(), 65536))
    h.need(p == tentative and h.sha(h.encoded(p)) == args.protocol_sha256, "canonical immutable protocol")
    h.need(p["schema"] == "hepta.act.native-quality-consumer.protocol.v2", "protocol schema")
    h.need(h.sha(h.regular(Path(__file__).absolute(), 262144)) == p["consumer_sha256"], "consumer self pin")
    h.need(p["maximum_owner_calls"] == MAX_CALLS and p["per_call_timeout_seconds"] == CALL_TIMEOUT
           and p["total_soft_seconds"] == TOTAL_SECONDS, "fixed call budget")
    source, candidate = h.pinned(p["source"], 16384), h.pinned(p["candidate"], 16384)
    members, factors = c.candidate_plan(h, source, candidate)
    cache = c.verify_cache(h, p, source, candidate)
    owner = h.pinned(p["owner"])
    profile = h.decoded(h.pinned(p["profile"], 65536))
    h.pinned(p["kernel"], 16*1024*1024)
    h.need(profile["kernel_sha256"] == p["kernel"]["sha256"], "profile kernel binding")
    q = h.decoded(h.pinned(p["owner_qualification"], 65536))
    h.need(q.get("ok") is True and q.get("owner_sha256") == h.sha(owner) and q.get("owner_calls") == 12
           and q.get("native_output_consumed") is True and q.get("exact_native_reverse_verified") is True
           and q.get("same_request_retries_preserve_artifact_identity") is True, "qualified owner required")
    native_qualification = verify_native_qualification(h, p)
    ident = identity(h, p, factors)
    h.need(p["identity"] == ident and set(ident) == h.IDENTITY_FIELDS, "five identity fields")
    if not args.execute:
        # No output directory or native call is created by read-only preflight.
        print(json.dumps({"status": "PREFLIGHT_ONLY", "owner_calls": 0,
                          "cache": c.cache_receipt(cache), "factors": factors}, sort_keys=True))
        return
    out = Path(p["output_directory"])
    h.need(out.is_absolute() and out.parent.resolve(strict=True) == Path(p["allowed_output_parent"]).resolve(strict=True), "isolated output parent")
    out.mkdir(mode=0o700, exist_ok=False)
    h.write_new(out/"FROZEN.json", {"schema": "hepta.act.native-quality-freeze.v2", "protocol_sha256": args.protocol_sha256,
                "consumer_sha256": p["consumer_sha256"], "identity": ident, "factor_budgets": factors,
                "scope": "RETROSPECTIVE_EXPOSED_CACHE_NO_NEW_MODEL", "maximum_owner_calls": 2, "maximum_native_gate_calls": 1, "native_qualification": native_qualification})
    h.write_new(out/"DEPENDENCIES.json", dependency_document(p))
    h.write_new(out/"CACHE_VERIFICATION.json", c.cache_receipt(cache))
    config = {"state_dir": str(out/"owner-state"), "controller_workspace_roots": [str(Path(p["source"]["path"]).parent)],
              "hosts": {"fixture": {"ssh_target": "unused-never-contacted", "remote_state_dir": str(out/"unused-host-state"),
                                    "allow_execute": False, "allow_write": False}}}
    config_path = out/"runtime-config.json"
    config_pin = h.write_new(config_path, config)
    fixed_pins = [p[k] for k in ("owner", "owner_qualification", "profile", "kernel", "source", "candidate", "helper")]
    fixed_pins += list(p["cache"].values()) + [p["cached_consumer"]] + list(p["native_quality"].values())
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
    params["request_id"] = h.sha(h.encoded({"domain": "hepta.act.native-gate-patch.v2",
                                           "protocol_sha256": args.protocol_sha256, "params": params}))
    patch = {"op": "patch", "params": params}
    h.write_new(out/"PATCH_REQUEST.json", patch)
    forward, restored = None, None
    try:
        patched = call("01_patch", patch)
        forward = artifact(patched, candidate)
        h.need(patched["reused"] is False, "new isolated patch reused")
        # Only after native candidate byte identity is verified is its cached gate applied.
        gate = native_decision(c, h, p, cache, out, forward, args.protocol_sha256)
        gate.update(artifact_id=forward["artifact_id"], candidate_sha256=forward["sha256"],
                    source_sha256=SOURCE_SHA, protocol_sha256=args.protocol_sha256,
                    original_details_sha256=DETAILS_SHA)
        gate_pin = h.write_new(out/"GATE_DECISION.json", gate)
        if gate["decision"] == "REJECT_AND_RESTORE":
            restore = {"op": "restore", "params": {
                "request_id": h.sha(h.encoded({"domain": "hepta.act.native-gate-reject-restore.v2",
                    "protocol_sha256": args.protocol_sha256, "artifact_id": patched["artifact_id"], "gate_sha256": gate_pin["sha256"]})),
                "artifact_id": patched["artifact_id"]}}
            h.write_new(out/"RESTORE_REQUEST.json", restore)
            back = call("02_quality_reject_restore", restore)
            restored = artifact(back, source)
            h.need(back["hia_patch"]["identity"] == patched["hia_patch"]["identity"] and back["reused"] is False, "native restore identity")
            status = "REJECTED_BY_HIA_AND_NATIVE_RESTORED" if gate["native_gate_verified"] else "NATIVE_GATE_FAILED_CLOSED_AND_NATIVE_RESTORED"
        else:
            status = "ACCEPTED_FOR_ISOLATED_RETENTION_ONLY"
        immutable()
        result = {"schema": "hepta.act.native-quality-consumer.result.v2", "status": status,
                  "owner_calls": len(transcript), "native_gate_processes": gate["native_gate_processes_started"], "native_calls_completed": gate["native_calls_completed"], "source_sha256": SOURCE_SHA, "candidate_sha256": CANDIDATE_SHA,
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
        return 0 if gate["native_gate_verified"] else 3
    except BaseException as exc:
        h.write_new(out/"FAILED.json", {"status": "FAILED_PRESERVED_NO_BLIND_RETRY", "owner_calls_attempted": len(transcript),
                    "known_validated_forward": forward, "known_validated_restore": restored,
                    "exception_type": type(exc).__name__, "error": str(exc), "all_previous_requests_preserved": True,
                    "guessed_artifact_id": False, "production_changed_by_consumer": False})
        raise

if __name__ == "__main__":
    raise SystemExit(main())
