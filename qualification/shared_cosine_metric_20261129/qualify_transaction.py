#!/usr/bin/env python3
"""Real selected F32 heads through the bounded native research transaction.

All choices are sealed before replay. Failed and passed research candidates are
both restored. A single owned crash attempt tests cold inverse without the bundle.
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import tarfile
import time

from qualify_actual import PINS, cached_arrays, sha, write_json
from qualify_selected import HELD_PINS, eligible, metrics
import numpy as np

ARMS = ("full_radius", "bp_full_function")
GAUGE_KEY = "137/secant/euclidean_I"


def tree_hashes(root):
    return {str(p.relative_to(root)): sha(p.read_bytes()) for p in sorted(root.rglob("*")) if p.is_file()}


def invoke(binary, command, timeout=45, expect_success=True):
    started = time.perf_counter()
    p = subprocess.run([str(binary), *map(str, command)], text=True, capture_output=True, timeout=timeout)
    record = {"argv_tail": list(map(str, command)), "exit_code": p.returncode,
              "wall_seconds": time.perf_counter() - started, "stdout": p.stdout, "stderr": p.stderr}
    if expect_success and p.returncode:
        raise RuntimeError(json.dumps(record))
    if p.returncode == 0:
        record["receipt"] = json.loads(p.stdout)
    return record


def bundle_bytes(seed, gain, selection_hash, parent, candidate, held, text, labels):
    if parent.shape != (96, 256) or candidate.shape != (96, 256) or candidate.dtype != np.float32:
        raise ValueError("actual fixed F32 head required")
    return (b"HCTB01\0\0" + struct.pack("<Id", seed, gain) + bytes.fromhex(selection_hash)
            + bytes.fromhex(PINS[seed][1]) + np.asarray(parent, dtype="<f4").tobytes()
            + np.asarray(candidate, dtype="<f4").tobytes() + np.asarray(held, dtype="<f4").tobytes()
            + np.asarray(text, dtype="<f4").tobytes() + np.asarray(labels, dtype="<u4").tobytes())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    for seed in PINS:
        parser.add_argument(f"--archive{seed}", type=Path, required=True)
    parser.add_argument("--study", type=Path, required=True)
    parser.add_argument("--gauge", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    selection_path = args.study / "SELECTION.json"
    selection = json.loads(selection_path.read_text())
    heads_path = args.study / "SELECTED_HEADS.npz"
    if selection["held_decoded"] or selection["heads_sha256"] != sha(heads_path.read_bytes()):
        raise ValueError("selected heads do not match original pre-held seal")
    gauge_heads_path = args.gauge / "CANONICAL_HEADS.npz"
    selected_hash, gauge_hash = sha(selection_path.read_bytes()), sha((args.gauge / "RESULT.json").read_bytes())
    heads, reference = np.load(heads_path, allow_pickle=False), np.load(args.study / "HELD_SCORES.npz", allow_pickle=False)
    gauge_heads = np.load(gauge_heads_path, allow_pickle=False)
    frozen_sources = {str(p.relative_to(Path(__file__).parent)): sha(p.read_bytes())
                      for p in [Path(__file__), *sorted((Path(__file__).parent / "src").glob("*.rs")), Path(__file__).with_name("Cargo.lock")]}
    protocol = {"schema": "hepta.fixed-shared-head-transaction-protocol.v1",
                "binary_sha256": sha(args.binary.read_bytes()), "sources": frozen_sources,
                "selection_sha256": selected_hash, "selected_heads_sha256": sha(heads_path.read_bytes()),
                "held_reference_sha256": sha((args.study / "HELD_SCORES.npz").read_bytes()),
                "gauge_heads_sha256": sha(gauge_heads_path.read_bytes()), "gauge_result_sha256": gauge_hash,
                "gauge_key": GAUGE_KEY, "arms": ARMS, "seeds": list(PINS),
                "parent_basis_pins": PINS, "held_pins": HELD_PINS,
                "maximum_full_transactions": 4, "normal_forward_upper_bound": 12,
                "full_radius_admission_refusals_expected": 3,
                "f32_radius_observation": "The three stored full_radius matrices exceed the exact requested 0.2 relative radius at F64 check; record refusal before any publication or forward, without changing candidate SHA or threshold.",
                "one_owned_crash_attempt": True, "crash_full_or_partial_forward_upper_bound": 3,
                "crash_retry_allowed": False, "maximum_stage_only_transactions": 1,
                "new_optimizer_steps": 0, "gradients_for_verification": 0,
                "zero_forward_integrity_controls": ["wrong_bundle_sha", "changed_retained_inputs", "changed_retained_inverse", "busy_effect_owner"],
                "new_generic_MCP_authority": False, "production_adoption_allowed": False,
                "new_scientific_holdout": False, "comparison_tolerance": 1e-9,
                "scope": "Fixed already selected 96x256 F32 head transactions over original cached held features. No source encoder execution or future value guarantee."}
    write_json(args.out / "PROTOCOL.json", protocol)
    cases = []
    for seed in PINS:
        archive = getattr(args, f"archive{seed}")
        basis = cached_arrays(archive, seed)
        with tarfile.open(archive) as stream:
            raw = stream.extractfile("held.npz").read()
        if sha(raw) != HELD_PINS[seed]:
            raise ValueError("held digest changed")
        with np.load(io.BytesIO(raw), allow_pickle=False) as stored:
            held, labels = stored["held"].copy(), stored["held_y"].copy()
        for arm in ARMS:
            key = f"{seed}/{arm}"
            name = selection["parents"][str(seed)]["methods"][arm]["name"]
            gain = 0.0 if name == "keep" else float(name.removeprefix("scale"))
            cases.append({"name": key.replace("/", "-"), "seed": seed, "arm": arm,
                          "bundle": bundle_bytes(seed, gain, selected_hash, basis["W0"], heads[key], held, basis["text"], labels),
                          "parent": basis["W0"].tobytes(), "candidate": heads[key].tobytes(),
                          "reference": reference[key].copy(), "labels": labels})
        if seed == 137:
            candidate = gauge_heads[GAUGE_KEY]
            # Source of this matrix is the parent's already frozen algebraic audit.
            cases.append({"name": "137-gauge-euclidean", "seed": seed, "arm": "canonical_gauge",
                          "bundle": bundle_bytes(seed, 1.0, gauge_hash, basis["W0"], candidate, held, basis["text"], labels),
                          "parent": basis["W0"].tobytes(), "candidate": candidate.tobytes(), "labels": labels,
                          "reference": None})
    # Every case and its source commitment exist before the first native evaluation.
    for case in cases:
        path = args.out / f"{case['name']}.bundle"
        path.write_bytes(case["bundle"])
        case["bundle_path"] = path
        case["bundle_sha256"] = sha(case["bundle"])
    write_json(args.out / "BUNDLE_SEAL.json", [{"case": c["name"], "sha256": c["bundle_sha256"],
                "parent_head_sha256": sha(c["parent"]), "candidate_head_sha256": sha(c["candidate"])} for c in cases])
    first = next(c for c in cases if c["arm"] == "bp_full_function")
    refused = invoke(args.binary, ["run", first["bundle_path"], "0"*64, args.out/"wrong-sha-refused"], expect_success=False)
    if refused["exit_code"] == 0 or (args.out/"wrong-sha-refused").exists():
        raise ValueError("wrong original bundle identity admitted an effect")
    write_json(args.out / "WRONG_SHA_CONTROL.json", refused)
    records = []
    for case in cases:
        journal = args.out / (case["name"] + ".journal")
        if case["arm"] == "full_radius":
            admission = invoke(args.binary,["run",case["bundle_path"],case["bundle_sha256"],journal],expect_success=False)
            if admission["exit_code"] == 0 or journal.exists() or "candidate exceeds fixed 20 percent F64 norm check" not in admission["stderr"]:
                raise ValueError("over-radius represented F32 candidate did not fail at original admission")
            records.append({"case":case["name"],"seed":case["seed"],"arm":case["arm"],
                            "bundle_sha256":case["bundle_sha256"],"admission_refused":True,
                            "admission":admission,"new_model_forwards":0,"new_weight_publications":0})
            write_json(args.out/(case["name"]+".result.json"),records[-1])
            continue
        execution = invoke(args.binary,["run",case["bundle_path"],case["bundle_sha256"],journal])
        receipt = execution["receipt"]
        if receipt["promotion"] or not receipt["restored_bytes_verified"] or not receipt["restored_output_bit_equal"]:
            raise ValueError("native transaction did not retain the original function")
        if (journal/"working.f32").read_bytes() != case["parent"] or (journal/"candidate.f32").read_bytes() != case["candidate"]:
            raise ValueError("actual F32 publication or compensation differs")
        candidate_scores = np.fromfile(journal/"candidate.scores.f64",dtype="<f8").reshape(1311,72)
        parent_scores = np.fromfile(journal/"parent.scores.f64",dtype="<f8").reshape(1311,72)
        native_metrics, parent_metrics = metrics(candidate_scores,case["labels"]),metrics(parent_scores,case["labels"])
        parity = None if case["reference"] is None else float(np.max(np.abs(candidate_scores-case["reference"])))
        if parity is not None and parity > 1e-9:
            raise ValueError("native scores differ from sealed prior full shared-head calculation")
        if receipt["research_quality_pass"] != eligible(native_metrics,parent_metrics):
            raise ValueError("native quality gate differs from original thresholds")
        before = tree_hashes(journal)
        case["bundle_path"].unlink()
        cold = invoke(args.binary,["recover",journal])
        repeated = invoke(args.binary,["recover",journal])
        if (tree_hashes(journal) != before or cold["receipt"]["model_forwards"] != 0
                or repeated["receipt"]["working_copy_changed"] or not cold["receipt"]["function_capsule_verified"]):
            raise ValueError("completed cold recovery replayed model work or changed persistent effects")
        records.append({"case":case["name"],"seed":case["seed"],"arm":case["arm"],"bundle_sha256":case["bundle_sha256"],
                        "execution":execution,"native_metrics":native_metrics,"parent_metrics":parent_metrics,
                        "max_score_error_to_prior":parity,"source_bundle_deleted_before_recovery":True,
                        "cold_recovery":cold,"repeated_recovery":repeated,
                        "completed_recovery_persistent_effects_unchanged":True})
        write_json(args.out/(case["name"]+".result.json"),records[-1])
    # Actual retained state controls: byte restoration and function identity differ.
    original_journal = args.out / (first["name"] + ".journal")
    changed_input = args.out / "changed-input.journal"
    shutil.copytree(original_journal, changed_input)
    payload = bytearray((changed_input/"input.bin").read_bytes())
    payload[0] ^= 1
    (changed_input/"input.bin").write_bytes(payload)
    changed = invoke(args.binary,["recover",changed_input])
    if changed["receipt"]["function_capsule_verified"] or changed["receipt"]["promotion"] or changed["receipt"]["model_forwards"]:
        raise ValueError("changed input evidence was upgraded to restored function or new model work")
    changed_inverse = args.out / "changed-inverse.journal"
    shutil.copytree(original_journal, changed_inverse)
    payload = bytearray((changed_inverse/"inverse.xor").read_bytes())
    payload[0] ^= 1
    (changed_inverse/"inverse.xor").write_bytes(payload)
    before = tree_hashes(changed_inverse)
    refused_inverse = invoke(args.binary,["recover",changed_inverse],expect_success=False)
    if refused_inverse["exit_code"] == 0 or tree_hashes(changed_inverse) != before:
        raise ValueError("changed inverse was used or changed retained effects")
    write_json(args.out/"INTEGRITY_CONTROLS.json",{"changed_inputs":changed,"changed_inverse":refused_inverse})
    # An interrupted original transaction has no committed outcome, and cannot be promoted.
    crash_bundle = args.out/"owned-crash.bundle"
    crash_bundle.write_bytes(first["bundle"])
    crash_root = args.out/"owned-crash.journal"
    launched = time.perf_counter()
    child = subprocess.Popen([str(args.binary),"run",str(crash_bundle),first["bundle_sha256"],str(crash_root)],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,text=True)
    captured = False
    while time.perf_counter()-launched < 10:
        if (crash_root/"working.f32").exists() and (crash_root/"parent.claim").exists():
            os.killpg(child.pid,signal.SIGSTOP)
            waited,status = os.waitpid(child.pid,os.WUNTRACED)
            captured = waited == child.pid and os.WIFSTOPPED(status)
            break
        if child.poll() is not None:
            break
        time.sleep(.0005)
    if not captured:
        if child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL)
        child.communicate(timeout=5)
        raise RuntimeError("single crash capture failed; no automatic repeat")
    if (crash_root/"working.f32").read_bytes() != first["candidate"]:
        os.killpg(child.pid,signal.SIGKILL)
        child.communicate(timeout=5)
        raise RuntimeError("captured child already passed candidate working state; no repeat")
    busy = invoke(args.binary,["recover",crash_root],expect_success=False)
    if busy["exit_code"] == 0:
        os.killpg(child.pid,signal.SIGKILL)
        child.communicate(timeout=5)
        raise ValueError("recovery ignored the original effect owner's lock")
    before_crash = tree_hashes(crash_root)
    os.killpg(child.pid,signal.SIGKILL)
    stdout,stderr=child.communicate(timeout=5)
    if child.returncode != -signal.SIGKILL:
        raise ValueError("owned process SIGKILL not observed")
    crash_bundle.unlink()
    recovered=invoke(args.binary,["recover",crash_root])
    after_recovery=tree_hashes(crash_root)
    repeated=invoke(args.binary,["recover",crash_root])
    if ((crash_root/"working.f32").read_bytes()!=first["parent"] or tree_hashes(crash_root)!=after_recovery
            or not recovered["receipt"]["function_capsule_verified"]):
        raise ValueError("cold inverse or idempotent recovery differs")
    charged=[name for name in before_crash if name.endswith(".claim")]
    completed=[name for name in before_crash if name.endswith(".result.json")]
    for name,value in before_crash.items():
        if name != "working.f32" and after_recovery.get(name)!=value:
            raise ValueError("cold recovery rewrote a spent original phase or inverse")
    crash={"status":"PASS","actual_sigstop_confirmed":True,"actual_sigkill_returncode":child.returncode,
           "stdout":stdout,"stderr":stderr,"busy_recovery":busy,"charged_phase_files":charged,
           "completed_phase_files":completed,"partial_or_full_forward_upper_bound":len(charged),
           "exact_interrupted_forward_count":"UNKNOWN","new_recovery_model_forwards":0,
           "source_bundle_deleted":True,"cold_inverse":recovered,"repeat":repeated,
           "prior_phase_bytes_unchanged":True,"new_quality_outcome_assigned":False,
           "wall_seconds":time.perf_counter()-launched}
    write_json(args.out/"OWNED_CRASH_RESULT.json",crash)
    result={"schema":"hepta.fixed-shared-head-native-transaction-result.v1","status":"PASS",
            "protocol_sha256":sha((args.out/"PROTOCOL.json").read_bytes()),"records":records,
            "actual_full_transactions":4,"complete_cached_head_forwards":12,"represented_radius_admission_refusals":3,
            "additional_crash_partial_or_full_forward_upper_bound":len(charged),
            "gradient_evaluations":0,"optimizer_steps":0,"production_adoptions":0,
            "candidate_weights_published_and_verified":4,"exact_normal_rollbacks":4,
            "completed_no_source_cold_recoveries":4,"owned_crash":crash,
            "generic_1024_limit_unchanged":True,"full_native_encoder":False,
            "fresh_independent_holdout":False,"no_new_quality_claim_from_replay":True}
    write_json(args.out/"RESULT.json",result)
    print(json.dumps({"status":"PASS","quality_passes":sum(r.get("execution",{}).get("receipt",{}).get("research_quality_pass",False) for r in records),
                      "transactions":4,"radius_admission_refusals":3,"exact_rollbacks":4,"actual_crash_inverse":"PASS","output":str(args.out/"RESULT.json")}))


if __name__=="__main__":
    main()
