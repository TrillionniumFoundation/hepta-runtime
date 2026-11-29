"""Frozen old-GEN Rust port qualification; no fresh-arm replacement or retries."""
import argparse
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    parser = argparse.ArgumentParser()
    for name in ("python-source","inputs","pinned","original-protocol","v3-output","binary","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    started, cpu = time.monotonic(), time.process_time()
    protocol_path = ROOT/"PROTOCOL_FROZEN.json"
    protocol = json.loads(protocol_path.read_text())
    for name, expected in protocol["source_sha256"].items():
        if digest(ROOT/name) != expected:
            raise ValueError("validation source changed: "+name)
    if digest(args.binary) != protocol["native_worker"]["sha256"]:
        raise ValueError("qualified native worker changed")
    qualification = args.python_source/"qualification"
    active_root = qualification/"wsp_renewal_safe_q_active_20261129"
    v3_path = active_root/"PROTOCOL_FROZEN.json"
    if digest(v3_path) != protocol["python_v3_protocol_sha256"]:
        raise ValueError("immutable V3 protocol changed")
    v3 = json.loads(v3_path.read_text())
    base_root = qualification/"wsp_renewal_safe_q_20261129"
    gain_root = qualification/"wsp_renewal_safe_q_gain_20261129"
    exact_root = qualification/"wsp_renewal_exact_certificate_20261129"
    for directory, pins in ((active_root,v3["source_sha256"]),
            (base_root,v3["v1_source_sha256"]),(gain_root,v3["v2_source_sha256"])):
        for name, expected in pins.items():
            if digest(directory/name) != expected:
                raise ValueError("immutable Python source changed: "+name)
    if digest(exact_root/"exact_dag_certificate.py") != v3["exact_certificate_sha256"]:
        raise ValueError("independent exact checker changed")
    old_protocol = json.loads((base_root/"DRIVER_PROTOCOL.json").read_text())
    if old_protocol["cpu_seconds_per_parent"] != 120:
        raise ValueError("original parent budget changed")
    if digest(args.original_protocol) != old_protocol["original_protocol_sha256"]:
        raise ValueError("original input protocol changed")
    for item in old_protocol["loader_source_pins"]:
        if digest(args.pinned/item["path"]) != item["sha256"]:
            raise ValueError("original loader changed")
    if any(os.environ.get(name) != "1" for name in v3["single_thread_env"]):
        raise ValueError("one numerical thread required")
    if digest(args.v3_output/"RESULT.json") != protocol["actual_v3_result_sha256"]:
        raise ValueError("original actual V3 evidence changed")
    sys.path[:0] = [str(base_root),str(gain_root),str(active_root),str(args.pinned),str(exact_root)]
    import numpy as np
    import run_safe_q as driver
    import safe_q
    import study_io
    import value_graph
    import data_contract
    import exact_dag_certificate
    from gain_selector import GainCore
    from active_adapter import ActiveCore
    from native_adapter import NativeCore
    original = data_contract.read(args.original_protocol)
    if original["fit_ids"] != [11,23,37,53,71] or old_protocol["worlds_per_fit"] != 32:
        raise ValueError("fixed five-parent profile")
    gain = GainCore(safe_q,original["mean_improvement_threshold"],32)
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    driver.save(args.output/"PROTOCOL_COPY.json",protocol)
    execution_protocol = dict(old_protocol,method_sha256=digest(protocol_path))
    parents, child_total = {}, 0.0
    for fit in old_protocol["fits"]:
        directory = args.output/str(fit)
        directory.mkdir(mode=0o700)
        stat = directory.stat()
        owned = stat.st_dev,stat.st_ino
        before = dict(value_graph.WORK)
        state = dict(work={},cpu_start=time.process_time(),wall_start=time.monotonic())
        reference = protocol["parents"][str(fit)]
        core = NativeCore(ActiveCore(gain,v3["executed_v2_cases"][str(fit)]),
            args.binary,protocol["native_worker"]["sha256"],directory,state,
            args.v3_output/str(fit)/"DUAL_AND_DELTAS.npz",reference["dual_sha256"])
        modules = study_io,value_graph,data_contract,exact_dag_certificate,core
        try:
            result = driver.one_parent(fit,args.inputs,original,directory,modules,state,execution_protocol)
            candidate = result["methods"].get("safe_qp",{})
            comparison = dict(reference_mean_utility_delta=reference["mean_utility_delta"],
                reference_worst_world_delta=0.0,reference_status="PATH_SAFE_STRICT_TRAIN_REPAIR")
            comparison["native_status"] = candidate.get("status")
            comparison["native_mean_utility_delta"] = candidate.get("mean_f64_utility_delta")
            comparison["native_worst_world_delta"] = candidate.get("worst_f64_world_delta")
            if "bound_actions_sha256" in candidate:
                old_path = args.v3_output/str(fit)/"safe_qp_BOUND_ACTIONS.npz"
                new_path = directory/"safe_qp_BOUND_ACTIONS.npz"
                if digest(old_path) != reference["actions_sha256"]:
                    raise ValueError("original V3 action artifact changed")
                if digest(new_path) != candidate["bound_actions_sha256"]:
                    raise ValueError("new native action artifact changed")
                with np.load(old_path,allow_pickle=False) as old, np.load(new_path,allow_pickle=False) as new:
                    if set(old.files) != set(new.files):
                        raise ValueError("bound action key set changed")
                    comparison["action_disagreements"] = sum(
                        int(np.count_nonzero(old[key] != new[key])) for key in old.files)
                    comparison["action_words_compared"] = sum(old[key].size for key in old.files)
            result["frozen_python_v3_comparison"] = comparison
            if time.process_time()-state["cpu_start"] > 120:
                result["completed_policy_status_before_budget_gate"] = result["status"]
                result["status"] = "FAILED_OWNED_PARENT_ATTEMPT"
                result["failure"] = "whole-parent CPU budget including child and final comparison"
                result["no_retry"] = True
        except Exception:
            result = dict(status="FAILED_OWNED_PARENT_ATTEMPT",traceback=traceback.format_exc(),
                work=state["work"],no_retry=True,production_promotions=0)
        child_cpu = state.get("native_child_cpu_seconds",0.0)
        child_total += child_cpu
        result.update(cpu_seconds_including_native=time.process_time()-state["cpu_start"],
            native_child_cpu_seconds=child_cpu,wall_seconds=time.monotonic()-state["wall_start"],
            original_work={key:value_graph.WORK[key]-before[key] for key in before},
            exact_gain_cutoff=32*Fraction.from_float(original["mean_improvement_threshold"]))
        stat = directory.stat()
        if (stat.st_dev,stat.st_ino) != owned:
            raise RuntimeError("owned parent directory replaced")
        driver.save(directory/"RESULT.json",result)
        parents[str(fit)] = result
    driver.save(args.output/"RESULT.json",dict(
        schema="hepta-native-q147-old-gen-qualification-v1",parents=parents,
        frozen_protocol_sha256=digest(protocol_path),wall_seconds=time.monotonic()-started,
        driver_cpu_seconds=time.process_time()-cpu,native_child_cpu_seconds=child_total,
        total_cpu_seconds_including_native=time.process_time()-cpu+child_total,
        fresh_worlds=0,neural_backprop_steps=0,neural_loss_gradients=0,
        numerical_optimization_used=True,production_promotions=0,
        replaces_sealed_confirmation_candidate=False))
    print(json.dumps({fit:row["status"] for fit,row in parents.items()},sort_keys=True))
    if any(row["status"]=="FAILED_OWNED_PARENT_ATTEMPT" for row in parents.values()):
        raise SystemExit(1)

if __name__ == "__main__":
    main()
