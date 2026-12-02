"""One sealed Rust full-text replay and independent existing-golden comparison."""
import os
for key in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[key] = "1"
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import resource
import signal
import struct
import subprocess
import time

import numpy as np
from scipy.special import erf

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parents[2]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path):
    raw = path.read_bytes()
    return {"path": str(path.relative_to(ROOT)), "bytes": len(raw), "sha256": sha(raw)}


def write_once(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(path)


def check_file(root, entry):
    path = root / entry["path"]
    require(path.is_file() and path.resolve() == path and not path.is_symlink(), "noncanonical source/input")
    raw = path.read_bytes()
    require(len(raw) == entry["bytes"] and sha(raw) == entry["sha256"], "source/input identity changed: " + entry["path"])
    return raw


def decode_records(raw):
    require(len(raw) <= 12000000 and raw[:8] == b"AVTEXTO1", "native output bound/magic")
    count, = struct.unpack_from("<I", raw, 8)
    require(count == 35, "closed native output record count")
    position = 12
    result = {}
    for _ in range(count):
        length, = struct.unpack_from("<H", raw, position)
        position += 2
        require(0 < length <= 255, "native output name cap")
        name = raw[position:position + length].decode("ascii")
        position += length
        size, = struct.unpack_from("<I", raw, position)
        position += 4
        require(size <= 2000000 and name not in result and position + size * 4 <= len(raw), "native output record extent")
        array = np.frombuffer(raw, dtype="<f4", count=size, offset=position).copy()
        require(np.isfinite(array).all(), "nonfinite native output")
        result[name] = array
        position += size * 4
    require(position == len(raw), "native trailing bytes")
    return result


def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (110, 115))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))


def maximum_error(actual, expected):
    require(actual.size == expected.size and expected.dtype == np.dtype("<f4"), "reference shape/dtype")
    return float(np.max(np.abs(actual.astype(np.float64).ravel() - expected.astype(np.float64).ravel())))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--protocol-sha256", required=True)
    args = parser.parse_args()
    protocol_raw = (ROOT / "PROTOCOL_SEALED_V1.json").read_bytes()
    require(sha(protocol_raw) == args.protocol_sha256, "protocol hash")
    p = json.loads(protocol_raw)
    require(p["status"] == "SEALED_SINGLE_NATIVE_FIVE_ARM_QUALIFICATION", "draft cannot execute")
    require(sha(Path(__file__).read_bytes()) == p["driver_sha256"], "driver changed")
    for source in p["source_files"]:
        check_file(ROOT, source)
    for entry in p["golden_files"]:
        check_file(WORK, entry)
    check_file(ROOT, p["binary"])
    check_file(ROOT, p["packet"])
    controls = json.loads(check_file(ROOT, p["controls"]))
    require(controls["status"] == "PASS_FIXED_SCALARS_HASHLIB_AND_CLOSED_PROFILE"
            and controls["binary"] == p["binary"] and controls["model_forwards"] == 0, "preforward control gate")
    output = ROOT / "private/native_run_v1"
    output.mkdir(mode=0o700, exist_ok=False)
    start = time.monotonic()
    result = {"schema": "hepta.avtext.rust.full-text-qualification.v1", "status": "INCOMPLETE",
              "protocol_sha256": args.protocol_sha256, "started_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "scope": p["scope"], "binary": p["binary"], "counts": {"native_processes_launched": 0,
              "native_complete_text_forward_upper_bound": 5, "python_model_forwards": 0, "fitting_steps": 0},
              "checks": {}, "native_artifacts": [], "failures": []}
    try:
        stdout_path, stderr_path = output / "NATIVE_STDOUT.json", output / "NATIVE_STDERR.txt"
        native_output = output / "OUTPUT.bin"
        with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
            command = [str(ROOT / p["binary"]["path"]), "run", str(ROOT / p["packet"]["path"]),
                       p["packet"]["sha256"], str(native_output)]
            result["exact_argv"] = command
            child = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True,
                                     preexec_fn=child_limits)
            result["counts"]["native_processes_launched"] = 1
            result["native_pid"] = child.pid
            kills = []
            try:
                code = child.wait(timeout=120)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGTERM)
                kills.append("SIGTERM_AFTER_120S")
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    kills.append("SIGKILL_AFTER_121S")
                    child.wait(timeout=3)
                code = child.returncode
            result["native_process_exit_code"] = code
            result["termination_signals"] = kills
        result["native_artifacts"] = [pin(stdout_path), pin(stderr_path)]
        require(code == 0 and not kills, "native bounded process failed")
        native = json.loads(stdout_path.read_bytes())
        result["native_receipt"] = native
        require(native["status"] == "COMPLETED_NATIVE_FORWARD_FOR_EXTERNAL_COMPARISON", "native completion status")
        require(native["counts"] == {"forward_attempts": 5, "forward_completed": 5, "sequence_presentations": 360,
                "linear_products": 570, "layer_ticks": 360, "group_updates": 414720, "gradient_steps": 0, "model_fits": 0}, "native cost ledger")
        raw = native_output.read_bytes()
        require(len(raw) == native["output_bytes"] and sha(raw) == native["output_sha256"], "actual output identity")
        result["native_artifacts"].append(pin(native_output))
        arrays = decode_records(raw)
        reference_root = WORK / "research_repro/hepta_full_encoder_forward_v1/results"
        comparisons = []
        with np.load(reference_root / "BASELINE_TRACE.npz", allow_pickle=False) as reference:
            for name, threshold in [("pre", p["tolerances"]["numpy_preprojection"]),
                                    ("embedding", p["tolerances"]["numpy_embedding"])]:
                value = maximum_error(arrays["parent/" + name], reference[name])
                comparisons.append({"name": "parent/" + name, "max_abs_error": value, "threshold": threshold, "passed": value <= threshold})
            for layer in range(6):
                for name, threshold in [("state", p["tolerances"]["numpy_physical_state"]),
                                        ("hidden", p["tolerances"]["numpy_layer_hidden"])]:
                    key = f"layer{layer}_{name}"
                    value = maximum_error(arrays["parent/" + key], reference[key])
                    comparisons.append({"name": "parent/" + key, "max_abs_error": value, "threshold": threshold, "passed": value <= threshold})
            for name, key, threshold in [("pre", "reference_pre", p["tolerances"]["archived_preprojection"]),
                                         ("embedding", "reference_embedding", p["tolerances"]["archived_embedding"])]:
                value = maximum_error(arrays["parent/" + name], reference[key])
                comparisons.append({"name": "parent_vs_archived/" + name, "max_abs_error": value, "threshold": threshold, "passed": value <= threshold})
        for native_arm, file_arm in [("reparameterized", "predictive_zero_reparameterization"),
                                     ("missing_bias", "negative_missing_bias_shift"),
                                     ("wrong_flow_sign", "negative_wrong_flow_sign")]:
            with np.load(reference_root / (file_arm + "_OUTPUT.npz"), allow_pickle=False) as reference:
                for name, threshold in [("pre", p["tolerances"]["numpy_preprojection"]),
                                        ("embedding", p["tolerances"]["numpy_embedding"])]:
                    value = maximum_error(arrays[native_arm + "/" + name], reference[name])
                    comparisons.append({"name": native_arm + "/" + name, "max_abs_error": value, "threshold": threshold, "passed": value <= threshold})
        result["comparisons_to_existing_golden"] = comparisons
        result["checks"]["all_existing_golden_tolerances"] = all(c["passed"] for c in comparisons)
        reparam_bits = []
        with np.load(reference_root / "REPARAMETERIZED_TENSORS.npz", allow_pickle=False) as reference:
            require(len(reference.files) == 12, "fixed edited tensors reference")
            for name in sorted(reference.files):
                same = np.array_equal(arrays["reparameterized/" + name].view(np.uint32), reference[name].ravel().view(np.uint32))
                reparam_bits.append({"tensor": name, "f32_words": int(reference[name].size), "bit_equal": same})
        result["reparameterized_tensor_comparison"] = reparam_bits
        result["checks"]["all_12_native_reparameterized_tensors_match_numpy_bits"] = all(c["bit_equal"] for c in reparam_bits)
        result["checks"]["changed_words_match_fixed_arms"] = [v["changed_words"] for v in native["variants"]] == [19008, 18432, 19008]
        arm_deltas = []
        for arm in ["reparameterized", "missing_bias", "wrong_flow_sign"]:
            delta_pre = maximum_error(arrays[arm + "/pre"], arrays["parent/pre"])
            delta_embedding = maximum_error(arrays[arm + "/embedding"], arrays["parent/embedding"])
            preserved = delta_pre <= p["tolerances"]["fold_preprojection"] and delta_embedding <= p["tolerances"]["fold_embedding"]
            expected = preserved if arm == "reparameterized" else (not preserved and delta_embedding >= p["tolerances"]["negative_min_embedding_delta"])
            arm_deltas.append({"arm": arm, "preprojection_max_abs_delta": delta_pre,
                               "embedding_max_abs_delta": delta_embedding, "preservation_gate": preserved, "expected_result": expected})
        result["native_arm_deltas"] = arm_deltas
        result["checks"]["fixed_fold_and_negative_controls"] = all(a["expected_result"] for a in arm_deltas)
        samples = arrays["parent/gelu_samples"].reshape(-1, 2)
        x = samples[:, 0]
        expected = (np.float32(.5)*x)*(np.float32(1)+erf(x*np.float32(2**-.5)))
        scalar_error = maximum_error(samples[:, 1], expected)
        result["actual_activation_math_control"] = {"fixed_every_257th_ff_element": True, "rows": len(x),
            "input_min": float(x.min()), "input_max": float(x.max()), "gelu_max_abs_error": scalar_error,
            "threshold": p["tolerances"]["gelu_sample"], "full_forward_or_fit_added": 0}
        result["checks"]["actual_activation_erf_math"] = scalar_error <= p["tolerances"]["gelu_sample"]
        result["checks"]["actual_parent_words_and_restore"] = native["parent_words_sha256"] == p["parent_words_sha256"] == native["restored_words_sha256"]
        result["checks"]["original_graph_recomputed_bits_equal"] = all(np.array_equal(arrays["parent/"+key].view(np.uint32), arrays["restored/"+key].view(np.uint32)) for key in ["pre","embedding"])
        check_file(ROOT, p["binary"])
        result["checks"]["binary_unchanged_after_execution"] = True
        result["failures"] = [name for name, passed in result["checks"].items() if not passed]
        require(not result["failures"], "fixed scientific qualification gate failed")
        result["status"] = "PASS_NATIVE_FULL_TEXT_GOLDEN_FOLD_AND_RESTORATION"
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds_from_controller_after_preflight"] = time.monotonic() - start
        result["limits"] = p["limits"]
        result["limitations"] = p["limitations"]
        receipt = write_once(output / "RESULT.json", result)
        print(json.dumps(receipt))


if __name__ == "__main__":
    main()
