"""Authenticate actual source bytes and prepare sealed heads; execute no model."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import time

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "shared_cosine_metric_20261129"))
from qualify_actual import PINS, cached_arrays, sha, write_json
from qualify_selected import HELD_PINS
from qualify_transaction import bundle_bytes


def exact_squares(parent, candidate):
    # Independent conversion uses Python float.as_integer_ratio, not bit-field decoding.
    def values(raw):
        for value in np.frombuffer(raw, dtype="<f4"):
            numerator, denominator = float(value).as_integer_ratio()
            yield (numerator << 149) // denominator
    original, changed = list(values(parent)), list(values(candidate))
    return sum((a-b)**2 for a, b in zip(original, changed)), sum(a*a for a in original)


def invoke(binary, arguments):
    started = time.perf_counter()
    completed = subprocess.run([str(binary), *map(str, arguments)], capture_output=True,
                               text=True, timeout=15, check=False)
    return {"exit_code": completed.returncode, "stdout": completed.stdout,
            "stderr": completed.stderr, "wall_seconds": time.perf_counter()-started}


def main():
    parser = argparse.ArgumentParser()
    for name in ["binary", "v2", "v3b", "gauge", "prior_transaction", "scratch", "out"]:
        parser.add_argument(f"--{name.replace('_', '-')}", type=Path, required=True)
    for seed in PINS:
        parser.add_argument(f"--archive{seed}", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    args.scratch.mkdir(parents=True, exist_ok=False)
    studies, heads = {}, {}
    for name in ["v2", "v3b"]:
        directory = getattr(args, name)
        selection = (directory/"SELECTION.json").read_bytes()
        record = json.loads(selection)
        if record["heads_sha256"] != sha((directory/"SELECTED_HEADS.npz").read_bytes()):
            raise ValueError("sealed head container changed")
        if record["held_decoded" if name == "v2" else "held_decoded_this_round"]:
            raise ValueError("selection was not sealed before its study evaluation")
        studies[name] = (selection, record)
        with np.load(directory/"SELECTED_HEADS.npz", allow_pickle=False) as source:
            heads[name] = {key: source[key].copy() for key in source.files}
    gauge_record = (args.gauge/"RESULT.json").read_bytes()
    with np.load(args.gauge/"CANONICAL_HEADS.npz", allow_pickle=False) as source:
        gauge = source["137/secant/euclidean_I"].copy()
    prior = {row["case"]: row["sha256"] for row in
             json.loads((args.prior_transaction/"BUNDLE_SEAL.json").read_text())}
    cases, inputs = [], {}
    for seed in PINS:
        archive = getattr(args, f"archive{seed}")
        basis = cached_arrays(archive, seed)
        with tarfile.open(archive) as source:
            checkpoint = source.extractfile("parent.pt").read()
            held_npz = source.extractfile("held.npz").read()
        if sha(checkpoint) != PINS[seed][1] or sha(held_npz) != HELD_PINS[seed]:
            raise ValueError("original source pin changed")
        paths = [args.scratch/f"{seed}-parent.pt", args.scratch/f"{seed}-held.npz"]
        for path, payload in zip(paths, [checkpoint, held_npz]):
            path.write_bytes(payload)
        with np.load(io.BytesIO(held_npz), allow_pickle=False) as stored:
            held, labels = stored["held"].copy(), stored["held_y"].copy()
        inputs[seed] = paths
        specifications = [("v2", "bp_full_function"), ("v2", "full_radius"),
                          ("v3b", "shared_lda_secant"), ("v3b", "one_gradient_exact_fisher")]
        if seed == 137:
            specifications.append(("gauge", "canonical_gauge"))
        for study, arm in specifications:
            if study == "gauge":
                selection, gain, candidate = gauge_record, 1.0, gauge
            else:
                selection, selected = studies[study]
                parent_selection = selected["parents"][str(seed)]
                item = parent_selection["methods"][arm] if study == "v2" else parent_selection[arm]
                gain = 0.0 if item["name"] == "keep" else float(item["name"].removeprefix("scale"))
                candidate = heads[study][f"{seed}/{arm}"]
            candidate = np.asarray(candidate, dtype="<f4").tobytes()
            original = np.asarray(basis["W0"], dtype="<f4").tobytes()
            expected = bundle_bytes(seed, gain, sha(selection), basis["W0"],
                                    np.frombuffer(candidate, dtype="<f4").reshape(96, 256),
                                    held, basis["text"], labels)
            name = f"{seed}-{study}-{arm}"
            candidate_path, selection_path = args.scratch/f"{name}.f32", args.scratch/f"{name}.selection"
            candidate_path.write_bytes(candidate)
            selection_path.write_bytes(selection)
            update, base = exact_squares(original, candidate)
            expected_pass = arm != "full_radius"
            if (25*update <= base) != expected_pass:
                raise ValueError("sealed expected radius classification changed")
            old_key = f"{seed}-gauge-euclidean" if study == "gauge" else f"{seed}-{arm}"
            if study in ["v2", "gauge"] and sha(expected) != prior[old_key]:
                raise ValueError("reference bundle differs from the original transaction seal")
            cases.append({"name": name, "seed": seed, "study": study, "arm": arm,
                          "candidate_sha256": sha(candidate), "selection_sha256": sha(selection),
                          "expected_bundle_sha256": sha(expected), "expected_radius_pass": expected_pass,
                          "exact_update_squared_units": str(update), "exact_parent_squared_units": str(base),
                          "arguments": [*paths, candidate_path, sha(candidate), selection_path,
                                        sha(selection), gain, args.scratch/name]})
    source_root = Path(__file__).resolve().parent
    source_pins = {str(p.relative_to(source_root)): sha(p.read_bytes()) for p in
                  [source_root/"Cargo.lock", source_root/"qualify_adapter.py", *sorted((source_root/"src").glob("*.rs"))]}
    protocol = {"schema": "hepta.fixed-source-native-qualification.v1", "binary_sha256": sha(args.binary.read_bytes()),
                "sources": source_pins, "maximum_native_prepare_invocations": 19,
                "accepted_prepares": 10, "radius_refusals": 3, "integrity_refusals": 5,
                "same_directory_republication_refusals": 1, "model_forwards": 0,
                "gradient_evaluations": 0, "automatic_retry": False, "promotion": False,
                "cases": [{k: v for k, v in c.items() if k != "arguments"} for c in cases]}
    write_json(args.out/"PROTOCOL.json", protocol)
    records = []
    for case in cases:
        result = invoke(args.binary, case["arguments"])
        directory = case["arguments"][-1]
        if case["expected_radius_pass"]:
            if result["exit_code"]:
                raise ValueError(result)
            receipt = json.loads(result["stdout"])
            if sha((directory/"bundle.bin").read_bytes()) != case["expected_bundle_sha256"]:
                raise ValueError("native bundle differs from independent reference bytes")
            for key in ["exact_update_squared_units", "exact_parent_squared_units"]:
                if receipt[key] != case[key]:
                    raise ValueError("exact native norm differs from independent ratio conversion")
            result["receipt"] = receipt
        elif result["exit_code"] == 0 or directory.exists() or "exact relative radius" not in result["stderr"]:
            raise ValueError("over-radius F32 head was not refused before output publication")
        records.append({"case": case["name"], "expected_radius_pass": case["expected_radius_pass"], **result})
    first = cases[0]
    controls = []
    for name, index in [("changed_parent_nonhead_byte", 0), ("changed_candidate", 2),
                        ("changed_selection", 4), ("nonfinite_candidate_with_matching_sha", 2)]:
        arguments = first["arguments"].copy()
        raw = bytearray(Path(arguments[index]).read_bytes())
        if name.startswith("nonfinite"):
            raw[:4] = struct.pack("<I", 0x7fc00000)
            arguments[3] = sha(raw)
        else:
            raw[-1] ^= 1
        altered = args.scratch/f"{name}.input"
        altered.write_bytes(raw)
        arguments[index], arguments[-1] = altered, args.scratch/name
        result = invoke(args.binary, arguments)
        if result["exit_code"] == 0 or arguments[-1].exists():
            raise ValueError("integrity control published output")
        controls.append({"case": name, **result})
    swapped = first["arguments"].copy()
    swapped[1], swapped[-1] = inputs[311][1], args.scratch/"swapped_held"
    result = invoke(args.binary, swapped)
    if result["exit_code"] == 0 or swapped[-1].exists():
        raise ValueError("different parent's held data was accepted")
    controls.append({"case": "swapped_held", **result})
    existing = first["arguments"][-1]
    before = {p.name: sha(p.read_bytes()) for p in existing.iterdir()}
    replay = invoke(args.binary, first["arguments"])
    if replay["exit_code"] == 0 or before != {p.name: sha(p.read_bytes()) for p in existing.iterdir()}:
        raise ValueError("same output directory was republished")
    result = {"status": "PASS", "protocol_sha256": sha((args.out/"PROTOCOL.json").read_bytes()),
              "native_prepares": 19, "accepted_bundle_byte_parity": 10, "old_radius_refusals": 3,
              "new_v3b_exact_radius_admissions": 6, "source_head_byte_parity": True,
              "integrity_refusals": 5, "same_directory_republication_refused": True,
              "model_forwards": 0, "gradient_evaluations": 0, "optimizer_steps": 0,
              "new_quality_evidence": False, "promotion": False, "records": records,
              "integrity_controls": controls, "same_directory_control": replay}
    write_json(args.out/"RESULT.json", result)
    print(json.dumps({k: v for k, v in result.items() if not isinstance(v, (dict, list))}))


if __name__ == "__main__":
    main()
