#!/usr/bin/env python3
"""Independent Rust replay of a previously sealed three-parent candidate study.

Replays cached preprojection held features, not a native complete encoder.
No parameter choice, training, data relabeling, or deployment is performed.
"""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import subprocess
import struct
import tarfile
import time

from qualify_actual import PINS, cached_arrays, read_output, sha, write_input, write_json
import numpy as np

HELD_PINS = {
    137: "8925db7ec42bab0d38a13795201f95371146bf6c584fd805b13dd4bef4dee5f9",
    311: "4e75be227a493d057dda4231211e1b4e56cec6c69730bfd1dbbd72caaad62ea3",
    557: "85a415616090f7b6b5d0cd5556dab0d6431a85e7903aef3509c2ddac33063d0d",
}
ARMS = ("parent", "secant", "frozen_target", "bp_subspace_128")


def metrics(scores, labels):
    centered = scores - scores.max(axis=1, keepdims=True)
    nll = -centered[np.arange(len(scores)), labels] + np.log(np.exp(centered).sum(axis=1))
    correct = scores.argmax(axis=1) == labels
    return {group: {"nll": float(nll[mask].mean()), "top1": float(correct[mask].mean()), "rows": int(mask.sum())}
            for group, mask in (("new", labels < 36), ("old", labels >= 36), ("all", np.ones(len(labels), bool)))}


def eligible(candidate, parent):
    return (candidate["new"]["nll"] <= parent["new"]["nll"] - .10 + 1e-12
            and candidate["old"]["nll"] <= parent["old"]["nll"] + .10 + 1e-12
            and candidate["old"]["top1"] >= parent["old"]["top1"] - .02 - 1e-12)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    for seed in PINS:
        parser.add_argument(f"--archive{seed}", type=Path, required=True)
    parser.add_argument("--study", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--resume", type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    pins = {name: sha((args.study / name).read_bytes()) for name in ("ALL_HEADS.npz", "HELD_SCORES.npz", "SELECTION.json")}
    selection = json.loads((args.study / "SELECTION.json").read_text())
    if selection["heads_sha256"] != pins["ALL_HEADS.npz"] or selection["held_decoded"]:
        raise ValueError("original selected-head seal does not establish pre-held identity")
    if args.resume is not None:
        prior_protocol = json.loads((args.resume / "PROTOCOL.json").read_text())
        if prior_protocol["selected_study_files"] != pins or prior_protocol["binary_sha256"] != sha(args.binary.read_bytes()):
            raise ValueError("continuation must keep original candidate, input and executable identities")
        interruption = json.loads((args.resume / "INTERRUPTION.json").read_text())
        if interruption["status"] != "INTERRUPTED_ENOSPC" or interruption["completed_native_invocations"] != 8:
            raise ValueError("only the recorded pre-dispatch disk interruption is supported")
    protocol = {"schema": "hepta.shared-cosine-selected-native-protocol.v1",
                "selected_study_files": pins, "held_pins": HELD_PINS, "parent_basis_pins": PINS,
                "binary_sha256": sha(args.binary.read_bytes()), "arms": ARMS, "seeds": list(PINS),
                "source_sha256": {p.name: sha(p.read_bytes()) for p in (Path(__file__), Path(__file__).with_name("qualify_actual.py"))},
                "maximum_native_processes": 12, "process_timeout_seconds": 45,
                "parity_max_absolute": 1e-9, "candidate_selection_or_training_allowed": False,
                "historical_held_already_seen": True, "new_model_quality_claim": False,
                "autograd_calls": 0, "full_encoder_native": False,
                "scope": "Native numerical and held-gate replay only; proposals and heads already selected by separate prior study."}
    if args.resume is not None:
        protocol["continuation_of_protocol_sha256"] = sha((args.resume / "PROTOCOL.json").read_bytes())
        protocol["interruption_sha256"] = sha((args.resume / "INTERRUPTION.json").read_bytes())
        protocol["completed_native_outputs_reused"] = 8
        protocol["maximum_new_native_processes"] = 4
    write_json(args.out / "PROTOCOL.json", protocol)
    heads = np.load(args.study / "ALL_HEADS.npz", allow_pickle=False)
    reference = np.load(args.study / "HELD_SCORES.npz", allow_pickle=False)
    rows = []
    for seed in PINS:
        archive = getattr(args, f"archive{seed}")
        basis = cached_arrays(archive, seed)
        with tarfile.open(archive) as stream:
            held_bytes = stream.extractfile("held.npz").read()
        if sha(held_bytes) != HELD_PINS[seed]:
            raise ValueError("held source digest changed")
        with np.load(io.BytesIO(held_bytes), allow_pickle=False) as stream:
            keys, labels = stream["held"].astype(np.float64), stream["held_y"].astype(np.int64)
            if not np.array_equal(stream["text"], basis["text"]) or not np.array_equal(stream["W0"], basis["W0"]):
                raise ValueError("held/source original parent and text differ")
        text, w0 = basis["text"].astype(np.float64), basis["W0"].astype(np.float64)
        parent_metrics = None
        for arm in ARMS:
            key = f"{seed}/{arm}"
            stored = heads[key]
            if stored.dtype != np.dtype("float32") or stored.shape != (96, 256):
                raise ValueError("selected candidate is not the original finite F32 head")
            weight = stored.astype(np.float64)
            label = f"{seed}-{arm}"
            source, destination = args.out / f"{label}.input", args.out / f"{label}.output"
            reused = args.resume is not None and (args.resume / f"{label}.output").exists()
            if reused:
                source, destination = args.resume / f"{label}.input", args.resume / f"{label}.output"
                expected_bytes = b"HCOSM1\0\0" + struct.pack("<4I", len(keys), len(text), 96, 256)
                expected_bytes += b"".join(np.asarray(a, dtype="<f8").tobytes(order="C") for a in (weight, keys, text, weight - w0))
                expected_bytes += np.asarray(labels, dtype="<u4").tobytes()
                if source.read_bytes() != expected_bytes:
                    raise ValueError("completed original native input differs from reconstructed fixed request")
                receipt = {"reused_original_completed_output": True,
                           "stdout_receipt": "UNKNOWN: original controller had not persisted it before disk failure"}
                wall = None
            else:
                write_input(source, weight, keys, text, weight - w0, labels)
                started = time.perf_counter()
                result = subprocess.run([str(args.binary), str(source), str(destination)], capture_output=True,
                                        text=True, timeout=45, check=False)
                wall = time.perf_counter() - started
                if result.returncode:
                    raise RuntimeError(f"selected native {label} failed: {result.stderr[:1000]}")
                receipt = json.loads(result.stdout)
            output = read_output(destination)
            maximum = float(np.max(np.abs(output["scores"] - reference[key])))
            measured = metrics(output["scores"], labels)
            if arm == "parent":
                parent_metrics = measured
            row = {"seed": seed, "arm": arm, "numeric_pass": maximum <= 1e-9,
                   "max_score_error_to_sealed_python": maximum,
                   "stored_head_sha256": sha(stored.tobytes(order="C")),
                   "changed_f32_words_from_parent": int(np.count_nonzero(stored.view(np.uint32) != basis["W0"].view(np.uint32))),
                   "text_max_absolute_change_from_parent": float(np.max(np.abs(text @ (weight - w0)))),
                   "native_held_metrics": measured, "held_quality_eligible": eligible(measured, parent_metrics),
                   "input_sha256": sha(source.read_bytes()), "output_sha256": sha(destination.read_bytes()),
                   "native_receipt": receipt, "process_wall_seconds": wall,
                   "native_compute_seconds": output["seconds"], "reused_original_output": reused,
                   "parameter_or_source_mutation": False, "production_adoption": False}
            rows.append(row)
    for name, digest in pins.items():
        if sha((args.study / name).read_bytes()) != digest:
            raise ValueError("sealed selected study changed during native replay")
    result = {"schema": "hepta.shared-cosine-selected-native-result.v1",
              "status": "PASS" if all(r["numeric_pass"] for r in rows) else "FAIL",
              "protocol_sha256": sha((args.out / "PROTOCOL.json").read_bytes()), "rows": rows,
              "native_processes": 12, "full_encoder_forwards": 0, "cached_head_contexts": 12,
              "new_native_processes_in_this_invocation": 4 if args.resume else 12,
              "gradient_evaluations": 12, "score_jvps": 12, "score_vjps": 24, "ggn_hvps": 12,
              "parameter_edits": 0, "optimizer_steps": 0,
              "held_quality_passes": {arm: sum(r["held_quality_eligible"] for r in rows if r["arm"] == arm) for arm in ARMS},
              "new_scientific_holdout": False, "model_quality_improvement_qualified_by_replay": False}
    write_json(args.out / "RESULT.json", result)
    print(json.dumps({"status": result["status"], "held_quality_passes": result["held_quality_passes"], "result": str(args.out / "RESULT.json")}))
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
