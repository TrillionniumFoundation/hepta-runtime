#!/usr/bin/env python3
"""Frozen real-checkpoint numerical qualification, without fitting or activation.

NumPy evaluates the original two projected branches independently of the Rust
metric quotient. Archives are read in memory; no pickle or archive extraction.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import time

os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
import numpy as np

PINS = {
    137: ("af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2", "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4"),
    311: ("d2e905d67b336ba3091825076d91986db9e50bc2f84b0bf491f7d3c69d05ba5b", "674e1489cf3020d9013aa3ade1fbca8b99e235a21ee04de8012e862c8ed28bba"),
    557: ("18ea07d54ef3788ef4ca7b393c087cba7447a84e69061a28e496a9ec0b19e772", "8e31faf9f7e9a8f11474ebe1ccb3db2f87aaedf20f85e543969e128e2fb79dc8"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def cached_arrays(archive, seed):
    with tarfile.open(archive) as source:
        members = {p.name: p for p in source.getmembers() if p.isfile()}
        if len(members) != len([p for p in source.getmembers() if p.isfile()]):
            raise ValueError("duplicate archive names")
        basis = source.extractfile(members["basis.npz"]).read()
        parent = source.extractfile(members["parent.pt"]).read()
    if (sha(basis), sha(parent)) != PINS[seed]:
        raise ValueError("actual parent or basis digest does not match frozen source")
    with np.load(io.BytesIO(basis), allow_pickle=False) as data:
        arrays = {k: data[k].copy() for k in ("W0", "train", "train_y", "text")}
    shapes = {k: arrays[k].shape for k in arrays}
    if shapes != {"W0": (96, 256), "train": (4984, 96), "train_y": (4984,), "text": (72, 96)}:
        raise ValueError("actual cached feature shapes changed")
    return arrays


def write_input(path, weight, keys, text, direction, labels):
    n, d = keys.shape
    c, o = len(text), weight.shape[1]
    with path.open("xb") as stream:
        stream.write(b"HCOSM1\0\0" + struct.pack("<4I", n, c, d, o))
        for array in (weight, keys, text, direction):
            stream.write(np.asarray(array, dtype="<f8").tobytes(order="C"))
        stream.write(np.asarray(labels, dtype="<u4").tobytes())


def read_output(path):
    data = path.read_bytes()
    if data[:8] != b"HCOSO1\0\0":
        raise ValueError("native output schema changed")
    n, c, d, o = struct.unpack_from("<4I", data, 8)
    loss, seconds, work = struct.unpack_from("<ddQ", data, 24)
    position, output = 48, {"loss": loss, "seconds": seconds, "work": work}
    for key, shape in (("scores", (n, c)), ("gradient_metric", (d, d)),
                       ("gradient_weights", (d, o)), ("jvp", (n, c)),
                       ("ggn_weights", (d, o)), ("metric", (d, d))):
        count = int(np.prod(shape))
        output[key] = np.frombuffer(data, dtype="<f8", offset=position, count=count).reshape(shape)
        position += count * 8
    if position != len(data):
        raise ValueError("native output has trailing bytes")
    return output


def direct_forward(weight, keys, text, labels):
    a, b = keys @ weight, text @ weight
    an = np.linalg.norm(a, axis=1, keepdims=True)
    bn = np.linalg.norm(b, axis=1, keepdims=True)
    if min(an.min(), bn.min()) <= 1e-12:
        raise ValueError("reference norm outside smooth admitted domain")
    u, v = a / an, b / bn
    scores = 12 * (u @ v.T)
    centered = scores - scores.max(axis=1, keepdims=True)
    probabilities = np.exp(centered)
    probabilities /= probabilities.sum(axis=1, keepdims=True)
    log_probs = centered - np.log(np.exp(centered).sum(axis=1, keepdims=True))
    loss = float(-log_probs[np.arange(len(keys)), labels].mean())
    return {"scores": scores, "probabilities": probabilities, "loss": loss,
            "u": u, "v": v, "an": an, "bn": bn}


def norm_chain(delta, normalized, norm):
    return (delta - normalized * (delta * normalized).sum(axis=1, keepdims=True)) / norm


def direct_reference(weight, keys, text, labels, direction):
    context = direct_forward(weight, keys, text, labels)
    u, v = context["u"], context["v"]
    a, b = context["an"], context["bn"]
    tangent = context["probabilities"].copy()
    tangent[np.arange(len(keys)), labels] -= 1
    tangent /= len(keys)

    def vjp(cotangent):
        ga = norm_chain(12 * (cotangent @ v), u, a)
        gb = norm_chain(12 * (cotangent.T @ u), v, b)
        return keys.T @ ga + text.T @ gb, keys.T @ ga

    du, dv = norm_chain(keys @ direction, u, a), norm_chain(text @ direction, v, b)
    jvp = 12 * (du @ v.T + u @ dv.T)
    probability = context["probabilities"]
    hvalue = probability * (jvp - (probability * jvp).sum(axis=1, keepdims=True)) / len(keys)
    gradient, frozen_text_gradient = vjp(tangent)
    ggn, _ = vjp(hvalue)
    return dict(context, gradient_weights=gradient, frozen_text_gradient=frozen_text_gradient,
                ggn_weights=ggn, jvp=jvp, frozen_text_jvp=12 * du @ v.T)


def errors(actual, expected):
    delta = np.asarray(actual) - expected
    return {"max_abs": float(np.max(np.abs(delta))),
            "relative_l2": float(np.linalg.norm(delta) / max(np.linalg.norm(expected), 1e-30))}


def run(binary, archive, seed, out):
    started = time.perf_counter()
    data = cached_arrays(archive, seed)
    weight, keys, text = [data[k].astype(np.float64) for k in ("W0", "train", "text")]
    labels = data["train_y"].astype(np.int64)
    direction = np.random.default_rng(20261129 + seed).normal(size=weight.shape)
    direction *= np.linalg.norm(weight) / np.linalg.norm(direction)
    input_path, output_path = out / f"input-{seed}.bin", out / f"output-{seed}.bin"
    write_input(input_path, weight, keys, text, direction, labels)
    launched = time.perf_counter()
    process = subprocess.run([str(binary), str(input_path), str(output_path)], capture_output=True,
                             text=True, timeout=45, check=False)
    launch_seconds = time.perf_counter() - launched
    if process.returncode != 0:
        raise RuntimeError(f"native failed for {seed}: {process.stderr[:2000]}")
    receipt = json.loads(process.stdout)
    actual = read_output(output_path)
    began = time.perf_counter()
    expected = direct_reference(weight, keys, text, labels, direction)
    reference_seconds = time.perf_counter() - began
    numerical = {name: errors(actual[name], expected[name]) for name in
                 ("scores", "gradient_weights", "jvp", "ggn_weights")}
    # Central differences use the original 256-dimensional factor, not the metric code.
    step = 1e-5
    plus = direct_forward(weight + step * direction, keys, text, labels)
    minus = direct_forward(weight - step * direction, keys, text, labels)
    fd_scores = (plus["scores"] - minus["scores"]) / (2 * step)
    fd_loss = (plus["loss"] - minus["loss"]) / (2 * step)
    exact_directional = float(np.sum(actual["gradient_weights"] * direction))
    frozen_directional = float(np.sum(expected["frozen_text_gradient"] * direction))
    ggn_curvature = float(np.sum(direction * actual["ggn_weights"]))
    gradient_diff = errors(expected["frozen_text_gradient"], expected["gradient_weights"])
    jvp_diff = errors(expected["frozen_text_jvp"], expected["jvp"])
    finite_difference = {"scores": errors(actual["jvp"], fd_scores),
                         "objective_directional": fd_loss,
                         "native_directional": exact_directional,
                         "absolute_directional_error": abs(fd_loss - exact_directional),
                         "frozen_text_directional_error": abs(fd_loss - frozen_directional)}
    passed = (all(v["max_abs"] <= 1e-9 for v in numerical.values())
              and abs(actual["loss"] - expected["loss"]) <= 1e-11
              and finite_difference["scores"]["max_abs"] <= 1e-6
              and finite_difference["absolute_directional_error"] <= 1e-7
              and ggn_curvature >= -1e-10)
    result = {"seed": seed, "passed": bool(passed), "basis_sha256": PINS[seed][0],
              "parent_sha256": PINS[seed][1], "archive_sha256": sha(archive.read_bytes()),
              "input_sha256": sha(input_path.read_bytes()), "output_sha256": sha(output_path.read_bytes()),
              "native_receipt": receipt, "native_wall_including_io_seconds": launch_seconds,
              "numpy_original_factor_reference_seconds": reference_seconds,
              "numerical_comparison": numerical, "finite_difference": finite_difference,
              "ce_loss_absolute_error": abs(actual["loss"] - expected["loss"]),
              "ggn_directional_curvature": ggn_curvature,
              "frozen_text_negative_control": {"gradient_error": gradient_diff, "jvp_error": jvp_diff,
                   "missing_text_branch_is_different_objective": True},
              "parent_weights_changed": False, "new_quality_evaluation": False,
              "uses_historical_cached_train_features": True, "held_arrays_loaded": False,
              "full_model_native_encoder_executed": False, "total_seconds": time.perf_counter() - started}
    write_json(out / f"result-{seed}.json", result)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--archive137", type=Path, required=True)
    parser.add_argument("--archive311", type=Path, required=True)
    parser.add_argument("--archive557", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    source = Path(__file__).parent
    protocol = {"schema": "hepta.shared-cosine-metric-actual-qualification.v1", "seeds": list(PINS),
                "frozen_parent_basis_sha256": PINS, "binary_sha256": sha(args.binary.read_bytes()),
                "source_sha256": {str(p.relative_to(source)): sha(p.read_bytes())
                                  for p in [Path(__file__), *sorted((source / "src").glob("*.rs"))]},
                "numpy_version": np.__version__, "maximum_native_processes": 3,
                "native_time_limit_each_seconds": 45, "native_compute_deadline_seconds": 30,
                "maximum_weight_edits": 0, "maximum_optimizer_steps": 0,
                "parity_max_abs": 1e-9, "fd_score_max_abs": 1e-6, "fd_loss_max_abs": 1e-7,
                "automatic_retry": False, "gradient_free_claim": False,
                "scope": "Pure CE quotient differential qualification; full factor, both tied branches. No new fitting, quality claim, Rust encoder, adoption or lifecycle change."}
    write_json(args.out / "PROTOCOL.json", protocol)
    records = [run(args.binary, getattr(args, f"archive{seed}"), seed, args.out) for seed in PINS]
    result = {"schema": "hepta.shared-cosine-metric-actual-result.v1",
              "status": "PASS" if all(r["passed"] for r in records) else "FAIL",
              "protocol_sha256": sha((args.out / "PROTOCOL.json").read_bytes()), "records": records,
              "native_processes": 3, "original_factor_reference_contexts": 9,
              "native_score_contexts": 3, "native_jvps": 3, "native_vjps": 6,
              "native_ggn_hvps": 3, "native_gradient_evaluations": 3,
              "optimizer_steps": 0, "weight_edits": 0, "held_evaluations": 0}
    write_json(args.out / "RESULT.json", result)
    print(json.dumps({"status": result["status"], "records": len(records), "output": str(args.out / "RESULT.json")}))
    if result["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
