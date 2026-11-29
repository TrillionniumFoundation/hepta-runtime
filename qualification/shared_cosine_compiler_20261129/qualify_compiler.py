"""Bounded real-source qualification of the native proposal compiler.

This source was written while the executor was unavailable. It has NOT been run.
No held archive is opened. Native proposals must all be sealed before a separate
source-adapter/transaction qualification may load the previously seen held data.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import time

# Keep linear algebra comparison within one declared CPU worker.
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"
import numpy as np

SEEDS = (137, 311, 557)
PINS = {
    137: ("cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4",
          "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2"),
    311: ("674e1489cf3020d9013aa3ade1fbca8b99e235a21ee04de8012e862c8ed28bba",
          "d2e905d67b336ba3091825076d91986db9e50bc2f84b0bf491f7d3c69d05ba5b"),
    557: ("8e31faf9f7e9a8f11474ebe1ccb3db2f87aaedf20f85e543969e128e2fb79dc8",
          "18ea07d54ef3788ef4ca7b393c087cba7447a84e69061a28e496a9ec0b19e772"),
}
REFERENCE_SELECTION = "28c39200870893c34180413befe25b8bb8bc99431e3b4eef6f1fcbe48569eaff"
REFERENCE_HEADS = "cd4578fe0e4e128ac32b46a98d5d8fcbe1438afefad94867ed9127cd8f24bd20"
TOLERANCES = {
    "gradient_relative_l2": 1e-8,
    "rank16_projector_frobenius": 1e-5,
    "native_basis_max_orthogonality_error": 1e-10,
    "raw_delta_relative_l2": 1e-5,
    "native_dev_score_max_abs": 1e-9,
    "native_dev_metric_max_abs": 1e-9,
    "original_v4_selected_dev_score_max_abs": 1e-4,
}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return Path(path).read_bytes()

def save(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

def relative(a, b):
    return float(np.linalg.norm(a-b)/max(np.linalg.norm(b), 1e-30))

def score(x, text, weight):
    a, b = x@weight, text@weight
    an = np.linalg.norm(a, axis=1, keepdims=True)
    bn = np.linalg.norm(b, axis=1, keepdims=True)
    if min(an.min(), bn.min()) <= 1e-12:
        raise ValueError("reference near-zero norm")
    return 12*(a/an)@(b/bn).T

def gradient(x, text, y, weight):
    # Independent factor-space chain rule; Rust differentiates its Gram quotient.
    a, b = x@weight, text@weight
    an = np.linalg.norm(a, axis=1, keepdims=True)
    bn = np.linalg.norm(b, axis=1, keepdims=True)
    u, v = a/an, b/bn
    z = 12*u@v.T
    p = np.exp(z-z.max(axis=1, keepdims=True))
    p /= p.sum(axis=1, keepdims=True)
    new = y < 36
    g = np.zeros_like(p)
    g[new] = p[new]
    g[np.flatnonzero(new), y[new]] -= 1
    g[new] /= new.sum()
    du, dv = 12*g@v, 12*g.T@u
    da = (du-u*np.sum(du*u, axis=1, keepdims=True))/an
    db = (dv-v*np.sum(dv*v, axis=1, keepdims=True))/bn
    return x.T@da+text.T@db

def measure(z, y):
    centered = z-z.max(axis=1, keepdims=True)
    loss = np.log(np.exp(centered).sum(axis=1))-centered[np.arange(len(y)), y]
    good = z.argmax(axis=1) == y
    return {name: {"nll": float(loss[m].mean()), "top1": float(good[m].mean()), "n": int(m.sum())}
            for name, m in (("new", y<36), ("old", y>=36), ("all", np.ones(len(y), dtype=bool)))}

def gates(candidate, parent):
    retained = (candidate["old"]["nll"] <= parent["old"]["nll"]+.10+1e-12
                and candidate["old"]["top1"] >= parent["old"]["top1"]-.02-1e-12)
    return retained, retained and candidate["new"]["nll"] <= parent["new"]["nll"]-.10+1e-12

def represented_integer(word):
    exponent, fraction = (word >> 23) & 255, word & 0x7fffff
    if exponent == 255:
        raise ValueError("nonfinite represented word")
    value = fraction if exponent == 0 else (fraction | 0x800000) << (exponent-1)
    return -value if word >> 31 else value

def exact_radius(parent, candidate):
    a = [represented_integer(int(w)) for w in np.frombuffer(parent, dtype="<u4")]
    b = [represented_integer(int(w)) for w in np.frombuffer(candidate, dtype="<u4")]
    if len(a) != 24576 or len(b) != 24576:
        raise ValueError("fixed radius shape")
    return 25*sum((x-y)**2 for x, y in zip(a, b)) <= sum(x*x for x in a)

def source(archive, seed, output):
    result = {}
    with tarfile.open(archive, "r") as tar:
        members = tar.getmembers()
        for index, name in enumerate(("parent.pt", "basis.npz")):
            matches = [item for item in members if item.name == name]
            if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 4*1024*1024:
                raise ValueError("fixed original tar member")
            value = tar.extractfile(matches[0]).read()
            if digest(value) != PINS[seed][index]:
                raise ValueError("complete original input identity")
            path = output/name
            with path.open("xb") as stream:
                stream.write(value)
            result[name] = (path, value)
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--python-evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    reference = args.python_evidence
    seal_bytes = read(reference/"SELECTION.json")
    if digest(seal_bytes) != REFERENCE_SELECTION or digest(read(reference/"SELECTED_HEADS.npz")) != REFERENCE_HEADS:
        raise ValueError("frozen Python V4 evidence differs")
    reference_seal = json.loads(seal_bytes)
    if digest(read(reference/"RAW_DELTAS.npz")) != reference_seal["deltas_sha256"]:
        raise ValueError("frozen Python raw-delta container differs")
    args.output.mkdir(exist_ok=False)
    protocol = {
        "schema": "hepta.native-objective-compiler.real-source-qualification.v1",
        "driver_sha256": digest(read(__file__)), "native_binary_sha256": digest(read(binary)),
        "inputs": PINS, "reference_selection_sha256": REFERENCE_SELECTION,
        "reference_heads_sha256": REFERENCE_HEADS,
        "reference_deltas_sha256": reference_seal["deltas_sha256"],
        "tolerances": TOLERANCES, "external_timeout_seconds_per_native_invocation": 75,
        "native_charged_upper_bounds": {"gradients": 3, "exact_jvps": 48, "svd": 3, "eigh": 3,
                                       "train_contexts": 3, "dev_contexts": 12, "held_contexts": 0},
        "independent_reference_bounds": {"gradients": 3, "svd": 3, "dev_contexts": 15,
                                          "exact_jvps": 0, "held_contexts": 0},
        "reference_blas_environment": {k: os.environ[k] for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")},
        "gradient_free": False, "optimizer_updates": 0, "historical_held_known": True,
        "new_held_loaded": False, "promotion": False, "retry": "none",
    }
    save(args.output/"PROTOCOL.json", protocol)
    rows = {}
    source_data = {}
    # Freeze every native selected head before any comparison with Python choices.
    for seed in SEEDS:
        directory = args.output/str(seed)
        directory.mkdir()
        inputs = source(args.archives/f"basis-parent-{seed}.tar", seed, directory)
        source_data[seed] = inputs["basis.npz"][1]
        started = time.perf_counter()
        with (directory/"stdout.json").open("xb") as stdout, (directory/"stderr.txt").open("xb") as stderr:
            process = subprocess.run([str(binary), str(inputs["parent.pt"][0]),
                                      str(inputs["basis.npz"][0]), str(directory/"native")],
                                     stdout=stdout, stderr=stderr, timeout=75, check=False)
        seconds = time.perf_counter()-started
        if process.returncode != 0:
            raise RuntimeError(f"native seed {seed} failed; no automatic retry")
        report = json.loads(read(directory/"native"/"RESULT.json"))
        if (not report["completed"] or report["held_loaded"] or report["promotion"]
                or report["intent"]["executable_sha256"] != protocol["native_binary_sha256"]):
            raise ValueError("native completion contract")
        for name, expected in report["artifacts"].items():
            if digest(read(directory/"native"/name)) != expected:
                raise ValueError("native artifact changed")
        rows[seed] = {"native_result_sha256": digest(read(directory/"native"/"RESULT.json")),
                      "selected_sha256": digest(read(directory/"native"/"selected.f32")),
                      "native_process_seconds": seconds, "native": report}
    save(args.output/"NATIVE_SELECTION_SEAL.json", {
        "protocol_sha256": digest(read(args.output/"PROTOCOL.json")),
        "selected": {str(s): rows[s]["selected_sha256"] for s in SEEDS},
        "no_held_loaded": True, "no_reference_choice_substitution": True})
    comparisons = {}
    reference_dev_count = 0
    with np.load(reference/"RAW_DELTAS.npz", allow_pickle=False) as raw, np.load(reference/"SELECTED_HEADS.npz", allow_pickle=False) as heads:
        for seed in SEEDS:
            native = args.output/str(seed)/"native"
            record = rows[seed]["native"]["compilation"]
            with np.load(io.BytesIO(source_data[seed]), allow_pickle=False) as basis:
                x, t, w, dev = (basis[k].astype(np.float64) for k in ("train", "text", "W0", "dev"))
                y, dy = basis["train_y"], basis["dev_y"]
            parent_bytes = w.astype("<f4").tobytes()
            grad = gradient(x, t, y, w)
            left, _, right = np.linalg.svd(grad, full_matrices=False)
            basis_ref = np.einsum("ir,rj->rij", left[:, :16], right[:16]).reshape(16, -1)
            basis_native = np.fromfile(native/"directions.f64", dtype="<f8").reshape(16, -1)
            overlap = basis_native@basis_ref.T
            native_gram = basis_native@basis_native.T
            reference_gram = basis_ref@basis_ref.T
            orthogonality_error = float(np.max(np.abs(native_gram-np.eye(16))))
            # General frame-operator identity; the independent Gram gate is also required.
            squared = (np.sum(native_gram*native_gram)+np.sum(reference_gram*reference_gram)
                       -2*np.sum(overlap*overlap))
            projector_error = float(np.sqrt(max(0., squared)))
            delta = np.fromfile(native/"delta.f64", dtype="<f8").reshape(96, 256)
            values = {
                "gradient_relative_l2": relative(np.fromfile(native/"gradient.f64", dtype="<f8").reshape(96, 256), grad),
                "rank16_projector_frobenius": projector_error,
                "native_basis_max_orthogonality_error": orthogonality_error,
                "raw_delta_relative_l2": relative(delta, raw[f"{seed}/objective_matched"]),
            }
            observed = []
            scores = []
            norms = []
            metric_error = 0.
            for index in range(4):
                payload = read(native/f"candidate-{index}.f32")
                if not exact_radius(parent_bytes, payload):
                    raise ValueError("native final F32 exact radius")
                if digest(payload) != record["selection"]["candidates"][index]["candidate_sha256"]:
                    raise ValueError("candidate record is not bound to the scored bytes")
                c = np.frombuffer(payload, dtype="<f4").astype(np.float64).reshape(96, 256)
                z = score(dev, t, c)
                reference_dev_count += 1
                scores.append(z)
                norms.append(float(np.linalg.norm(c-w)))
                observed.append(measure(z, dy))
            for index in range(4):
                retained, quality = gates(observed[index], observed[0])
                candidate = record["selection"]["candidates"][index]
                for group in ("new", "old", "all"):
                    for metric in ("nll", "top1", "n"):
                        metric_error = max(metric_error, abs(observed[index][group][metric]-candidate["metrics"][group][metric]))
                if abs(norms[index]-candidate["norm"]) > 1e-10:
                    raise ValueError("independent represented norm differs")
                if (retained, quality) != (candidate["retention_pass"], candidate["quality_pass"]):
                    raise ValueError("unchanged native dev gate differs")
            winner = min([i for i in range(4) if gates(observed[i], observed[0])[0]],
                         key=lambda i: (observed[i]["new"]["nll"],
                                        norms[i], i))
            if winner != record["selection"]["index"]:
                raise ValueError("independent dev selection differs")
            selected_bytes = read(native/"selected.f32")
            chosen_bytes = read(native/f"candidate-{winner}.f32")
            chosen_record = record["selection"]["candidates"][winner]
            if (selected_bytes != chosen_bytes
                    or digest(selected_bytes) != record["candidate_sha256"]
                    or digest(selected_bytes) != chosen_record["candidate_sha256"]
                    or not exact_radius(parent_bytes, selected_bytes)):
                raise ValueError("actual selected bytes are not the admitted scored winner")
            native_scores = np.fromfile(native/"selected-dev.scores.f64", dtype="<f8").reshape(1147, 72)
            values["native_dev_metric_max_abs"] = float(metric_error)
            values["native_dev_score_max_abs"] = float(np.max(np.abs(native_scores-scores[winner])))
            old = heads[f"{seed}/objective_matched"].astype(np.float64)
            old_bytes = old.astype("<f4").tobytes()
            if old_bytes == read(native/"selected.f32"):
                old_scores = scores[winner]
            else:
                old_scores = score(dev, t, old)
                reference_dev_count += 1
            values["original_v4_selected_dev_score_max_abs"] = float(np.max(np.abs(native_scores-old_scores)))
            original_choice = reference_seal["parents"][str(seed)]["objective_matched"]
            values["original_v4_choice_equal"] = winner == original_choice["index"]
            values["original_v4_argmax_equal"] = bool(np.array_equal(native_scores.argmax(1), old_scores.argmax(1)))
            values["original_v4_f32_bytes_equal"] = old_bytes == read(native/"selected.f32")
            values["numerical_pass"] = (all(values[k] <= v for k, v in TOLERANCES.items())
                                        and values["original_v4_choice_equal"] and values["original_v4_argmax_equal"])
            comparisons[str(seed)] = values
    result = {
        "protocol_sha256": digest(read(args.output/"PROTOCOL.json")),
        "selection_seal_sha256": digest(read(args.output/"NATIVE_SELECTION_SEAL.json")),
        "rows": comparisons, "all_pass": all(r["numerical_pass"] for r in comparisons.values()),
        "native_completed": {"gradients": 3, "exact_jvps": 48, "train_contexts": 3, "dev_contexts": 12},
        "independent_reference_completed": {"gradients": 3, "svd": 3, "dev_contexts": reference_dev_count},
        "new_held_loaded": False, "native_held_transaction": "PENDING",
        "production_promotion": False,
    }
    save(args.output/"RESULT.json", result)
    print(json.dumps(result, sort_keys=True))
    if not result["all_pass"]:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
