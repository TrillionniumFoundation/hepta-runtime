#!/usr/bin/env python3
"""Qualify three fixed real-source rank certificates; never score or edit a model.

The only decoded basis arrays are W0, train, train_y, and text. Original source
hashes and stored/logical head equality precede every native invocation. A new
output directory and pre-invocation claims prevent this driver silently retrying
an unknown process. Raw temporary matrix payloads are not retained in evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import tempfile
import time

os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
import numpy as np

BASIS_SHA = "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2"
PARENT_SHA = "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4"
STORAGE_SHA = "924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9"
HEAD_SHA = "ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6"
ORDER = ("retention", "parent_transpose", "text_transpose")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_new(path, data):
    with path.open("x") as out:
        json.dump(data, out, indent=2, sort_keys=True, allow_nan=False)
        out.write("\n")


def authenticated_inputs(basis_path, parent_path):
    basis, parent = basis_path.read_bytes(), parent_path.read_bytes()
    if sha(basis) != BASIS_SHA or sha(parent) != PARENT_SHA:
        raise ValueError("complete original basis/checkpoint SHA differs")
    # np.load is lazy: the DEV entries are not decoded.
    with np.load(io.BytesIO(basis), allow_pickle=False) as source:
        arrays = {k: source[k].copy() for k in ("W0", "train", "train_y", "text")}
    if {k: v.shape for k, v in arrays.items()} != {
        "W0": (96, 256), "train": (4984, 96), "train_y": (4984,), "text": (72, 96)
    }:
        raise ValueError("original cached feature shapes differ")
    if any(arrays[k].dtype != np.dtype("float32") for k in ("W0", "train", "text")):
        raise ValueError("rank inputs must be original F32 values")
    storage = parent[2493568:2493568 + 96 * 256 * 4]
    if sha(storage) != STORAGE_SHA:
        raise ValueError("original storage digest differs")
    logical = np.frombuffer(storage, dtype="<f4").reshape(256, 96).T.copy()
    if sha(logical.tobytes()) != HEAD_SHA or not np.array_equal(logical, arrays["W0"]):
        raise ValueError("basis logical W differs from authenticated checkpoint storage")
    return {"retention": arrays["train"][arrays["train_y"] >= 36],
            "parent_transpose": arrays["W0"].T, "text_transpose": arrays["text"].T}


def run(args):
    started = time.perf_counter()
    args.out.mkdir(parents=True, exist_ok=False)
    here = Path(__file__).resolve().parent
    reference_bytes = (here / "REFERENCE.json").read_bytes()
    reference = json.loads(reference_bytes)
    matrices = authenticated_inputs(args.basis, args.parent)
    binary = args.binary.resolve(strict=True)
    binary_sha = sha(binary.read_bytes())
    protocol = {
        "schema": "hepta.dyadic-rank.actual-protocol.v1", "source_basis_sha256": BASIS_SHA,
        "source_parent_sha256": PARENT_SHA, "logical_head_sha256": HEAD_SHA,
        "binary_sha256": binary_sha, "reference_sha256": sha(reference_bytes),
        "driver_sha256": sha(Path(__file__).read_bytes()),
        "source_sha256": {str(p.relative_to(here)): sha(p.read_bytes())
                          for p in [here / "Cargo.toml", here / "Cargo.lock", *sorted((here / "src").glob("*.rs"))]},
        "matrix_order": list(ORDER), "maximum_native_processes": 3, "process_timeout_seconds": 30,
        "automatic_retry": False, "new_output_directory_required": True,
        "native_rank_computations_are_model_forwards": False,
        "model_forwards": 0, "gradient_calls": 0, "weight_edits": 0,
        "dev_arrays_loaded": False, "held_arrays_loaded": False, "promotion": False,
        "numpy": np.__version__, "python": platform.python_version(),
    }
    write_new(args.out / "PROTOCOL.json", protocol)
    records, claims, failure = [], 0, None
    try:
        with tempfile.TemporaryDirectory(prefix="hepta-rank-input-") as temporary:
            for name in ORDER:
                matrix = matrices[name]
                raw = np.asarray(matrix, dtype="<f4", order="C").tobytes()
                payload = b"HCRANK01" + struct.pack("<II", *matrix.shape) + raw
                expected = reference["matrices"][name]
                if (sha(raw) != expected["raw_f32_sha256"]
                        or sha(payload) != expected["input_sha256"]):
                    raise ValueError(f"{name}: derived input differs from frozen Python oracle")
                path = Path(temporary) / (name + ".hcrank")
                path.write_bytes(payload)
                claim = {"name": name, "input_sha256": sha(payload), "binary_sha256": binary_sha,
                         "command": expected["command"], "retries": 0}
                write_new(args.out / (name + ".claim.json"), claim)
                claims += 1
                launched = time.perf_counter()
                usage0 = resource.getrusage(resource.RUSAGE_CHILDREN)
                try:
                    process = subprocess.run([str(binary), expected["command"], str(path)],
                                             capture_output=True, text=True, timeout=30, check=False)
                except BaseException as error:
                    usage1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    write_new(args.out / (name + ".unknown.json"), {
                        "status": "UNKNOWN_NOT_RETRIED", "error": str(error)[:1000],
                        "wall_seconds": time.perf_counter() - launched,
                        "cpu_seconds": usage1.ru_utime + usage1.ru_stime - usage0.ru_utime - usage0.ru_stime,
                    })
                    raise
                usage1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                record = {"name": name, "input_sha256": sha(payload),
                          "returncode": process.returncode,
                          "wall_seconds": time.perf_counter() - launched,
                          "cpu_user_seconds": usage1.ru_utime - usage0.ru_utime,
                          "cpu_system_seconds": usage1.ru_stime - usage0.ru_stime,
                          "stdout_sha256": sha(process.stdout.encode()), "stderr": process.stderr[:2000]}
                if process.returncode != 0 or len(process.stdout) > 100_000:
                    write_new(args.out / (name + ".failure.json"), record)
                    raise RuntimeError(f"{name}: native execution failed")
                result = json.loads(process.stdout)
                compare = ("rows", "columns", "field_rank", "minor_rows_in_order", "minor_columns",
                           "minor_determinant_mod_prime", "field_nullity", "right_nullspace_mod_prime")
                mismatches = [key for key in compare if result[key] != expected[key]]
                expected_status = ("BLOCKED_FOR_DECLARED_NORM_LOCKED_FAMILY"
                                   if name == "retention" else "UNRESOLVED")
                if (result["prime"] != reference["prime"] or not result["certified_full_column_rank"]
                        or result["family_status"] != expected_status):
                    mismatches.append("family_or_prime")
                if (sha(path.read_bytes()) != sha(payload) or sha(binary.read_bytes()) != binary_sha):
                    mismatches.append("input_or_binary_changed")
                record.update(native=result, matches_python_reference=not mismatches,
                              mismatched_fields=mismatches)
                write_new(args.out / (name + ".result.json"), record)
                records.append(record)
                if mismatches:
                    raise RuntimeError(f"{name}: native/oracle mismatch {mismatches}")
    except BaseException as error:
        failure = str(error)[:2000]
    result = {
        "schema": "hepta.dyadic-rank.actual-result.v1",
        "status": "PASS" if failure is None and len(records) == 3 else "FAIL_OR_UNKNOWN",
        "protocol_sha256": sha((args.out / "PROTOCOL.json").read_bytes()),
        "process_claims": claims, "completed_records": records, "error": failure,
        "source_unchanged": sha(args.basis.read_bytes()) == BASIS_SHA and sha(args.parent.read_bytes()) == PARENT_SHA,
        "wall_seconds": time.perf_counter() - started,
        "model_forwards": 0, "gradient_calls": 0, "weight_edits": 0, "promotion": False,
        "raw_matrices_in_evidence": False,
        "scope": "Native exact rank and conditional family refusal; no unrestricted impossibility, fresh quality, or production authority",
    }
    write_new(args.out / "RESULT.json", result)
    print(json.dumps({"status": result["status"], "process_claims": claims, "output": str(args.out)}))
    return 0 if result["status"] == "PASS" and result["source_unchanged"] else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--basis", type=Path, required=True)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    raise SystemExit(run(parser.parse_args()))


if __name__ == "__main__":
    main()
