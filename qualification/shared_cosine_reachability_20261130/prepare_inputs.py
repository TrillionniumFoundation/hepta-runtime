#!/usr/bin/env python3
"""Stage the three authenticated rank inputs separately from source/evidence.

These payloads contain historical raw train features. They are temporary compute
inputs, not public evidence. This script never opens DEV or held arrays.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct

import numpy as np

from qualify_actual import ORDER, authenticated_inputs, sha, write_new


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--basis", type=Path, required=True)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    matrices = authenticated_inputs(args.basis, args.parent)
    reference_path = Path(__file__).resolve().parent / "REFERENCE.json"
    reference = json.loads(reference_path.read_text())
    staged = {}
    for name in ORDER:
        matrix = matrices[name]
        raw = np.asarray(matrix, dtype="<f4", order="C").tobytes()
        payload = b"HCRANK01" + struct.pack("<II", *matrix.shape) + raw
        expected = reference["matrices"][name]
        if sha(raw) != expected["raw_f32_sha256"] or sha(payload) != expected["input_sha256"]:
            raise ValueError(f"{name}: exact framed input differs from frozen Python oracle")
        staged[name] = payload
    args.out.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema": "hepta.dyadic-rank.prepared-inputs.v1",
        "source_basis_sha256": sha(args.basis.read_bytes()),
        "source_parent_sha256": sha(args.parent.read_bytes()),
        "reference_sha256": sha(reference_path.read_bytes()),
        "dev_loaded": False, "held_loaded": False, "model_forwards": 0,
        "contains_raw_train_features": True, "public_evidence": False, "files": {},
    }
    for name, payload in staged.items():
        path = args.out / (name + ".hcrank")
        with path.open("xb") as out:
            out.write(payload)
        if path.read_bytes() != payload:
            raise RuntimeError("staged bytes failed readback")
        manifest["files"][path.name] = {"bytes": len(payload), "sha256": sha(payload)}
    write_new(args.out / "MANIFEST.json", manifest)
    print(json.dumps({"status": "SOURCE_AND_INPUT_HASHES_VERIFIED", "output": str(args.out),
                      "input_count": len(staged), "model_forwards": 0}))


if __name__ == "__main__":
    main()
