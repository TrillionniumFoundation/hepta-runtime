# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""All parameter tuples on the macOS-hosted HIA emitter. No generated object is run."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf.agent import emit
from experiments.hia_u8_leaf.check import TARGETS, frame, inspect_leaf, need


def run(tool):
    need(sys.platform == "darwin", "batch transport requires macOS")
    probe = frame(TARGETS[0], dict(shape="affine", multiplier=3, offset=0))
    invalid = []
    for offset, new in ((0, 0), (7, 0), (8, 3), (9, 2), (9, 1), (12, 1), (13, 1), (14, 1), (15, 1)):
        invalid.append(probe[:offset] + bytes([new]) + probe[offset+1:])
    need(emit(tool, invalid) == [b""] * len(invalid), "native refusal")
    results = {}
    for target in TARGETS:
        acc, counts = sha256(), [0]*5
        for start in range(0, 257, 8):
            plans = [dict(shape="affine" if m < 256 else "square", multiplier=m % 256, offset=b)
                     for m in range(start, min(257, start+8)) for b in range(256)]
            inputs = [frame(target, p) for p in plans]
            outputs = emit(tool, inputs)
            need(len(outputs) == len(plans), "complete batch")
            for p, packet, raw in zip(plans, inputs, outputs):
                info = inspect_leaf(target, raw, p)
                counts[info["instructions"]-1] += 1
                acc.update(packet + struct.pack("<I", len(raw)) + raw)
        need(sum(counts) == 65792, "full parameter domain")
        results[target] = dict(sha256=acc.hexdigest(), instructions1to5=counts, inputs=sum(counts)*256)
    return dict(objects=3*65792, inputs=3*65792*256, refused=len(invalid), byTarget=results)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("grid.py MAC_EMITTER")
    print(json.dumps(run(Path(sys.argv[1])), sort_keys=True, indent=2))
