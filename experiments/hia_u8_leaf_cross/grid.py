# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise all parameters and both new layouts. No generated code is executed."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf_cross.emit import emit
from experiments.hia_u8_leaf_cross.check import TARGETS, EXTRA, frame, inspect_cross, need


def grid(tool):
    need(sys.platform == "darwin", "macOS batch adapter")
    sample = frame(EXTRA[1], dict(shape="affine", multiplier=31, offset=57))
    bad = [sample[:i]+bytes([b])+sample[i+1:] for i, b in
           ((0, 0), (7, 1), (8, 5), (8, 255), (9, 2), (9, 1), (12, 1), (13, 1), (14, 1), (15, 1))]
    need(emit(tool, bad) == [b""]*len(bad), "refusal")
    targets = (TARGETS[0], *EXTRA)
    totals = {t: sha256() for t in targets}
    sizes = [0]*5
    for start in range(0, 257, 4):
        proposals = [dict(shape="affine" if m < 256 else "square", multiplier=m & 255, offset=b)
                     for m in range(start, min(start+4, 257)) for b in range(256)]
        packets = [frame(t, p) for p in proposals for t in targets]
        raw = emit(tool, packets)
        need(len(raw) == len(packets), "complete batch")
        for i, p in enumerate(proposals):
            linux = raw[3*i]
            for j, t in enumerate(targets):
                obj = raw[3*i+j]
                totals[t].update(packets[3*i+j] + struct.pack("<I", len(obj)) + obj)
                if j:
                    info = inspect_cross(t, obj, p, linux)
                    sizes[info["instructions"]-1] += 1
    digests = {t: h.hexdigest() for t, h in totals.items()}
    need(digests[TARGETS[0]] == "312ba0e89342b9ac0de98b4a7bc4ced42f48f0c673f0be083a3f795b7b199247",
         "prior Linux stream")
    need(sum(sizes) == 131584, "coverage")
    return dict(sha256=digests, instructions1to5=sizes, rejected=len(bad),
                crossObjects=sum(sizes), distinctInputsPerObject=256, inputs=sum(sizes)*256)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("grid.py PINNED_MAC_TOOL")
    print(json.dumps(grid(Path(sys.argv[1])), indent=2, sort_keys=True))
