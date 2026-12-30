# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private deterministic data. Hashes and decision thresholds fixed before tuning."""
import hashlib
import json
import random
from pathlib import Path
import sys

SHAPES = ("dense","sparse","grouped")
MODES = ("repeated","rotating","full")
SPLITS = {
    "train":(0xad11870,(1025,4160,6559)),
    "I":(0xd579001,(1311,6130,8770)),
    "J":(0x82dd045,(1813,6993,10243)),
}
COUNT = 8
ROUNDS = 17
MIN_WINS = 13
MIN_RATIO = 1.04


def gen(tag):
    seed,lengths = SPLITS[tag]
    rng = random.Random(seed)
    clean = bytes(i for i in range(32,127) if i not in (34,92))
    escaped = b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
    for shape in SHAPES:
        for n in lengths:
            for j in range(COUNT):
                raw = bytearray(rng.choices(clean,k=n))
                if shape=="grouped":
                    chosen = rng.sample(range(n//16),n//64)
                    positions = [16*i+k for i in chosen for k in range(16)]
                else:
                    positions = rng.sample(range(n),n//(128 if shape=="sparse" else 4))
                for pos in positions:
                    raw[pos] = rng.choice(escaped)
                yield shape,n,j,bytes(raw),len(positions)


def manifest():
    frames = {}
    for tag in SPLITS:
        for shape,n,j,data,count in gen(tag):
            key = f"{tag}_{shape}_{n}_{j}"
            frames[key] = dict(sha256=hashlib.sha256(data).hexdigest(),source_bytes=n,escaped=count,
                               cap=6*n+90,workspace=8)
    return dict(samples=frames,modes=list(MODES),layouts=["fwd","rev"],rounds=ROUNDS,
                selection="lowest geometric mean among HIA candidates on training only per shape and mode",
                metric="minimum per-round competitor time divided by the frozen HIA time",
                held_wins=MIN_WINS,held_ratio_strictly_above=MIN_RATIO,
                held_unit="require both layouts, paired median threshold and win count on each")


if __name__=="__main__":
    path = Path(sys.argv[1])
    data = (json.dumps(manifest(),sort_keys=True,indent=2)+"\n").encode()
    if path.exists():
        if path.read_bytes()!=data:
            raise ValueError("changed corpus")
    else:
        path.write_bytes(data)
    print(len(manifest()["samples"]),"frames",hashlib.sha256(data).hexdigest())
