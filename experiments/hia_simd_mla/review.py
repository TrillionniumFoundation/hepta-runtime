# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Decode the Z logs without an AArch64 machine, assembler or native binary."""
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
from statistics import median
import struct
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "hia_simd_forward"
EXCLUDED = {
    "train0": "842aea33ff159a8d702c4d6fc71e8bf9abdca7eaf55657e4f80484ecbb6b18f9",
    "train1": "2f4fdd8a18c3ef45cab962d74ff1ff781f088f28e183d93a7a878b0807e8ee34",
    "hold0": "75196797dcfa0f6aa04cac1ba6283b56baa94fe1f5f049693c7e496943c5bab2",
    "hold1": "a65e2b1f603bcf219f7e0f4596fcf81f354b52af4bcd25db70899ff9be91e1d7",
}


def need(ok):
    if not ok:
        raise ValueError("invalid Z trial")


def digest(b):
    return sha256(b).hexdigest()


def replay(src, out):
    prior = OLD / "review.py"
    need(digest(prior.read_bytes()) == "f6de19570a40ce844aed7dca0ba36e9ea7b018bd9b75124b88f821a84d1ebe61")
    lib = runpy.run_path(str(prior))
    protocol = (HERE/"protocol.json").read_bytes()
    need(digest(protocol) == "13d9303e5271ad9fb48473778fe74e69b9d1792f67161942554296b6bb7ffc9d")
    policy = json.loads(protocol)
    rec = json.loads((src/"capture.json").read_bytes())
    need(rec["binding"] == digest(protocol))
    need(rec["log"].endswith("boundary_cases=1404 boundary_calls=9828\n"))
    payload = b64decode(b"".join((src/"elapsed.b64").read_bytes().splitlines()), validate=True)
    need(len(payload) == 22068 and digest(payload) == rec["raw"] and digest(payload[:116]) == rec["seeds"])
    values = struct.unpack_from("<29I", payload)
    seen = {0, 0xd27a8b45}
    for f in range(5):
        for flag in range(2):
            for g in range(-1, 14):
                seen.add((0x8b5ad4cf ^ (0x9e3779b9*(f+1)) ^ (0x614f19b3*(g+2)) ^ (flag*0xa9e7cf43)) & 0xffffffff)
    for k, v in EXCLUDED.items():
        old = (OLD/(k+".b64")).read_bytes()
        need(digest(old) == v)
        seen.update(struct.unpack_from("<71I", b64decode(old)))
    need(len(set(values)) == 29 and not seen.intersection(values))
    state = values[0]

    def shuffle(seq):
        nonlocal state
        for stop in range(len(seq), 1, -1):
            state = lib["xor"](state)
            at = state % stop
            seq[stop-1], seq[at] = seq[at], seq[stop-1]

    modes = lib["MODES"]
    layouts = dict(zip(lib["LAYOUTS"], lib["LENGTHS"]))
    methods = lib["METHODS"]+["m2", "m4"]
    keys = {mode+"/"+kind: [] for mode in modes for kind in layouts}
    cells, csv, tables = list(keys), [lib["TITLE"]], {}
    times = struct.unpack_from("<5488I", payload, 116)
    need(min(times) > 0 and max(times) < 10**9)
    index = 0
    for g in range(-1, 14):
        shuffle(cells)
        for cell in cells:
            permutation = methods.copy()
            shuffle(permutation)
            if g < 0:
                continue
            mode, kind = cell.split("/")
            length = layouts[kind]
            seed = values[1+2*g+modes.index(mode)]
            if seed not in tables:
                tables[seed] = lib["numerical"](seed, 4, mode == "batch_close")
            answer, taken = tables[seed][length]
            need(taken == 0)
            per_method = {k: [] for k in methods}
            for r in range(7):
                for p in range(7):
                    k = permutation[(r+p) % 7]
                    ns = times[index]
                    index += 1
                    per_method[k].append(ns)
                    csv.append(f"z,{mode},{kind},{g},{r},{p},{k},{seed:08x},{answer:08x},0,{length},64,{ns}")
            keys[cell].append({k: median(v) for k, v in per_method.items()})
    raw = ("\n".join(csv)+"\n").encode("ascii")
    need(len(tables) == 28 and len(csv) == 5489 and index == len(times))
    need(len(raw) == rec["length"] and digest(raw) == rec["csv"])
    out.mkdir(mode=0o700)
    lib["write"](out/"verified.csv", raw)
    lib["write"](out/"positions.json", (json.dumps(keys, sort_keys=True, indent=2)+"\n").encode())

    def summarize(subset):
        ans = {}
        for pair in policy["primary"]+policy["secondary"]:
            a, b = pair.split("/")
            ratios = [median(keys[cell][g][a]/keys[cell][g][b] for cell in subset) for g in range(14)]
            ans[pair] = lib["interval"](ratios)
        return ans

    blocks = {}
    for cell in keys:
        length = layouts[cell.split("/")[1]]
        blocks[cell] = {
            k: round(median(row[k] for row in keys[cell])/(64*length), 7) for k in methods
        }
    return dict(csv=digest(raw), payload=digest(payload), blocks=index, calls=index*64, freshDataSeeds=len(tables),
                minBlockNs=min(times), maxBlockNs=max(times), medianNsPerRow=blocks, all=summarize(keys),
                byLayout={k: summarize([m+"/"+k for m in modes]) for k in layouts},
                cells={cell: summarize([cell]) for cell in keys})


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 3:
        raise SystemExit("review.py EVIDENCE NEW_OUTPUT")
    print(json.dumps(replay(*map(Path, sys.argv[1:])), indent=2, sort_keys=True))
