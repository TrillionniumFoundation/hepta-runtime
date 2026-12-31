# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Review all six objects and optionally regenerate all fifteen with a native tool."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf_cross.check import TARGETS, EXTRA, inspect_cross, frame, need
from experiments.hia_u8_leaf_cross.emit import emit, propose
from experiments.hia_u8_leaf import check as prior
from experiments.hia_u8_timing.cases import cases, checked


def fixtures():
    linux = checked(HERE.parent/"hia_u8_leaf/objects.json",
                    "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270")
    fresh = checked(HERE/"objects.json", "ebe1f940fd1b52cf8c6027d047e29cf4d134cdd5fb64243e3fb01132b35b20d3")
    old, new = json.loads(linux), json.loads(fresh)
    need(set(old) == set(new) == {"triple", "identity", "square"}, "suite")
    for k, val in new.items():
        need(val["proposal"] == old[k]["proposal"] and set(val["objects"]) == set(EXTRA), k)
    return old, new


def run(tool=None):
    old, new = fixtures()
    mutations, wrong, rows = 0, 0, {}
    for name, r in new.items():
        proposal = r["proposal"]
        images = {**old[name]["objects"], **r["objects"]}
        linux = b64decode(images[TARGETS[0]], validate=True)
        for t in TARGETS:
            raw = b64decode(images[t], validate=True)
            if tool:
                need(emit(tool, [frame(t, proposal)]) == [raw], "regeneration")
            if t not in EXTRA:
                prior.inspect_leaf(t, raw, proposal)
                continue
            info = inspect_cross(t, raw, proposal, linux)
            rows[t+"/"+name] = dict(sha256=info["object_sha256"], linux=info["linux_sha256"],
                                    words=[f"0x{w:08x}" for w in info["words"]])
            for i, b in enumerate(raw):
                try:
                    inspect_cross(t, raw[:i]+bytes([b ^ 1])+raw[i+1:], proposal, linux)
                except ValueError:
                    mutations += 1
                    continue
                raise ValueError("accepted changed byte")
            for data, ref, p in [(raw+b"\0", linux, proposal), (raw[:-1], linux, proposal),
                                 (raw, linux[:-1], proposal), (raw, linux, dict(proposal, offset=1)),
                                 (b64decode(images[EXTRA[1-EXTRA.index(t)]]), linux, proposal)]:
                try:
                    inspect_cross(t, data, p, ref)
                except ValueError:
                    wrong += 1
                    continue
                raise ValueError("accepted wrong binding")
    return dict(cross=rows, previousObjects=9, byteMutations=mutations, rejected=wrong)


def requests(tool):
    old, proposals = fixtures()
    baseline = json.loads(checked(HERE.parent/"hia_u8_timing/objects.json",
                                  "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db"))
    counts = dict(selected=0, tooSmall=0, different=0)
    for name, src, receipt in cases():
        task = name.split("_")[0]
        p = proposals[task]["proposal"]
        linux = b64decode(baseline[name]["linux"], validate=True)
        need(sha256(linux).hexdigest() == receipt["sha256"], "original")
        for target in EXTRA:
            args = (tool, target, src, linux)
            answer = propose(*args, p, 1)
            need(answer["action"] == "ReturnCrossObject"
                 and answer["selected"] == proposals[task]["objects"][target]
                 and answer["linuxLeaf"] == old[task]["objects"][TARGETS[0]], "selection")
            counts["selected"] += 1
            for kind, updated, minimum in [("tooSmall", p, 1024), ("different", dict(p, offset=1), 1)]:
                refusal = propose(*args, updated, minimum)
                need(refusal["action"] == "KeepBaseline" and refusal["selected"] is None
                     and refusal["comparisonToLinux"]["equivalent"] == (kind == "tooSmall"), kind)
                counts[kind] += 1
    return counts


if __name__ == "__main__":
    if len(sys.argv) > 3 or (len(sys.argv) == 3 and sys.argv[1] != "requests"):
        raise SystemExit("verify.py [PINNED_TOOL] | requests PINNED_TOOL")
    if len(sys.argv) == 3:
        result = requests(Path(sys.argv[2]))
    else:
        result = run(None if len(sys.argv) == 1 else Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True, indent=2))
