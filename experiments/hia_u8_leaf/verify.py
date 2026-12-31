# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixture binding, negative controls and optional independent native emitter replay."""
from base64 import b64decode
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_timing.cases import checked, cases, inspect
from experiments.hia_u8_leaf.agent import compare_leaf, emit, digest
from experiments.hia_u8_leaf.check import TARGETS, frame, inspect_leaf, need


def fixtures():
    old = json.loads(checked(HERE.parent/"hia_u8_timing/objects.json",
                             "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db"))
    inspect(old)
    raw = checked(HERE/"objects.json", "23c69a170bb02611a41d059c68f464de5316164cae10a6e8042cfbae7096d270")
    fresh = json.loads(raw)
    need(set(fresh) == {"triple", "square", "identity"}, "suite")
    return old, fresh


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted negative control")


def verify(tool=None):
    prior, fresh = fixtures()
    linux, mac, ios = TARGETS
    rows = {}
    mutations, checks, selections = 0, 0, 0
    for task, entry in fresh.items():
        prop = entry["proposal"]
        for t in TARGETS:
            packet = frame(t, prop)
            image = b64decode(entry["objects"][t], validate=True)
            if tool:
                need([image] == emit(tool, [packet]), "native emitter")
            info = inspect_leaf(t, image, prop)
            checks += len(info["values"])
            for i, byte in enumerate(image):
                reject(inspect_leaf, t, image[:i]+bytes([byte ^ 1])+image[i+1:], prop)
                mutations += 1
            reject(inspect_leaf, t, image+b"\0", prop)
            reject(inspect_leaf, t, image[:-1], prop)
            reject(inspect_leaf, t, image, dict(prop, offset=1))
            if t == ios:
                need(info["values"] == inspect_leaf(mac, b64decode(entry["objects"][mac]), prop)["values"],
                     "iOS cross-check")
        for name, src, receipt in cases():
            if not name.startswith(task + "_"):
                continue
            base = b64decode(prior[name]["linux"], validate=True)
            apple = b64decode(prior[name]["apple"], validate=True)
            need(digest(base) == receipt["sha256"], "original ELF")
            for t, other in ((linux, None), (mac, apple)):
                candidate = b64decode(entry["objects"][t], validate=True)
                row = compare_leaf(t, src, base, other, prop, candidate)
                need(row["action"] == "SelectCandidate", "smaller .text")
                refused = compare_leaf(t, src, base, other, prop, candidate, row["saving"]+1)
                need(refused["action"] == "KeepBaseline" and refused["counterexample"] is None, "threshold")
                wrong = fresh["square" if task != "square" else "triple"]
                refused = compare_leaf(t, src, base, other, wrong["proposal"], b64decode(wrong["objects"][t]))
                need(refused["action"] == "KeepBaseline" and refused["counterexample"], "wrong polynomial")
                rows[name + "/" + t] = dict(saving=row["saving"], firstMismatch=refused["counterexample"])
                selections += 1
    return dict(inputs=checks, objects=9, textComparisons=selections, byteMutations=mutations,
                invalidFramesOrSizes=27, thresholds=selections, counterexamples=selections, rows=rows)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("verify.py [PINNED_EMITTER]")
    print(json.dumps(verify(None if len(sys.argv) == 1 else Path(sys.argv[1])), indent=2, sort_keys=True))
