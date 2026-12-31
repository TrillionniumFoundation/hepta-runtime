# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the exported words to the existing Linux proof inputs without substituting a target."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_timing.cases import cases, checked
from experiments.hia_u8_leaf_cross.verify import fixtures, run
from experiments.hia_u8_leaf_cross.emit import compare_leaf
from experiments.hia_u8_leaf_cross.check import TARGETS, EXTRA, inspect_cross, need
from experiments.hia_u8_leaf_cross.link import audit


def proof_inputs(target, source, baseline, proposal, cross_object, linux_leaf):
    """Return positional inputs for the Linux arithmetic theorem and a separate layout receipt."""
    evidence = inspect_cross(target, cross_object, proposal, linux_leaf)
    checked_pair = compare_leaf(TARGETS[0], source, baseline, None, proposal, linux_leaf)
    need(checked_pair["equivalent"] and checked_pair["candidate"] == evidence["linux_sha256"],
         "source relation")
    need(tuple(int(x, 16) for x in checked_pair["words"]) == evidence["words"], "word identity")
    return ((TARGETS[0], source, baseline, None, proposal, linux_leaf),
            dict(target=target, sha256=evidence["object_sha256"], text=evidence["text_sha256"],
                 linuxProofInput=evidence["linux_sha256"], words=checked_pair["words"],
                 bodyEqual=True))


def review(root):
    expected = json.loads(checked(HERE/"tests.json", "84a67c95b1fdc4a16f814596944955e642e46459df5a33f91152d80aeec0a50b"))
    need(run() == expected, "objects")
    old, new = fixtures()
    prior = json.loads(checked(HERE.parent/"hia_u8_timing/objects.json",
                               "fbcc58ce74492815994cc4864cccf7fb743e0c82cc4a7d2675598961ecbc63db"))
    links = json.loads(checked(HERE/"links.json", "afb5ba23422b8143f4529a1c996969ad46aa8cf6b939917cbebedd093229ef85"))
    grid = json.loads(checked(HERE/"grid.json", "b7f3840ecafec9af8d158a3ef40ce4af856ccfd619b15422cf3121db0d82a410"))
    need(sum(grid["instructions1to5"]) == grid["crossObjects"] == 131584 and
         grid["inputs"] == grid["crossObjects"]*256, "grid totals")
    counts = dict(proofInputs=0, links=0, linkedFilesReparsed=0, leanInvoked=False, objectsExecuted=False)
    for name, source, row in cases():
        task = name.split("_")[0]
        ref = b64decode(prior[name]["linux"], validate=True)
        need(sha256(ref).hexdigest() == row["sha256"], "original binding")
        linux = b64decode(old[task]["objects"][TARGETS[0]], validate=True)
        p = new[task]["proposal"]
        for target in EXTRA:
            obj = b64decode(new[task]["objects"][target], validate=True)
            args, record = proof_inputs(target, source, ref, p, obj, linux)
            need(args[-1] == linux and record["bodyEqual"], "Linux proof input")
            counts["proofInputs"] += 1
            if name.endswith("_result"):
                continue
            link = links["targets"][target]["cases"][task]
            need(link["textSha256"] == record["text"] and link["textBytes"] == len(record["words"])*4,
                 "linked body")
            jumps = []
            for i, (w,) in enumerate(struct.iter_unpack("<I", bytes.fromhex(link["callerBytes"]))):
                if w >> 26 == 0x25:
                    disp = ((w & 0x3ffffff) ^ 0x2000000) - 0x2000000
                    jumps.append(link["caller"] + 4*(i+disp))
            need(jumps == [link["calc"]], "direct edge")
            counts["links"] += 1
            if root:
                android = target == EXTRA[0]
                path = root/target/("lib"+task+".so" if android else task+".dll")
                image = checked(path, link["sha256"])
                actual = audit(image, obj[64:64+link["textBytes"]], android)
                need(len(image) == link["imageBytes"] and all(link[k] == v for k, v in actual.items()),
                     "relinked image")
                counts["linkedFilesReparsed"] += 1
    return counts


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("review.py [LINK_OUTPUT_DIR]")
    print(json.dumps(review(Path(sys.argv[1]) if len(sys.argv) == 2 else None), sort_keys=True))
