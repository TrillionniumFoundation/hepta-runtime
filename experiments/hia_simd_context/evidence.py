# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconstruct fixed timing blocks. No proposal decisions in the importer."""
from base64 import b64decode
from hashlib import sha256
from pathlib import Path
import gzip
import json
import struct

ROOT = Path(__file__).resolve().parent.parent
OLD, PAIRED = ROOT/"hia_simd_macos", ROOT/"hia_simd_blocks"
KEYS = ("mix", "exchange", "logic", "saturate", "z")
LAYOUTS = {"base": 131072, "tail1": 131073, "tail2": 131074, "tail3": 131075,
           "offset": 131072, "small": 2051, "tail7": 131079, "tail11": 131083, "tail15": 131087}


def digest(body):
    return sha256(body).hexdigest()


def need(ok):
    if not ok:
        raise ValueError("pinned measurement")


def pin(path, key):
    need(not path.is_symlink())
    body = path.read_bytes()
    need(digest(body) == key)
    return body


def sample(raw, stamp, paired):
    need(len(raw) == (252000 if paired else 126000) and digest(raw) == stamp)
    events = iter(v for v, in struct.iter_unpack("<I", raw))
    state = 0xd27a8b45

    def shuffle(values):
        nonlocal state
        for i in range(len(values)-1, 0, -1):
            state ^= (state << 13) & 0xffffffff
            state ^= state >> 17
            state ^= (state << 5) & 0xffffffff
            j = state % (i+1)
            values[i], values[j] = values[j], values[i]

    jobs = list(range(90))
    result = {k: [[] for _ in jobs] for k in ((1, 64) if paired else (1,))}
    for g in range(-1, 14):
        shuffle(jobs)
        for job in jobs:
            perm = list(range(5))
            shuffle(perm)
            if g < 0:
                continue
            runs = {k: [[] for _ in perm] for k in result}
            for rotation in range(5):
                for sweep in range(len(runs)):
                    size = 64 if paired and (job+g+1+rotation+sweep) & 1 else 1
                    for pos in range(5):
                        ns = next(events)
                        need(1 <= ns <= 1000000000)
                        runs[size][perm[(pos+rotation) % 5]].append(ns)
            for k, observations in runs.items():
                need(all(len(row) == 5 for row in observations))
                result[k][job].append([sorted(row)[2] for row in observations])
    need(next(events, None) is None)
    return result


def package():
    plans = json.loads(pin(ROOT/"hia_arm64_neon"/"plans.json", "d01d4404b2832e44f3626133d3cead35016e455476f86cc30a3c3ac44fcdb340"))
    bindings = json.loads(pin(ROOT/"hia_arm64_neon"/"bindings.json", "694f781c5795da683f7715aa6395e0be438ec54181deb289a9fad43a9f8d8f30"))
    verified = json.loads(pin(ROOT/"hia_simd_unroll"/"receipts.json", "5f54905fabd2cd74266528da56f4793878d44a89fcb68c0afa0fc1e37c0d2079"))
    old = json.loads(pin(OLD/"results.json", "7819d7ba8951cc4db0529f072cb3f72a3c2629e8a289ad8f137a60441922fa10"))
    paired = json.loads(pin(PAIRED/"results.json", "ca07216d676de4ba1111d6e81a52a3ec1561f6fb6a025e6fc928f61171b421d3"))
    need(tuple(plans) == KEYS and len(bindings["cases"]) == 5)
    need(verified["refused"] == 80 and verified["mutations"] == 50)
    words = {v["name"]: v["word_count"] for v in verified["evidence"]}
    refs = {v["name"]: v["object"] for v in verified["evidence"]}
    for key, row in zip(KEYS, bindings["cases"]):
        need(row["name"] == "hia_batch_"+key and digest(plans[key].encode()) == row["plan"])
        need(refs[row["name"]] == row["objects"][0]["sha256"])
        for label in ("hia", "u2", "u4", "rust", "cpp"):
            need(old["vector_instructions"][label+"_batch_"+key] > 0)
    need(len(words) == 15 and paired["build"]["variant-check.json"] == old["files"]["variant-check.json"][1])
    result = {"legacy": [], "single": [], "block": []}
    ids = []
    for key in ("first", "second", "third"):
        stamp = old["results"][key]["times"]
        ids.append(stamp)
        compressed = b64decode((OLD/(key+".gz.b64")).read_bytes())
        data = sample(gzip.decompress(compressed), stamp, False)
        result["legacy"].append(data[1])
    for trial, prefix in (("current", ""), ("replica", "replica.")):
        rec = paired["files"][trial]
        compressed = b"".join(b64decode((PAIRED/(prefix+"blocks."+str(i)+".b64")).read_bytes()) for i in range(3))
        need(digest(compressed) == rec["blocks.gz"]["sha256"])
        stamp = rec["blocks.times"]["sha256"]
        ids.append(stamp)
        data = sample(gzip.decompress(compressed), stamp, True)
        result["single"].append(data[1])
        result["block"].append(data[64])
    need(len(set(ids)) == 5)
    return dict(plans=plans, timings=result, stamps=ids, layouts=LAYOUTS, textWords=words,
                linuxReference=refs, executable=[old["executable"], paired["build"]["variant"]])

def scalar():
    pins = {"hia_arm64_flags/plans":"7ed5519422c9fec1e611bfc0d3c57775b95ed19c165fab1251e5be074446f143","hia_arm64_flags/bindings":"3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2","hia_flow_plans/plans":"c6578ff193ba7f847e04e03db272afe9a9483d983a0c439db966ad174d125b53","hia_flow_plans/bindings":"5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76"}

    def read(path):
        return json.loads(pin(ROOT/(path+".json"), pins[path]))

    before = read("hia_flow_plans/bindings")["cases"]
    after = read("hia_arm64_flags/bindings")["cases"]
    plans, flags = read("hia_flow_plans/plans"), read("hia_arm64_flags/plans")
    need(len(before) == len(after) == 5)
    records = {}
    for old, new in zip(before, after):
        key = old["key"]
        need(all(old[k] == new[k] for k in ("source", "core", "key", "name", "arity")))
        need(old["plan"] == digest(plans[key].encode()) and new["plan"] == digest(flags[key].encode()))
        need(old["objects"][2]["target"] == new["objects"][2]["target"] == "arm64-apple-macos13")
        records[key] = dict(source=old["source"], core=old["core"], baseline=plans[key], candidate=flags[key],
                            priorBytes=4*len(old["words"]), newBytes=4*len(new["words"]),
                            objects=[old["objects"][2]["sha256"], new["objects"][2]["sha256"]])
    return records
