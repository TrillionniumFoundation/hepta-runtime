# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Test transport and deterministic fallback with controlled in-process checker responses."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PROFILE = HERE.parent/"hia_arm64_profile_mcp"
sys.path.insert(0,str(PROFILE))
import evidence
from evidence import require, digest

IMAGE = "9a644fbe4fb831740720695e2c134e2e64946b7a45b94d213b9d4b7fc5d79005"


def test(kit):
    ctx,samples = evidence.pack()
    sys.path.insert(0,str(kit))
    import client, native, server
    require(server.EXPECTED["hia-trial"]==IMAGE)
    counts = Counter()
    receipts = {}
    with client.Client() as c:
        profile = c.description["profile"]
        stamp = profile["context_sha256"]
        require(profile["hia_trial"]["image"]==IMAGE and len(c.catalog)==8)
        for name,params in samples.items():
            case = ctx["cases"][name]
            args = dict(params,context_sha256=stamp)
            if case["prior"]==case["alternative"]:
                out = c.call(native.PROFILE,args)
                d = out["decision"]
                require(d["reason"]=="identical" and "hia_trial" not in d)
                require(digest(c.read(out,"artifact"))==case["prior"])
                counts["identical"] += 1
                continue
            receipts[name] = []
            chosen = True
            for m in (50000,50001,70000,100000,999999):
                out = c.call(native.PROFILE,dict(args,minimum_ppm=m))
                d = out["decision"]
                rec = d["hia_trial"]
                groups = d["primary"]["rounds"]+d["fresh"]["rounds"]
                require([n for g in groups for n in g["wins"]]==rec["counts"])
                require(sum(1<<i for i,g in enumerate(groups) if g["passed"])==rec["group_mask"])
                require(rec["image"]==IMAGE and d["action"]==rec["action"])
                require(d["prior_proof"]["verification"]["status"]=="proved")
                require(d["proposal_proof"]["verification"]["status"]=="proved")
                take = rec["group_mask"]==15
                require(not take or chosen)
                if m==50000:
                    require(take==case["replicated"])
                chosen = take
                key = case["alternative" if take else "prior"]
                require(digest(c.read(out,"artifact"))==key==out["sha256"])
                require(not out["artifact_execution"] and not d["speed_measured"])
                receipts[name].append(dict(margin=m,object=key,**rec))
                counts[rec["action"]] += 1
        pages = c.pages
    # These substitutions exist only in the test host object. No new MCP parameters.
    h = native.Backend(server.EXPECTED)
    args = profile["example"]
    case = ctx["cases"]["bitcase0_31"]
    expected,metadata = h.choose(args)
    require(digest(expected)==case["alternative"] and metadata["decision"]["action"]=="SelectCandidate")
    def timeout(_):
        raise subprocess.TimeoutExpired("test",1)
    orig = h.run_gate
    failures = {"timeout":timeout,"no_result":lambda wire:b""}
    for field,idx in (("tag",0),("margin",8),("mask",16),("first_count",24),("last_count",144)):
        def different(wire,at=idx):
            out = bytearray(orig(wire))
            out[at] ^= 1
            return bytes(out)
        failures[field] = different
    for label,change in failures.items():
        h.run_gate = change
        base,item = h.choose(args)
        d = item["decision"]
        require(d["action"]=="KeepBaseline" and d["reason"]=="trial_unconfirmed")
        require(not d["used_measurements"] and digest(base)==case["original"]==item["sha256"])
    return dict(installed=digest((kit/"SHA256SUMS").read_bytes()),image=IMAGE,counts=counts,
                pages=pages,fallback=sorted(failures),baseline=case["original"],receipts=receipts)


if __name__=="__main__":
    print(json.dumps(test(Path(sys.argv[1]).resolve(strict=True)),sort_keys=True,indent=2))
