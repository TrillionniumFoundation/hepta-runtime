# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise profile selection and byte pagination over the installed MCP stdio transport."""
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import evidence
from evidence import digest,require


def test(kit):
    ctx,samples = evidence.pack()
    sys.path.insert(0,str(kit))
    import client
    report = {}
    counts = Counter()
    with client.Client() as c:
        profile = c.description["profile"]
        stamp = profile["context_sha256"]
        require(stamp==digest((kit/"contexts.json").read_bytes()) and len(c.catalog)==8)
        require(profile["example"]==dict(samples["bitcase0_31"],context_sha256=stamp))

        def one(args,why,key):
            item = c.call(client.NAMES["profile"],args)
            obj,text = c.read(item,"artifact"),c.read(item,"text")
            off = item["areas"]["text"]["offset"]
            require(obj[off:off+len(text)]==text and not item["artifact_execution"] and digest(obj)==key)
            d = item["decision"]
            require(d["reason"]==why and not d["speed_measured"])
            if why=="measured_context":
                require(d["action"]=="SelectCandidate" and d["used_measurements"]
                        and d["primary"]["passed"] and d["fresh"]["passed"])
            elif why in ("unregistered_source","context_mismatch","prior_unverified"):
                require(d["action"]=="KeepBaseline" and not d["used_measurements"])
            else:
                require(d["action"]=="KeepPrior")
            counts[why] += 1
            return d

        for name,params in samples.items():
            args = dict(params,context_sha256=stamp)
            info = ctx["cases"][name]
            key = info["prior"]
            if info["replicated"]:
                reason,key = "measured_context",info["alternative"]
            elif info["prior"]==info["alternative"]:
                reason = "identical"
            elif name=="both6":
                reason = "threshold_not_met"
            else:
                reason = "not_replicated"
            d = one(args,reason,key)
            require(d["prior_proof"]["verification"]["status"]=="proved")
            if reason!="identical":
                require(d["proposal_proof"]["verification"]["status"]=="proved")
                one(dict(args,minimum_ppm=999999),"threshold_not_met",info["prior"])
            report[name] = dict(action=d["action"],reason=reason,sha256=key)
        args = profile["example"]
        info = ctx["cases"]["bitcase0_31"]
        one(dict(args,context_sha256="0"*64),"context_mismatch",info["original"])
        one(dict(args,prior=args["plan"]),"prior_unverified",info["original"])
        one(dict(args,plan=args["prior"]),"unregistered_plan",info["prior"])
        for change,reason in [
            (dict(source=args["source"].replace("const 31\n","const 32\n")),"unregistered_source"),
            (dict(target="aarch64-linux-android"),"context_mismatch")]:
            altered = {**args,**change}
            key = c.call(client.NAMES["build"],{n:altered[n] for n in ("source","target")})["sha256"]
            one(altered,reason,key)
        for change in [dict(minimum_ppm=True),dict(minimum_ppm=49999),dict(minimum_ppm=1000000),
                       dict(context_sha256="123"),dict(claimed_ns=3)]:
            c.call(client.NAMES["profile"],dict(args,**change),reject=True)
        return dict(context=stamp,tool=client.NAMES["profile"],counts=dict(counts),selected=report,
                    malformed_rejected=5,pages=c.pages)


if __name__=="__main__":
    print(json.dumps(test(Path(sys.argv[1]).resolve(strict=True)),sort_keys=True,indent=2))
