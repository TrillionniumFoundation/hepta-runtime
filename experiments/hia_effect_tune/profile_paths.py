# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-derived frequency of the short spelling guard; no CPU counter assumptions."""
from pathlib import Path
import json
from collections import defaultdict
from statistics import median
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from frozen import frames,WAVE,PROFILES,SPLITS
from support import require,INPUTS,pin,HERE,dump,digest
from stats import summary,wins


def guard(data):
    long = sum(x<32 and x not in (8,9,10,12,13) for x in data)
    escaped = sum(x<32 or x in (34,92) for x in data)
    total = len(data)+escaped+4*long+79
    require(total<=65152,"scalar preflight might override the guard")
    return ("plain" if not escaped else "long" if long else "short"),escaped,len(data)


if __name__=="__main__":
    rt,root,out = (Path(p) for p in sys.argv[1:])
    require(WAVE==2,"fresh wave only")
    inventory = json.loads(pin(HERE/"fresh.json",INPUTS))["samples"]
    data = defaultdict(list)
    for name,body,meta in frames(rt):
        require(inventory[name]==meta and meta["sha256"]==digest(body),"profile drift")
        tag,shape,size,index = name.split("_")
        data[tag,shape].append(guard(body))
    rows = summary(root)
    report = {}
    for shape in PROFILES:
        samples = [row for tag in list(SPLITS)[1:] for row in data[tag,shape]]
        require(len(samples)==48,shape)
        paths = [p for p,e,n in samples]
        observations = dict(count=len(paths),plain=paths.count("plain"),
                            short=paths.count("short"),long=paths.count("long"),
                            share=median(e/n for p,e,n in samples))
        for mode in ("rotating","full"):
            pts = [r for r in rows if r["tag"]!="train" and r["shape"]==shape and r["mode"]==mode]
            observations[mode] = dict(
                vs_lane=median(r["lane_ns"]/r[r["choice"]+"_ns"] for r in pts),
                vs_strong=median(r["best"] for r in pts),
                alignments=[median(r["equal_alignment_"+str(i)] for r in pts) for i in range(4)],
                wins=[(r["tag"],r["n"]) for r in pts if wins(r,"best")])
        report[shape] = observations
        print(shape,observations)
    dump(out,report)
