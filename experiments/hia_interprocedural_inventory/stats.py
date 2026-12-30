# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Matched timing statistics. Ratios include the common indirect call loop."""
from collections import Counter,defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys


def need(ok):
    if not ok:
        raise ValueError("sample mismatch")


def main():
    proof,samples = map(Path,sys.argv[1:])
    groups = defaultdict(list)
    cases = json.loads(proof.read_text())["cases"]
    with samples.open() as stream:
        for row in csv.reader(stream):
            case,mode,r,perm,total,*times = map(int,row)
            need(0<=case<len(cases) and mode in (0,1))
            k = 3+int(bool(cases[case]["arity"]))
            need(sorted(str(perm))==list("1234"[:k]) and len(times)==2*k and min(times)>0)
            group = groups[case,mode]
            need(r==len(group))
            group.append((str(perm),total,times))
    need(len(groups)==20)
    outcomes = []
    for n,c in enumerate(cases):
        keys = ["original","flat","folded"]+(["reg"] if c["arity"] else [])
        both = groups[n,0],groups[n,1]
        for rows in both:
            need(len(rows)==36)
            for i in range(len(keys)):
                need(set(Counter(x[0][i] for x in rows).values())=={36//len(keys)})
        need(len(set(x[1] for rows in both for x in rows))==1)
        cost = {k:round(median([x[2][i]/524288 for rows in both for x in rows]),4)
                for i,k in enumerate(keys)}
        ratios = {}
        picked = keys.index(c["selected"])
        for i,k in enumerate(keys):
            if i==picked:
                continue
            vectors = [[x[2][picked+j]/x[2][i+j] for x in rows] for j in (0,len(keys)) for rows in both]
            gain = all(sum(v<0.95 for v in ratios)>=25 for ratios in vectors)
            loss = all(sum(v>1.05 for v in ratios)>=25 for ratios in vectors)
            ratios[k] = dict(cpu_ratio=round(median(vectors[0]+vectors[1]),4),
                             medians_cpu_then_wall=[round(median(v),4) for v in vectors],
                             direction="fast" if gain else "slow" if loss else "mixed")
        outcomes.append(dict(path=c["path"],cpu_ns_per_call=cost,selected=c["selected"],over=ratios))
    print(json.dumps(dict(samples_sha256=sha256(samples.read_bytes()).hexdigest(),cases=outcomes),
                     sort_keys=True,indent=2))


if __name__=="__main__":
    main()
