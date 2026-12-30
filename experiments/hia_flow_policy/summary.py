# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare paired within-round times, including all outliers."""
from collections import Counter
import csv
import io
import json
import statistics
import sys
from hashlib import sha256

data = sys.stdin.buffer.read()
rows = list(csv.DictReader(io.StringIO(data.decode("ascii"))))
if len(rows) != 6*32*4:
    raise ValueError("sample count")
names = ["branch","select","cpp","rust"]
out = dict(samples_sha256=sha256(data).hexdigest(), rounds=32, calls_per_sample=10**6, profiles={})
for pc in (0,10,50,75,90,100):
    group = [{k:int(v) for k,v in row.items()} for row in rows if int(row["percent"]) == pc]
    if (len(group)!=128 or len({r["checksum"] for r in group})!=1 or
            Counter((r["kind"],r["index"]) for r in group)!=Counter(
                {(k,i):8 for k in range(4) for i in range(4)}) or
            len({(r["round"],r["index"]) for r in group})!=128):
        raise ValueError("Incomplete or unbalanced sample")
    profile = out["profiles"][pc] = dict(model_choice="select" if pc<75 else "branch")
    for key in ("wall_ns","cpu_ns"):
        times = {(r["kind"],r["round"]):r[key] for r in group}
        if min(times.values())<=0:
            raise ValueError("time")
        measures = profile[key] = dict(median_per_call={
            name:statistics.median(times[k,r] for r in range(32))/10**6 for k,name in enumerate(names)})
        for a,b in ((1,0),(1,2),(1,3),(0,2),(0,3)):
            ratios = [times[a,r]/times[b,r] for r in range(32)]
            q = statistics.quantiles(ratios,n=10,method="inclusive")
            measures[names[a]+"_over_"+names[b]] = dict(
                paired_median=round(statistics.median(ratios),5),p10=round(q[0],5),p90=round(q[8],5),
                faster_rounds=sum(v<1 for v in ratios))
print(json.dumps(out, indent=2, sort_keys=True))
