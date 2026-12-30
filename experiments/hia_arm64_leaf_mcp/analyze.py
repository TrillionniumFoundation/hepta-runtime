# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare within paired repetitions. Fixed code and hardware, no population claim."""
from hashlib import sha256
import json
from math import exp,log
from pathlib import Path
from random import Random
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
METHODS = ("before","after","leaf","rust","cpp")


def need(ok):
    if not ok:
        raise ValueError("record")


def summarize(names,rows,n):
    per_case = {}
    for i,name in enumerate(names):
        per_case[name] = {m:round(median(r["ns"][m][i] for r in rows)/n,5) for m in METHODS}
    relative = {}
    for kind in ("before","after","rust","cpp"):
        rng = Random(721)
        ratios = []
        for row in rows:
            base = row["ns"][kind]
            gain = row["ns"]["leaf"]
            ratios.append(exp(sum(log(a/b) for a,b in zip(gain,base))/len(names)))
        draws = sorted(median(rng.choices(ratios,k=len(rows))) for _ in range(10000))
        relative[kind] = dict(median=round(median(ratios),6),
                              bootstrap=[round(draws[i],6) for i in (249,9749)],
                              lower_case_medians=sum(x["leaf"]<x[kind] for x in per_case.values()))
    return dict(leaf_over=relative,per_call_ns=per_case)


def inspect(folder):
    data = (folder/"timing.jsonl").read_bytes()
    meta = json.loads((folder/"build.json").read_bytes())
    rows = list(map(json.loads,data.splitlines()))
    names = meta["names"]
    n = meta["count"]
    need(len(names)==16 and len(rows)==48 and len(set(names))==16 and n==262144)
    need(len({r["initial"] for r in rows}) == len(rows))
    stamps = json.loads((HERE/"mac_objects.json").read_bytes())
    for i,m in enumerate(METHODS[:3]):
        need([stamps[name][i] for name in names] == meta["files"][m]["objects"])
    need(len(meta["seeds"])==2 and len(set(meta["seeds"]))==2)
    sets = {}
    for label,seed in zip(("first","second"),meta["seeds"]):
        group = [r for r in rows if r["seed"] == seed]
        need([r["run"] for r in group] == list(range(24)))
        rng = Random(seed)
        for r in group:
            need(r["initial"] == rng.randrange(1,2**32))
            order = list(METHODS)
            rng.shuffle(order)
            need(order == r["order"] and set(r["ns"])==set(order) and len(r["final"]) == 16)
            for durations in r["ns"].values():
                need(len(durations)==16 and all(type(t) is int and 0<t for t in durations))
        sets[label] = summarize(names,group,n)
    return dict(pairs=len(rows),raw_sha256=sha256(data).hexdigest(),sets=sets)


if __name__ == "__main__":
    print(json.dumps(inspect(Path(sys.argv[1])),sort_keys=True,indent=2))
