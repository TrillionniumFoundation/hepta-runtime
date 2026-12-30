# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen choice, strict simultaneous per-round opponents and four pointer alignment pairs."""
import csv
import gzip
import io
from collections import defaultdict
import json
from pathlib import Path
from statistics import median,geometric_mean
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from rows import archive
from support import KINDS,ELF,SAME,RUST,CPP,INPUTS,digest,require
from frozen import PROFILES as SHAPES,MODES,ROUNDS,SPLITS,ALIGN,LAYOUT
MIN_RATIO,MIN_WINS = 1.04,13
TRIALS = tuple((a,l) for a in range(len(ALIGN)) for l in LAYOUT)


def read(root,tag):
    data = defaultdict(dict)
    with io.StringIO(gzip.decompress(archive(root,tag)).decode("ascii")) as src:
        for row in csv.DictReader(src):
            key = row["shape"],int(row["bytes"]),row["mode"],(int(row["alignment"]),row["layout"]),int(row["round"])
            k = row["kind"]
            require(k in KINDS and k not in data[key],"duplicate")
            require(int(row["calls"])%8==0,"partial cycle")
            data[key][k] = int(row["ns"])/int(row["calls"])
    groups = {}
    for shape in SHAPES:
        for n in SPLITS[tag][1]:
            for mode in MODES:
                for layout in TRIALS:
                    key = shape,n,mode,layout
                    group = [data.pop((*key,r)) for r in range(ROUNDS)]
                    require(all(set(row)==set(KINDS) and min(row.values())>0 for row in group),"incomplete")
                    groups[key] = group
    require(not data,"unexpected data")
    return groups


def select(root,model):
    groups = read(root,"train")
    choices,costs = {},{}
    for shape in SHAPES:
        choices[shape],costs[shape] = {},{}
        for mode in MODES:
            samples = [group for (s,n,m,layout),group in groups.items() if (s,m)==(shape,mode)]
            cost = {kind:geometric_mean(median(r[kind] for r in g) for g in samples) for kind in ELF}
            choices[shape][mode] = min(cost,key=cost.get)
            costs[shape][mode] = cost
    return dict(schema="hia.wire.tune.v1",choices=choices,training_ns=costs,cpu=model,
                train_sha=digest(archive(root,"train")),inputs=INPUTS)


def summary(root):
    raw = (root/"policy.json").read_bytes()
    policy = json.loads(raw)
    runs = json.loads((root/"runs.json").read_bytes())
    require(policy==select(root,runs["cpu"]) and runs["inputs"]==INPUTS,"calibration drift")
    rows = []
    for tag in SPLITS:
        if tag!="train":
            require(runs[tag]["freeze"]==digest(raw),"selection not frozen")
        require(runs[tag]["sha"]==digest(archive(root,tag)),"measurement drift")
        groups = read(root,tag)
        for shape in SHAPES:
            for n in SPLITS[tag][1]:
                for mode in MODES:
                    pick = policy["choices"][shape][mode]
                    group = [groups[shape,n,mode,o] for o in TRIALS]
                    row = dict(tag=tag,shape=shape,n=n,mode=mode,choice=pick)
                    speed = median(n/r[pick] for g in group for r in g)
                    row.update(input_GBs=round(speed,5))
                    for k in KINDS:
                        row[k+"_ns"] = round(median(r[k] for g in group for r in g),5)
                    for label,peers in dict(priorH=("tile","keyed"),
                                            equal=SAME[pick],rust=RUST,cpp=CPP,best=RUST+CPP).items():
                        ratios = [[min(r[x] for x in peers)/r[pick] for r in g] for g in group]
                        row[label] = round(median(t for g in ratios for t in g),6)
                        row[label+"_low"] = round(min(map(median,ratios)),6)
                        row[label+"_wins"] = min(sum(t>1 for t in g) for g in ratios)
                    for a in range(len(ALIGN)):
                        med = median(min(r[x] for x in SAME[pick])/r[pick] for g in group[2*a:2*a+2] for r in g)
                        row["equal_alignment_"+str(a)] = round(med,6)
                    rows.append(row)
    return rows


def save(root):
    rows = summary(root)
    with (root/"summary.csv").open("x") as dest:
        w = csv.DictWriter(dest,fieldnames=list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def wins(r,peer):
    return r[peer+"_low"]>MIN_RATIO and r[peer+"_wins"]>=MIN_WINS


if __name__=="__main__":
    index = defaultdict(list)
    for path in sys.argv[1:]:
        root = Path(path)
        rows = summary(root)
        with (root/"summary.csv").open() as src:
            require(list(csv.DictReader(src))==[{k:str(v) for k,v in r.items()} for r in rows],"statistics")
        for mode in MODES:
            held = [r for r in rows if r["mode"]==mode and r["tag"]!="train"]
            for r in held:
                index[r["tag"],r["shape"],r["n"],mode].append(r)
            for shape in SHAPES:
                pts = [r for r in held if r["shape"]==shape]
                metrics = ("input_GBs","priorH","equal","best","rust","cpp")
                print(mode,shape,pts[0]["choice"],*(round(median(r[k] for r in pts),4) for k in metrics))
            print(mode,"wins / 18",{k:sum(wins(r,k) for r in held) for k in ("priorH","equal","rust","cpp","best")})
    if len(sys.argv)>2:
        for key,rows in sorted(index.items()):
            if all(wins(r,"best") for r in rows):
                print("consistent",*key,min(r["best_low"] for r in rows))
