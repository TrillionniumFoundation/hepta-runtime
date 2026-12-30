# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze the HIA choice on calibration only. Compare against tuned and original peers."""
from collections import defaultdict
import csv
import json
from pathlib import Path
from statistics import median,geometric_mean
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from shared import KINDS,TOOLS,CPP,RUST,digest,require

SPLITS = {
    "train":(0xd7d816,(355,2688,8059)),
    "G":(0xa90d49,(511,4096,9337)),
    "H":(0x1c8bcb,(636,5292,10624)),
}
SHAPES = {"clean":"hybrid","sparse":"word","dense":"word"}
MODES = ("hot","full")
LAYOUT = ("fwd","rev")
ROUNDS = 21


def read(root,tag):
    data = defaultdict(dict)
    with (root/(tag+".csv")).open() as stream:
        for row in csv.DictReader(stream):
            key = row["shape"],row["mode"],int(row["bytes"]),row["layout"],int(row["round"])
            kind = row["kind"]
            require(kind in KINDS and kind not in data[key],"duplicate")
            data[key][kind] = int(row["ns"])/int(row["calls"])
    groups = {}
    for shape in SHAPES:
        for mode in MODES:
            for n in SPLITS[tag][1]:
                for order in LAYOUT:
                    key = shape,mode,n,order
                    sample = [data.pop((*key,r)) for r in range(ROUNDS)]
                    require(all(set(x)==set(KINDS) and min(x.values())>0 for x in sample),"incomplete")
                    groups[key] = sample
    require(not data,"unexpected sample")
    return groups


def policy(root,cpu):
    groups = read(root,"train")
    decisions = {}
    for shape,prior in SHAPES.items():
        decisions[shape] = {}
        for mode in MODES:
            pick,score = prior,1
            quality = {}
            for kind in TOOLS:
                samples = [[r[prior]/r[kind] for r in g] for (s,m,n,o),g in groups.items()
                           if s==shape and m==mode]
                gains = [median(row) for row in samples]
                gain = geometric_mean(gains)
                wins = min(sum(t>1 for t in row) for row in samples)
                quality[kind] = dict(worst=min(gains),geomean=gain,min_wins=wins)
                if min(gains)>1.04 and wins>=16 and gain>score:
                    pick,score = kind,gain
            decisions[shape][mode] = dict(choice=pick,prior=prior,quality=quality)
    return dict(schema="hia.wire.v1",cpu=cpu,training=digest((root/"train.csv").read_bytes()),
                rules=decisions)


def summarize(root):
    raw = (root/"policy.json").read_bytes()
    choice = json.loads(raw)
    report = json.loads((root/"runs.json").read_bytes())
    require(choice==policy(root,report["cpu"]),"policy drift")
    rows = []
    for tag in SPLITS:
        if tag!="train":
            require(report[tag]["policy"]==digest(raw),"unfrozen")
        groups = read(root,tag)
        for shape,prior in SHAPES.items():
            for mode in MODES:
                for n in SPLITS[tag][1]:
                    chosen = choice["rules"][shape][mode]["choice"]
                    paired = [groups[shape,mode,n,o] for o in LAYOUT]
                    row = dict(tag=tag,shape=shape,mode=mode,n=n,chosen=chosen)
                    for k in KINDS:
                        row[k+"_ns"] = round(median(r[k] for g in paired for r in g),5)
                    refs = dict(prior=(prior,),base=("base",),scalarR=RUST[:1],scalarC=CPP[:1],
                                bestR=RUST,bestC=CPP,fastest=RUST+CPP)
                    for name,items in refs.items():
                        samples = [[min(r[k] for k in items)/r[chosen] for r in g] for g in paired]
                        row[name] = round(median(samples[0]+samples[1]),6)
                        row[name+"_min"] = round(min(map(median,samples)),6)
                        row[name+"_wins"] = min(sum(t>1 for t in g) for g in samples)
                    rows.append(row)
    return rows


def save(root):
    rows = summarize(root)
    with (root/"summary.csv").open("x") as out:
        w = csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


if __name__=="__main__":
    root = Path(sys.argv[1])
    rows = summarize(root)
    with (root/"summary.csv").open() as src:
        require(list(csv.DictReader(src))==[{k:str(v) for k,v in r.items()} for r in rows],"summary")
    for mode in MODES:
        held = [r for r in rows if r["tag"]!="train" and r["mode"]==mode]
        for shape in SHAPES:
            points = [r for r in held if r["shape"]==shape]
            print(mode,shape,points[0]["chosen"],*(round(median(r[k] for r in points),4)
                  for k in ("prior","scalarR","scalarC","bestR","bestC","fastest")))
        for ref in ("prior","scalarR","scalarC","bestR","bestC","fastest"):
            wins = [r["n"] for r in held if r[ref+"_min"]>1.04 and r[ref+"_wins"]>=16]
            print(mode,ref,len(wins),"of",len(held),"paired wins over 4%")
        for r in held:
            if r["fastest_min"]>1:
                print("all",r["shape"],r["n"],r["fastest_min"],r["fastest_wins"])
