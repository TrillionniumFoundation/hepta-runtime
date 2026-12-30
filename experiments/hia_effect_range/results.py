# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired calibration against the previous workload-specific choice, before held-out data."""
from collections import defaultdict
import csv
import json
from pathlib import Path
from statistics import median,geometric_mean
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import KINDS,digest,require

SHAPES = {"plain":"multi","refusal":"multi","ascii":"wire","escape":"wire"}
LAYOUTS = ("first","second")
FIELDS = ("hot","full","cold")
SPLITS = {
    "train":(0x3ea894f,(11,296,3033)),
    "E":(0xa5208d3,(13,402,6123)),
    "F":(0x51afc92,(27,615,10491)),
}


def prior(shape,mode):
    return "base" if shape=="escape" or mode=="cold" else "bulk"


def read(root,split):
    data = defaultdict(dict)
    with (root/(split+".csv")).open() as src:
        for row in csv.DictReader(src):
            key = row["shape"],int(row["bytes"]),row["layout"],row["mode"],int(row["round"])
            kind = row["kind"]
            require(kind in KINDS and kind not in data[key],"duplicate block")
            data[key][kind] = int(row["ns"])/int(row["calls"])
    groups = {}
    for shape in SHAPES:
        for n in SPLITS[split][1]:
            for mode in FIELDS:
                for layout in LAYOUTS:
                    pair = shape,n,layout,mode
                    group = [data.pop((*pair,r)) for r in range(9 if mode=="cold" else 17)]
                    require(all(set(row)==set(KINDS) and min(row.values())>0 for row in group),"missing variant")
                    groups[pair] = group
    require(not data,"unexpected measurement")
    return groups


def select(root,cpu):
    data = read(root,"train")
    policy = {}
    for shape in SHAPES:
        policy[shape] = {}
        for mode in FIELDS:
            old = prior(shape,mode)
            selected,score = old,1.0
            metrics = {}
            if mode!="cold":
                for candidate in ("word","indexed","hybrid"):
                    samples = [[row[old]/row[candidate] for row in group]
                               for (s,n,layout,m),group in data.items() if s==shape and m==mode]
                    times = list(map(median,samples))
                    gain = geometric_mean(times)
                    wins = min(sum(x>1 for x in group) for group in samples)
                    metrics[candidate] = dict(worst=min(times),geomean=gain,min_wins=wins)
                    if min(times)>1.02 and wins>=13 and gain>score:
                        selected,score = candidate,gain
            policy[shape][mode] = dict(choice=selected,prior=old,metrics=metrics)
    return dict(schema="hia.range-local.v1",cpu=cpu,choices=policy,
                training_sha256=digest((root/"train.csv").read_bytes()))


def summarize(root):
    raw = (root/"selection.json").read_bytes()
    pick = json.loads(raw)
    metadata = json.loads((root/"measurements.json").read_text())
    require(pick==select(root,metadata["cpu"]),"selection drift")
    rows = []
    for split in SPLITS:
        if split!="train":
            require(metadata[split]["freeze"]==digest(raw),"unfrozen test")
        data = read(root,split)
        for shape in SHAPES:
            for n in SPLITS[split][1]:
                for mode in FIELDS:
                    chosen = pick["choices"][shape][mode]["choice"]
                    layouts = [data[shape,n,key,mode] for key in LAYOUTS]
                    all_samples = layouts[0]+layouts[1]
                    result = dict(split=split,shape=shape,n=n,mode=mode,chosen=chosen)
                    result.update({k+"_ns":round(median(row[k] for row in all_samples),5) for k in KINDS})
                    for ref in ("base","prior","rust","cpp"):
                        identity = prior(shape,mode) if ref=="prior" else ref
                        field = ref+"_over_chosen"
                        result[field] = round(median(row[identity]/row[chosen] for row in all_samples),6)
                        result[field+"_layout_min"] = round(min(median(row[identity]/row[chosen] for row in g)
                                                                 for g in layouts),6)
                    result["word_over_chosen"] = round(median(r["word"]/r[chosen] for r in all_samples),6)
                    rows.append(result)
    return rows


def dump(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")


def save(root):
    rows = summarize(root)
    with (root/"summary.csv").open("x") as dest:
        writer = csv.DictWriter(dest,fieldnames=list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


if __name__=="__main__":
    root = Path(sys.argv[1])
    with (root/"summary.csv").open() as f:
        known = list(csv.DictReader(f))
    rows = summarize(root)
    require(known==[{k:str(v) for k,v in row.items()} for row in rows],"saved summary")
    for mode in FIELDS:
        held = [r for r in rows if r["mode"]==mode and r["split"]!="train"]
        for shape in SHAPES:
            g = [r for r in held if r["shape"]==shape]
            print(mode,shape,g[0]["chosen"],*(round(median(r[k+"_over_chosen"] for r in g),4)
                    for k in ("base","prior","rust","cpp","word")))
        for key in ("base","prior","rust","cpp"):
            field = key+"_over_chosen"
            print(key,"both layout wins",sum(r[field+"_layout_min"]>1 for r in held),
                  "by >4%",sum(r[field+"_layout_min"]>1.04 for r in held))
