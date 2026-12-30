# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Within-round comparisons. Selection uses training rows exclusively."""
from pathlib import Path
from collections import defaultdict
from statistics import median,geometric_mean
import csv
import json
import os
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import KINDS,MODES,digest,require

FIELDS = ("hot","full","cold")
LAYOUTS = ("first","second")
SPLITS = {
    "train":(0x01a5218d,(3,15,47,302,1001,4101)),
    "C":(0xaad29be7,(4,14,93,514,2049,16384)),
    "D":(0x6e90d425,(7,24,137,727,3001,32767)),
}


def read(root,split):
    data = defaultdict(dict)
    with (root/(split+".csv")).open() as src:
        for row in csv.DictReader(src):
            key = int(row["bytes"]),row["layout"],row["mode"],int(row["round"])
            kind = row["kind"]
            require(kind in KINDS and kind not in data[key],"duplicate block")
            data[key][kind] = int(row["ns"])/int(row["calls"])
    groups = {}
    for n in SPLITS[split][1]:
        for mode in FIELDS:
            for layout in LAYOUTS:
                group = [data.pop((n,layout,mode,r)) for r in range(9 if mode=="cold" else 17)]
                require(all(set(row)==set(KINDS) and min(row.values())>0 for row in group),"missing variant")
                groups[n,layout,mode] = group
    require(not data,"unexpected measurement")
    return groups


def select(root,platform):
    data = read(root,"train")
    metrics = {}
    choice,best = "stock",1.0
    for candidate in MODES:
        ratios = [median(row["stock"]/row[candidate] for row in rows)
                  for (n,layout,mode),rows in data.items() if mode!="cold"]
        score = geometric_mean(ratios)
        metrics[candidate] = dict(geomean=score,min_median=min(ratios))
        if min(ratios)>1.04 and score>best:
            choice,best = candidate,score
    return dict(schema="hia.byte-fold-local.v1",cpu=platform,kind=choice,cold="stock",
                metrics=metrics,training_sha256=digest((root/"train.csv").read_bytes()))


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
        for n in SPLITS[split][1]:
            for mode in FIELDS:
                chosen = pick["kind"] if mode!="cold" else pick["cold"]
                layouts = [data[n,key,mode] for key in LAYOUTS]
                all_samples = layouts[0]+layouts[1]
                result = dict(split=split,n=n,mode=mode,chosen=chosen)
                result.update({k+"_ns":round(median(row[k] for row in all_samples),5) for k in KINDS})
                for ref in ("stock","inline","rust","cpp"):
                    field = ref+"_over_chosen"
                    result[field] = round(median(row[ref]/row[chosen] for row in all_samples),6)
                    result[field+"_layout_min"] = round(min(median(row[ref]/row[chosen] for row in sample)
                                                             for sample in layouts),6)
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
        print(mode,held[0]["chosen"],len(held),"held-out points")
        for key in ("stock","inline","rust","cpp"):
            field = key+"_over_chosen"
            print(key,"median",round(median(r[field] for r in held),4),
                  "faster in both layouts",sum(r[field+"_layout_min"]>1 for r in held),
                  "by >4%",sum(r[field+"_layout_min"]>1.04 for r in held))
