# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fit on train only. Require independent O and P confirmation to recommend an update."""
import csv
import json
from pathlib import Path
from statistics import geometric_mean,median
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HIA,RUST,CPP,KINDS,LAYOUT,IMAGES,SELECT
from cases import require,pin,digest,dump,ROUNDS,ALIGN,PROFILE,MODES,SPLITS,split

TRIALS = [(lay,a) for lay in LAYOUT for a in range(len(ALIGN))]


def read(root,tag):
    raw = {}
    for line in (root/(tag+".rows")).read_text().splitlines():
        shape,lay,align,mode,r,*observations = line.split()
        key = shape,lay,int(align),MODES[int(mode)],int(r)
        require(key not in raw and len(observations)==len(KINDS),"duplicates")
        row = {}
        for t in observations:
            k,calls,ns = map(int,t.split(":"))
            require(0<=k<len(KINDS) and min(calls,ns)>0,"timings")
            row[KINDS[k]] = ns/calls
        require(set(row)==set(KINDS),"missing method")
        raw[key] = row
    out = {}
    for p in PROFILE:
        for m in MODES:
            out[p,m] = [[raw.pop((p,l,a,m,i)) for i in range(ROUNDS)] for l,a in TRIALS]
    require(not raw,"stray rows")
    return out


def choose(root,host):
    train = read(root,"train")
    decisions = {}
    for (p,m),sets in train.items():
        costs = {k:geometric_mean(median(row[k] for row in trial) for trial in sets) for k in HIA}
        pick = min(costs,key=costs.get)
        wins = all(median(row[pick] for row in trial)<median(row["ordinary"] for row in trial)
                   for trial in sets)
        if not wins or costs["ordinary"]<=1.04*costs[pick]:
            pick = "ordinary"
        decisions[p+"/"+m] = dict(proposal=pick,costs_ns=costs)
    return dict(inputs=SELECT,train=digest((root/"train.rows").read_bytes()),cpu=host,decisions=decisions)


def evaluate(row,sets,peer,pick,names):
    ratios = [[min(v[x] for x in names)/v[pick] for v in trial] for trial in sets]
    low = min(map(median,ratios))
    wins = min(sum(f>1 for f in trial) for trial in ratios)
    row[peer] = round(median(x for t in ratios for x in t),6)
    row[peer+"_min"] = round(low,6)
    row[peer+"_wins"] = wins
    row[peer+"_pass"] = int(low>1.04 and wins>=12)


def summary(root):
    freeze = (root/"train_policy.json").read_bytes()
    rule = json.loads(freeze)
    meta = json.loads((root/"runs.json").read_bytes())
    require(rule==choose(root,meta["cpu"]),"training")
    rows = []
    for tag in SPLITS:
        d = meta[tag]
        require(d["rows"]==digest((root/(tag+".rows")).read_bytes()),"archive")
        require(d["frozen"]==(None if tag=="train" else digest(freeze)),"preselection")
        for (p,m),sets in read(root,tag).items():
            pick = rule["decisions"][p+"/"+m]["proposal"]
            samples = [v for t,k,v in split() if (t,k)==(tag,p)]
            mean = sum(len(s)-64 for name,s,cap,space in samples)/len(samples)
            row = dict(tag=tag,profile=p,mode=m,proposed=pick,frames=len(samples),mean_bytes=mean)
            for name in KINDS:
                row[name+"_ns"] = round(median(v[name] for trial in sets for v in trial),6)
            row["GBs"] = round(mean/row[pick+"_ns"],6) if p!="grow" else 0
            for peer,methods in (("original",["ordinary"]),("previous",["existing"]),
                                 ("rust",RUST),("cpp",CPP),("best",RUST+CPP)):
                evaluate(row,sets,peer,pick,methods)
            rows.append(row)
    return rows


def policy(root,rows):
    rule = json.loads((root/"train_policy.json").read_bytes())
    choices = {}
    for k,value in rule["decisions"].items():
        held = [r for r in rows if r["profile"]+"/"+r["mode"]==k and r["tag"]!="train"]
        name = value["proposal"]
        require(len(held)==2,"O and P")
        kind = name if all(r["original_pass"] for r in held) else "ordinary"
        choices[k] = dict(keep=kind=="ordinary",proposal=name,final=kind,image=IMAGES[kind])
    return dict(cpu=rule["cpu"],inputs=SELECT,choices=choices,
                provenance=digest((root/"runs.json").read_bytes()))


def save(root):
    rows = summary(root)
    with (root/"summary.csv").open("w") as out:
        writer = csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    dump(root/"policy.json",policy(root,rows))


if __name__=="__main__":
    for arg in sys.argv[1:]:
        root = Path(arg)
        data = summary(root)
        require(json.loads((root/"policy.json").read_bytes())==policy(root,data),"final policy")
        with (root/"summary.csv").open() as f:
            require(list(csv.DictReader(f))==[{k:str(v) for k,v in r.items()} for r in data],"summary")
        for p in PROFILE:
            for m in MODES:
                held = [r for r in data if r["profile"]==p and r["mode"]==m and r["tag"]!="train"]
                print(p,m,held[0]["proposed"],*(f'{r["original"]:.3f}/{r["previous"]:.3f}/{r["best"]:.3f}' for r in held),
                      "update" if all(r["original_pass"] for r in held) else "keep",
                      "strict" if all(r["best_pass"] for r in held) else "-")
