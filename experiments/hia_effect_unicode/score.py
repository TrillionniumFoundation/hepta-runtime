# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Train on fresh examples. The old Runtime suite is a separate descriptive diagnostic."""
from pathlib import Path
import csv
import json
import sys
from statistics import geometric_mean,median

sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import require,pin,digest,dump,ROUNDS,ALIGN,PROFILES,MODES,LAYOUT,SPLITS
from inventory import KINDS,HIA,RUST,CPP,SELECT,SECOND
from compact import decode

SUITE = ("native_ascii","native_utf8")
if SECOND:
    from follow import PHASE as SPLITS,NAMES as PROFILES
    SUITE = ("native_ascii",)
TRIALS = [(l,a) for l in LAYOUT for a in range(len(ALIGN))]


def read(root,tag):
    data = {}
    for line in (root/(tag+".rows")).read_text().splitlines():
        p,l,a,token = line.split()
        for raw in decode(token).splitlines():
            m,r,*items = raw.split()
            key = p,l,int(a),MODES[int(m)],int(r)
            require(key not in data,"duplicate")
            vals = {}
            for item in items:
                k,c,t = map(int,item.split(":"))
                require(c>0 and t>0,"measurement")
                vals[KINDS[k]] = t/c
            require(len(vals)==len(KINDS)==len(items),"missing result")
            data[key] = vals
    result = {}
    for p in SUITE if tag=="historical" else PROFILES:
        for m in MODES:
            result[p,m] = [[data.pop((p,l,a,m,r)) for r in range(ROUNDS)] for l,a in TRIALS]
    require(not data,"unknown group")
    return result


def train(root,host):
    choices = {}
    for (p,m),trials in read(root,SPLITS[0]).items():
        cost = {k:geometric_mean(median(row[k] for row in trial) for trial in trials) for k in HIA}
        choices[p+"/"+m] = dict(proposal=min(HIA[5:],key=cost.get),prior=min(HIA[:5],key=cost.get),cost=cost)
    return dict(host=host,choices=choices,train=digest((root/(SPLITS[0]+".rows")).read_bytes()),inputs=SELECT)


def compare(row,sets,name,target,peers):
    ratio = [[min(values[k] for k in peers)/values[target] for values in trial] for trial in sets]
    low = min(map(median,ratio))
    wins = min(sum(t>1 for t in trial) for trial in ratio)
    row[name] = round(median(t for trial in ratio for t in trial),6)
    row[name+"_floor"] = round(low,6)
    row[name+"_wins"] = wins
    row[name+"_pass"] = int(low>1.04 and wins>=12)


def summary(root):
    meta = json.loads((root/"runs.json").read_bytes())
    frozen = (root/"train_policy.json").read_bytes()
    choices = json.loads(frozen)
    require(choices==train(root,meta["cpu"]),"recreate policy")
    rows = []
    for tag in (*SPLITS,"historical"):
        receipt = meta[tag]
        require(receipt["rows"]==digest((root/(tag+".rows")).read_bytes()),"data hash")
        require(receipt["freeze"]==(None if tag==SPLITS[0] else digest(frozen)),"preselection")
        for (p,m),trials in read(root,tag).items():
            key = {"native_ascii":"small" if SECOND else "tiny","native_utf8":"brief"}.get(p,p)+"/"+m
            plan = choices["choices"][key]
            pick = plan["proposal"]
            item = dict(tag=tag,profile=p,mode=m,pick=pick,prior=plan["prior"])
            for k in KINDS:
                item[k+"_ns"] = round(median(v[k] for trial in trials for v in trial),5)
            for name,peers in (("old",HIA[:5]),("same",("r"+pick,"c"+pick)),
                               ("rust",RUST),("cpp",CPP),("strong",RUST+CPP)):
                compare(item,trials,name,pick,peers)
            if SECOND:
                compare(item,trials,"vector",pick,HIA[5:8])
            rows.append(item)
    return rows


def recommendations(rows):
    output = {}
    for p in PROFILES:
        for m in MODES:
            held = [r for r in rows if r["profile"]==p and r["mode"]==m and r["tag"] in SPLITS[1:]]
            require(len(held)==2,"holdouts")
            update = all(v["old_pass"] for v in held)
            if SECOND and held[0]["pick"]=="twin":
                update &= all(v["vector_pass"] for v in held)
            output[p+"/"+m] = dict(proposal=held[0]["pick"],update=update,keep_prior=not update,
                                  strict_cross=all(v["strong_pass"] for v in held))
    return output


def report(root,write=False):
    rows = summary(root)
    rec = recommendations(rows)
    if write:
        with (root/"summary.csv").open("w") as f:
            writer = csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        dump(root/"policy.json",rec)
    with (root/"summary.csv").open() as f:
        require(list(csv.DictReader(f))==[{k:str(v) for k,v in r.items()} for r in rows],"summary")
    require(rec==json.loads((root/"policy.json").read_bytes()),"recommendations")
    for p in PROFILES+SUITE:
        for m in MODES:
            obs = [r for r in rows if r["profile"]==p and r["mode"]==m and r["tag"]!=SPLITS[0]]
            decision = rec.get(p+"/"+m)
            print(p,m,obs[0]["pick"],*(f'{r["old"]:.3f}/{r["same"]:.3f}/{r["strong"]:.3f}' for r in obs),
                  "suite" if not decision else ("update" if decision["update"] else "keep"))
    print("updates",sum(v["update"] for v in rec.values()),"strict",sum(v["strict_cross"] for v in rec.values()))


if __name__=="__main__":
    report(Path(sys.argv[1]))
