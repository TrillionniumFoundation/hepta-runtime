# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A frozen peer per language and a per-round strongest cross-language comparison."""
from pathlib import Path
import sys
import json
import csv
from statistics import median,geometric_mean
from io import StringIO

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import (HERE,FIXED,CHOICE,FOLLOW,PARTS,LAYOUTS,LANG,MODES,N,ROUNDS,variants,matrix,
                    need,digest,dump,pin)
from compact import CYCLES,decode,encode

DISPATCH = ("direct","indirect")


def read(root,phase,clock=0):
    rows = {}
    input_ids = {}
    for layout in LAYOUTS:
        encoded = (root/f"{phase}.{layout}.rows").read_text()
        raw = decode(encoded)
        need(encode(raw)==encoded,"round trip")
        for line in raw.splitlines():
            tag,*parts = line.split()
            if tag=="case":
                index,rate,seed,odd,mix,batch,chain = map(int,parts)
                key = list(FIXED)[index]
                header = (seed,odd,mix,batch,chain)
                need(input_ids.setdefault((key,rate),header)==header,"layout inputs")
                continue
            r = int(parts[0])
            if not r:
                continue
            for item in parts[1:]:
                m,p,v,c,wall,cpu = map(int,item.split(":"))
                column = key,rate,MODES[m],DISPATCH[p]
                values = rows.setdefault((column,layout,r),{})
                name = variants(key)[v]
                need(name not in values,"duplicate")
                values[name] = (wall,cpu)[clock]/(N*c)
    results = {}
    for key,rate,mode in matrix():
        for dispatch in DISPATCH:
            column = key,rate,mode,dispatch
            results[column] = [[rows.pop((column,l,j)) for j in range(1,ROUNDS+1)] for l in LAYOUTS]
    need(not rows,"remaining observations")
    return results,{v[2] for v in input_ids.values()}


def propose(root):
    summary = {}
    rows,_ = read(root,PARTS[0])
    for col,groups in rows.items():
        def cost(name):
            return geometric_mean(median(v[name] for v in g) for g in groups)
        summary["/".join(map(str,col))] = {lang:min((v for v in variants(col[0]) if v.startswith(lang+"_")),
                                                      key=cost) for lang in LANG}
    return summary


def ratio(item,key,groups,challengers,candidate=CHOICE):
    values = [[min(t[k] for k in challengers)/t[candidate] for t in g] for g in groups]
    worst = min(median(g) for g in values)
    wins = min(sum(v>1 for v in g) for g in values)
    item[key] = round(median(v for g in values for v in g),6)
    item[key+"_low"] = round(worst,6)
    item[key+"_wins"] = wins
    item[key+"_pass"] = int(worst>1.04 and wins>=17)


def summary(root):
    receipt = json.loads((root/"runs.json").read_text())
    for file,h in receipt["inputs"].items():
        pin(root/file,h)
    policy = propose(root)
    need(json.loads((root/"fit.json").read_text())==policy,"locked peer")
    seen = set()
    result = []
    for phase in PARTS:
        for layout in LAYOUTS:
            name = f"{phase}.{layout}.rows"
            packed = pin(root/name,receipt[name]["rows"]).decode()
            need(digest(decode(packed).encode())==receipt[name]["raw"],"raw timing digest")
            need(receipt[name]["fit"]==(None if phase==PARTS[0] else digest((root/"fit.json").read_bytes())),
                 "preselection")
        groups,ids = read(root,phase)
        cpu,_ = read(root,phase,1)
        need(len(ids)==(1 if FOLLOW else 13) and not (seen&ids),"disjoint generated arrays")
        seen |= ids
        for col,pairs in groups.items():
            name,rate,mode,dispatch = col
            item = dict(phase=phase,case=name,rate=rate,mode=mode,dispatch=dispatch)
            methods = variants(name)
            for v in variants(name):
                item[v+"_ns"] = round(median(t[v] for g in pairs for t in g),6) if v in methods else ""
            ratio(item,"vs_source",pairs,["original"])
            ratio(item,"flatten_only",pairs,["original"],"flat")
            ratio(item,"vs_flat",pairs,["flat"])
            ratio(item,"vs_flow",pairs,["flow"])
            selected = list(policy["/".join(map(str,col))].values())
            ratio(item,"vs_fit",pairs,selected)
            for lang in LANG:
                ratio(item,"vs_"+lang,pairs,[v for v in methods if v.startswith(lang+"_")])
            ratio(item,"vs_math",pairs,[v for v in methods if v.endswith("_leaf")])
            peers = [v for v in methods if "_" in v]
            ratio(item,"vs_best",pairs,peers)
            ratio(item,"cpu_vs_best",cpu[col],peers)
            if name=="pair":
                ratio(item,"vs_product",pairs,["product"])
            if FOLLOW:
                ratio(item,"vs_previous",pairs,["chosen"])
                ratio(item,"vs_balanced",pairs,[v for v in methods if v.endswith("_balanced")])
            result.append(item)
    return result


def report(root,save=False):
    rows = summary(root)
    cols = list(dict.fromkeys(k for r in rows for k in r))
    text = StringIO()
    writer = csv.DictWriter(text,fieldnames=cols,lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    csv_path = root/"summary.csv"
    if save:
        csv_path.write_text(text.getvalue())
    need(text.getvalue()==csv_path.read_text(),"metric reproduction")
    compact = {}
    for dispatch in DISPATCH:
        scores = {}
        for key,rate,mode in matrix():
            subset = [r for r in rows if (r["case"],r["rate"],r["mode"],r["dispatch"])==
                      (key,rate,mode,dispatch) and r["phase"] in PARTS[1:]]
            need(len(subset)==2,"two trials")
            fields = ["vs_source","flatten_only","vs_flat","vs_flow","vs_fit","vs_best","cpu_vs_best"]
            if key=="pair":
                fields.append("vs_product")
            if FOLLOW:
                fields.extend(("vs_previous","vs_balanced"))
            passes = [f for f in fields if all(v[f+"_pass"] for v in subset)]
            scores[f"{key}/{rate}/{mode}"] = passes
            print(dispatch[0],key,rate,mode,
                  *["/".join(f"{r[field]:.3f}" for r in subset) for field in fields])
        compact[dispatch] = scores
        print(dispatch,{k:sum(k in x for x in scores.values()) for k in sorted(set().union(*scores.values())|{"vs_best","vs_fit"})})
    if save:
        dump(root/"passed.json",compact)
    need(json.loads((root/"passed.json").read_text())==compact,"gate")


if __name__=="__main__":
    report(Path(sys.argv[1]))
