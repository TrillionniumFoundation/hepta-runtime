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
import re

HERE = Path(__file__).resolve().parent
METHODS = ("leaf","cpp","rust","old")


def need(ok):
    if not ok:
        raise ValueError("record")


def loops(asm,meta):
    need(sha256(asm).hexdigest()==meta["assembly"])
    names = meta["names"]
    order = "cbz stp stp add mov adrp add ldr bl subs b.ne ldp ldp ret".split()
    summary = []
    for section in re.split(r"^quad[0123]:",asm.decode(),flags=re.M)[1:]:
        rows = re.findall(r"^_loop_(.*?):\n((?:[0-9a-f]+\t.*?\n)+)",section,re.M)
        need(len(rows)==64 and {n for n,_ in rows}=={p+k for p in ("h_","c_cpp_","r_rs_","p_old_") for k in names})
        aliases = {}
        for name,code in rows:
            instructions = [s.split() for s in code.splitlines()]
            need([s[1] for s in instructions[:14]]==order and int(instructions[0][0],16)%64==0)
            callee = instructions[8][2]
            want = "_"+name[2:]
            if callee!=want:
                need(want.startswith("_rs_bitcase") and callee.startswith("_rs_bitcase")
                     and callee[12:]==want[12:] and callee[11] in "01")
                aliases[want] = callee
        summary.append(dict(loops=len(rows),aliases=aliases))
    need(len(summary)==4)
    return summary


def ratios(group,indices,col):
    return [exp(sum(log(row[5][i][0]/row[5][i][col]) for i in indices)/len(indices)) for row in group]


def summarize(group,meta):
    result = {}
    per = {}
    for i,name in enumerate(meta["names"]):
        per[name] = {k:round(median(row[5][i][j] for row in group)/meta["count"],6)
                     for j,k in enumerate(METHODS)}
    for col in (1,2,3):
        rng = Random(9417)
        series = ratios(group,range(16),col)
        draws = sorted(median(rng.choices(series,k=len(series))) for _ in range(10000))
        result[METHODS[col]] = dict(median=round(median(series),6),
             bootstrap=[round(draws[i],6) for i in (249,9749)],
             unchanged=round(median(ratios(group,[0,1,3,4,5,7,8,9],col)),6),
             shift_subtract=round(median(ratios(group,[2,6],col)),6),
             affine=round(median(ratios(group,range(10),col)),6),
             conditional=round(median(ratios(group,range(10,16),col)),6),
             by_link_order=[round(median(ratios([r for r in group if r[2]==j],range(16),col)),6)
                            for j in range(4)])
    return dict(leaf_over=result,per_call_ns=per)


def inspect(folder):
    data = (folder/"paired.jsonl").read_bytes()
    meta = json.loads((folder/"quad.json").read_bytes())
    rows = list(map(json.loads,data.splitlines()))
    need(len(rows)==192 and len(meta["names"])==len(set(meta["names"]))==16 and meta["count"]==262144)
    need(len({r[4] for r in rows})==len(rows) and len(set(meta["seeds"]))==2)
    stamps = json.loads((HERE/"mac_objects.json").read_bytes())
    need([stamps[name][2] for name in meta["names"]]==meta["files"]["leaf"])
    sets = {}
    for label,seed in zip(("first","second"),meta["seeds"]):
        rng = Random(seed)
        order = [(s,k) for s in range(4) for k in range(24)]
        rng.shuffle(order)
        group = [r for r in rows if r[0]==seed]
        need(len(group)==96)
        for run,(s,k) in enumerate(order):
            r = group[run]
            need(r[:5]==[seed,run,s,k,rng.randrange(1,2**32)] and len(r[5])==16)
            for values in r[5]:
                need(len(values)==5 and all(type(t) is int and t>0 for t in values[:4])
                     and type(values[4]) is int and 0<=values[4]<2**32)
        sets[label] = summarize(group,meta)
    return dict(raw_sha256=sha256(data).hexdigest(),sets=sets)


if __name__=="__main__":
    folder = Path(sys.argv[1])
    if len(sys.argv)==3 and sys.argv[2]=="loops":
        result = loops((folder/"assembly.txt").read_bytes(),json.loads((folder/"quad.json").read_bytes()))
    elif len(sys.argv)==2:
        result = inspect(folder)
    else:
        raise SystemExit("paired.py QUAD_DIR [loops]")
    print(json.dumps(result,sort_keys=True,indent=2))
