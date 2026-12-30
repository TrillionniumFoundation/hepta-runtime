# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Revisit the exact previous G/H dense inputs. These are diagnostics, not fresh tests."""
from collections import defaultdict
import csv
import json
from pathlib import Path
import random
import subprocess
from statistics import median
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import KINDS,CPP,RUST,LAYOUT,require,digest,frame,context,cpu,dump
from frozen import MODES,ROUNDS,COUNT


def samples(ew):
    from results import SPLITS as old_splits,SHAPES as old_shapes
    old = json.loads((ew/"evidence"/"runs.json").read_bytes())
    for tag in ("G","H"):
        seed,sizes = old_splits[tag]
        rng = random.Random(seed)
        keys = [(shape,n) for n in sizes for shape in old_shapes]
        rng.shuffle(keys)
        layouts = [0,1]
        clean = bytes(i for i in range(32,127) if i not in (34,92))
        special = b'"\\\x00\x01\x03\x0b\t\n\r\f\b\x1f'
        for shape,n in keys:
            data = bytearray(rng.choices(clean,k=n))
            if shape!="clean":
                for pos in rng.sample(range(n),max(1,n//(128 if shape=="sparse" else 4))):
                    data[pos] = rng.choice(special)
            rng.shuffle(layouts)
            for _ in layouts:
                rng.getrandbits(32)
            if shape=="dense":
                key = f"{tag}_{shape}_{n}"
                request = frame(bytes(data),n*6+90)
                require(digest(request)==old[tag]["frames"][key]["frame"],"prior frame")
                yield tag,n,key,request


def revisit(ew,root):
    context(ew)
    report = json.loads((root/"runs.json").read_bytes())
    require(cpu()==report["cpu"],"different CPU")
    for order in LAYOUT:
        require(digest((root/order).read_bytes())==report["links"][order]["sha"],"different binary")
    prior = {}
    rng = random.Random(0x3af9f)
    with (root/"old.csv").open("x") as output:
        w = csv.writer(output,lineterminator="\n")
        w.writerow(["tag","bytes","mode","layout","round","kind","calls","ns"])
        for tag,n,key,request in samples(ew):
            path = root/key
            path.write_bytes(request)
            prior[key] = digest(request)
            order = list(LAYOUT)
            rng.shuffle(order)
            for layout in order:
                cmd = [root/layout,str(rng.getrandbits(32)),*[path]*COUNT]
                for line in subprocess.check_output(cmd,text=True,timeout=40).splitlines():
                    m,r,k,calls,ns = map(int,line.split(","))
                    if m!=1:
                        w.writerow([tag,n,MODES[m],layout,r,KINDS[k],calls,ns])
    require(len(prior)==6,"old dense inputs")
    dump(root/"old.json",prior)


def report(root):
    rows = defaultdict(dict)
    with (root/"old.csv").open() as f:
        for r in csv.DictReader(f):
            key = r["mode"],r["tag"],int(r["bytes"]),r["layout"],int(r["round"])
            require(r["kind"] not in rows[key],"duplicate")
            rows[key][r["kind"]] = int(r["ns"])/int(r["calls"])
    require(len(rows)==12*len(LAYOUT)*ROUNDS and all(set(r)==set(KINDS) for r in rows.values()),"coverage")
    output = []
    for mode,tag,n in sorted(set(k[:3] for k in rows)):
        groups = [[rows[mode,tag,n,layout,r] for r in range(ROUNDS)] for layout in LAYOUT]
        for fixed in ("move","wide"):
            point = dict(mode=mode,tag=tag,n=n,candidate=fixed)
            for label,peers in dict(previous=RUST[:2]+CPP[:2],matched=("cbranch","rbranch"),
                                    rust=RUST,cpp=CPP,best=RUST+CPP).items():
                paired = [[min(row[p] for p in peers)/row[fixed] for row in g] for g in groups]
                point[label] = round(median(paired[0]+paired[1]),5)
                point[label+"_low"] = round(min(map(median,paired)),5)
                point[label+"_wins"] = min(sum(x>1 for x in g) for g in paired)
            output.append(point)
            if n>8000 and fixed=="move":
                print(mode,tag,n,"move",*(point[k] for k in ("previous","matched","best","best_low")))
    return output


if __name__=="__main__":
    if len(sys.argv)==3:
        prior,root = [Path(p).resolve(strict=True) for p in sys.argv[1:]]
        revisit(prior,root)
        dump(root/"diagnostic.json",report(root))
    else:
        root = Path(sys.argv[1])
        require(json.loads((root/"diagnostic.json").read_bytes())==report(root),"old diagnostic")
