# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent Core VM witness replay and finite sample comparisons."""
import hashlib
import json
from pathlib import Path
import random
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from cases import cases
from graph import Graph,need,digest


def args(values,types):
    def one(x,ty):
        return bool(x&1) if ty=="bool" else x&255 if ty=="u8" else x
    return [one(x,ty) for x,ty in zip(values,types,strict=True)]


def run(h,rt):
    sys.path.insert(0,str(h))
    from hepta.hia_program import execute_program
    cases_by_name={r["case"]:r for r in json.loads((HERE/"results.json").read_bytes())["cases"]}
    def value(p,a):
        ans=execute_program(p.program,p.name,a)
        need(ans["status"]=="returned","VM")
        return int(ans["result"])
    rows=[]
    rng=random.Random(7163)
    for name,raw,leaf,_ in cases(h,rt):
        record=cases_by_name.pop(name)
        original=Graph(raw)
        proposed=Graph(leaf.encode())
        negative=record["negative"]
        lines=leaf.splitlines()
        i=next(i for i,line in enumerate(lines) if " = const " in line)
        left,v=lines[i].rsplit(" ",1)
        lines[i]=left+" "+str(int(v)^1)
        bad=("\n".join(lines)+"\n").encode()
        need(digest(bad)==negative["proposal_sha256"],"bad binding")
        wrong=Graph(bad)
        witness=negative["arguments"]
        before=value(original,args(witness,original.inputs))
        after=value(wrong,witness)
        need(before!=after and before==negative["expected"] and after==negative["observed"],
             (name,"counterexample"))
        xs={tuple(witness)}
        if original.inputs:
            xs.update(tuple(x for _ in original.inputs) for x in (0,1,2,127,128,255,256,2**31,2**32-1))
            if original.inputs==["u8"]:
                xs.update((n,) for n in range(256))
            for _ in range(64):
                xs.add(tuple(rng.randrange(1<<32) for _ in original.inputs))
        bindings=hashlib.sha256()
        for words in sorted(xs):
            actual=value(original,args(words,original.inputs))
            wanted=value(proposed,list(words))
            need(actual==wanted,(name,words))
            bindings.update(json.dumps([words,actual],separators=(",",":")).encode()+b"\n")
        rows.append(dict(case=name,count=len(xs),pairs_sha256=bindings.hexdigest(),
                         counterexample=[witness,before,after]))
    need(not cases_by_name,"case count")
    return dict(cases=rows,count=sum(r["count"] for r in rows))


if __name__=="__main__":
    print(json.dumps(run(*(Path(p).resolve(strict=True) for p in sys.argv[1:])),indent=2,sort_keys=True))
