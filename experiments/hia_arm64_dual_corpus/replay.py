# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay both raw source collections over stdio, without executing returned applications."""
import json
from pathlib import Path
import sys

kit,root,base,extra,ledger = (Path(p).resolve(strict=True) for p in sys.argv[1:6])
idx = int(sys.argv[6])
directory = root/"experiments/hia_arm64_runtime_targets"
sys.path.insert(0,str(kit))
import client
from five import TARGETS, NAME, IMAGE, REGISTRY, FORMATS
need = client.check
pin = client.pinned
digest = client.digest
platform = TARGETS[idx]
sets = {g:list(map(json.loads,pin(directory/(g+".jsonl"),key).splitlines()))
        for g,key in REGISTRY.items()}
source = list(map(json.loads,pin(ledger,"ded3dab02a31689924cc2c9dac07c697f7faf59093cdc461469a680cbb73eae9").splitlines()))
locations = {r["path"]:(base if i < 791 else extra) for i,r in enumerate(source)}
complete = {r["path"]:r for r in source if r.get("object")}
need(len(locations) == 796 and len(complete) == 794 and set(complete) == {r["path"] for r in sets["runtime"]},
     "inventory")
origins = {}
for g,rows in sets.items():
    for r in rows:
        origins.setdefault(r["source"],{})[g] = REGISTRY[g]
need(len(origins) == 1145,"source count")
totals = {}
with client.Client(kit,kit) as c:
    meta = c.description["arm64_platforms"]
    need(meta["name"] == NAME and meta["image"] == IMAGE and meta["targets"] == list(TARGETS)
         and meta["ledgers"] == REGISTRY,"catalog")

    def get(raw):
        args = dict(target=platform,source=raw.decode())
        info = c.call(NAME,args)
        obj = c.read(info,"artifact")
        text = c.read(info,"text")
        off = info["areas"]["text"]["offset"]
        need(info["target"] == platform and info["format"] == FORMATS[idx] and info["assembler_sha256"] == IMAGE
             and info["sha256"] == digest(obj) and info["source_sha256"] == digest(raw)
             and info["wire_sha256"] == digest(platform.encode()+b"\n"+raw) and text == obj[off:off+len(text)]
             and not info["program_proved"] and not info["artifact_execution"]
             and not info["decision"]["speed_measured"],"identity")
        return info,len(obj),len(text)

    sample = meta["example"].replace("adjust_pair","cross_sample")
    info,_,_ = get(sample.encode())
    need(not info["recorded_bytes"] and not info["ledgers"] and info["public"] == ["pair"],"unregistered")
    for i in (237,241):
        r = source[i]
        need(not r.get("object"),"fragment")
        c.call(NAME,dict(target=platform,source=pin(base/r["path"],r["source"]).decode()),reject=True)
    c.call(client.READ,dict(generation=info["generation"],area="text",offset=0,sha256=info["sha256"]),reject=True)
    c.call(NAME,dict(target="unknown",source=sample),reject=True)
    cap = meta["source_bytes"][platform]
    c.call(NAME,dict(target=platform,source=sample.ljust(cap+1)),reject=True)
    c.call(NAME,dict(target=platform,source="hia-asm.v2 unfinished\n"),reject=True)
    for group,rows in sets.items():
        count = size = code = symbols = exports = 0
        start = c.pages
        hashes = []
        for r in rows:
            p,src = r["path"],r["source"]
            if group == "runtime":
                need((src,r["objects"][0]) == (complete[p]["source"],complete[p]["object"]),p)
            where = root if group == "hepta" else locations[p]
            v,n,m = get(pin(where/p,src))
            need(v["sha256"] == r["objects"][idx] and n == r["sizes"][idx] and v["recorded_bytes"]
                 and v["ledgers"] == origins[src] and v["functions"] == r["symbols"]
                 and v["exports"] == len(r["exports"]) and v["public"] == sorted(r["exports"])[:16],p)
            size += n
            code += m
            symbols += v["functions"]
            exports += v["exports"]
            count += 1
            hashes.append(v["sha256"])
        need((count,symbols,exports) == ((570,14209,79) if group == "hepta" else (794,28170,12)),group)
        totals[group] = dict(objects=count,pages=c.pages-start,bytes=size,text=code,symbols=symbols,exports=exports,
                             ordered=digest("".join(hashes).encode()))
    print(json.dumps(dict(assembler=IMAGE,target=platform,corpora=totals,negative_controls=6,tools=len(c.catalog),
                          executed=False),indent=2,sort_keys=True))
