"""Stdlib fixture evaluator, NOT Hepta VM/verifier/compiler/native qualification."""
from __future__ import annotations
import struct
WIDTH={"u8":8,"u16":16,"u32":32,"u64":64,"usize":64}
OPS={"const","int.cast","int.add.checked","int.add.wrap","int.sub.checked","int.sub.wrap",
 "int.mul.checked","int.mul.wrap","int.shl.checked","int.shr.checked","bit.and","bit.or",
 "bit.xor","bool.and","bool.or","compare.eq","compare.ne","compare.lt","compare.le",
 "compare.gt","compare.ge","select","call","buffer.len","buffer.load.u64.le","buffer.store.u64.le"}
def lint(doc):
    assert doc["schema"]=="hepta.hia.program.v9"
    fs={f["name"]:f for f in doc["functions"]}
    assert len(fs)==len(doc["functions"]) and len(doc["exports"])==1
    assert set(doc["exports"])<=set(fs)
    operations=0
    for f in fs.values():
        blocks={b["id"]:b for b in f["blocks"]}
        assert len(blocks)==len(f["blocks"]) and blocks[f["entry"]]["params"]==f["params"]
        for b in f["blocks"]:
            env={p["name"]:p["type"] for p in b["params"]};assert len(env)==len(b["params"])
            for o in b["ops"]:
                assert o["op"] in OPS and all(a in env for a in o["args"])
                ts=[env[a] for a in o["args"]];out=[p["type"] for p in o["out"]]
                op=o["op"];operations+=1
                if op=="const":assert len(out)==1 and not ts
                elif op=="int.cast":assert len(ts)==len(out)==1 and ts[0] in WIDTH and out[0] in WIDTH
                elif op.startswith(("int.","bit.")):assert len(ts)==2 and ts[0]==ts[1] and ts[0] in WIDTH and out==ts[:1]
                elif op.startswith("compare."):assert len(ts)==2 and ts[0]==ts[1] and ts[0] in WIDTH and out==["bool"]
                elif op.startswith("bool."):assert ts==["bool","bool"] and out==["bool"]
                elif op=="select":assert len(ts)==3 and ts[0]=="bool" and ts[1]==ts[2] and out==[ts[1]]
                elif op=="call":
                    callee=fs[o["attrs"]["function"]]
                    assert ts==[p["type"] for p in callee["params"]] and out==callee["returns"]
                    assert set(callee["effects"])<=set(f["effects"])
                elif op=="buffer.len":assert ts in (["readbuf"],["mutbuf"]) and out==["usize"]
                elif op=="buffer.load.u64.le":assert ts in (["readbuf","usize"],["mutbuf","usize"]) and out==["u64"]
                elif op=="buffer.store.u64.le":assert ts==["mutbuf","usize","u64"] and not out
                for p in o["out"]:assert p["name"] not in env;env[p["name"]]=p["type"]
            t=b["term"]
            if t["op"]=="ret":assert [env[x] for x in t["values"]]==f["returns"]
            else:
                if t["op"]=="jump":edges=[t]
                else:
                    assert t["op"]=="branch" and env[t["cond"]]=="bool";edges=[t["then"],t["else"]]
                for e in edges:assert [env[x] for x in e["args"]]==[p["type"] for p in blocks[e["target"]]["params"]]
    return {"functions":len(fs),"blocks":sum(len(f["blocks"]) for f in fs.values()),
            "operations":operations,"official_verification":False}

class FixtureEvaluator:
    def __init__(self,doc,budget=2000000):
        self.functions={f["name"]:f for f in doc["functions"]};self.operations=0;self.budget=budget
    def valid(self,v,t):
        if t=="bool":assert type(v) is bool
        elif t in WIDTH:assert type(v) is int and 0<=v<(1<<WIDTH[t])
        elif t=="readbuf":assert type(v) in (bytes,bytearray)
        elif t=="mutbuf":assert type(v) is bytearray
        else:raise AssertionError(t)
    def call(self,name,args,depth=0):
        assert depth<16
        f=self.functions[name];blocks={b["id"]:b for b in f["blocks"]}
        target=f["entry"];incoming=list(args)
        while True:
            b=blocks[target];assert len(incoming)==len(b["params"]);env={}
            for p,v in zip(b["params"],incoming):self.valid(v,p["type"]);env[p["name"]]=v
            for o in b["ops"]:
                self.operations+=1
                if self.operations>self.budget:raise RuntimeError("fixture operation limit")
                a=[env[n] for n in o["args"]];op=o["op"];ot=o["out"][0]["type"] if o["out"] else None
                if op=="const":v=o["attrs"]["value"]
                elif op=="int.cast":v=a[0]&((1<<WIDTH[ot])-1)
                elif op.startswith("int."):
                    _,kind,mode=op.split(".")
                    if kind=="add":v=a[0]+a[1]
                    elif kind=="sub":v=a[0]-a[1]
                    elif kind=="mul":v=a[0]*a[1]
                    elif kind=="shl":assert 0<=a[1]<WIDTH[ot];v=a[0]<<a[1]
                    elif kind=="shr":assert 0<=a[1]<WIDTH[ot];v=a[0]>>a[1]
                    else:raise AssertionError(op)
                    if mode=="wrap":v&=(1<<WIDTH[ot])-1
                    else:self.valid(v,ot)
                elif op=="bit.and":v=a[0]&a[1]
                elif op=="bit.or":v=a[0]|a[1]
                elif op=="bit.xor":v=a[0]^a[1]
                elif op=="bool.and":v=a[0] and a[1]
                elif op=="bool.or":v=a[0] or a[1]
                elif op.startswith("compare."):
                    kind=op[8:]
                    if kind=="eq":v=a[0]==a[1]
                    elif kind=="ne":v=a[0]!=a[1]
                    elif kind=="lt":v=a[0]<a[1]
                    elif kind=="le":v=a[0]<=a[1]
                    elif kind=="gt":v=a[0]>a[1]
                    elif kind=="ge":v=a[0]>=a[1]
                    else:raise AssertionError(op)
                elif op=="select":v=a[1] if a[0] else a[2]
                elif op=="call":
                    result=self.call(o["attrs"]["function"],a,depth+1);assert len(result)==1;v=result[0]
                elif op=="buffer.len":v=len(a[0])
                elif op=="buffer.load.u64.le":
                    assert a[1]<=len(a[0]) and 8<=len(a[0])-a[1];v=struct.unpack_from("<Q",a[0],a[1])[0]
                elif op=="buffer.store.u64.le":
                    assert type(a[0]) is bytearray and a[1]<=len(a[0]) and 8<=len(a[0])-a[1]
                    struct.pack_into("<Q",a[0],a[1],a[2]);v=None
                else:raise AssertionError(op)
                if o["out"]:self.valid(v,ot);env[o["out"][0]["name"]]=v
            t=b["term"]
            if t["op"]=="ret":return tuple(env[n] for n in t["values"])
            edge=t if t["op"]=="jump" else t["then"] if env[t["cond"]] else t["else"]
            incoming=[env[n] for n in edge["args"]];target=edge["target"]
