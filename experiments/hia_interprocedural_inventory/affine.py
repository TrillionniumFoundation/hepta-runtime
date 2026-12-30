# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expand the repository's unary or static add/sub call chains with explicit evidence."""

import z3 as z

from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program import verify_program
from hepta.hia_call_expansion import propose_leaf_call_expansion,verify_leaf_call_expansion
from plan import require
from rules import equivalent


class Model:
    def __init__(self,core):
        self.core = core
        doc = core.as_dict()
        self.functions = doc["functions"]
        self.table = {f["name"]:f for f in self.functions}
        self.symbol, = doc["exports"]
        entry = self.table[self.symbol]
        ty, = entry["returns"]
        require(ty in ("u8","u32") and len(entry["params"])<=1 and len(self.functions)<=8,"signature")
        self.width = int(ty[1:])
        self.words = [z.BitVec("arg0",64)] if entry["params"] else []
        for fn in self.functions:
            b, = fn["blocks"]
            require(fn["effects"]==[] and fn["returns"]==[ty] and b["term"]["op"]=="ret" and
                    b["params"]==fn["params"] and len(b["ops"])<=32,"straight line")
            if fn["name"]!=self.symbol:
                require(len(fn["params"])==1,"private signature")
            require(all(p["type"]==ty for p in fn["params"]),"width")
            for o in b["ops"]:
                out, = o["out"]
                require(o["op"] in ("call","const","int.add.wrap","int.sub.wrap") and out["type"]==ty,"op")
        self.value,self.calls = self.evaluate(self.symbol,self.words)

    def evaluate(self,name,words):
        count = 0
        def run(symbol,args,path):
            nonlocal count
            count += 1
            require(count<=64 and symbol not in path,"call depth")
            b, = self.table[symbol]["blocks"]
            env = {p["name"]:x for p,x in zip(b["params"],args,strict=True)}
            for op in b["ops"]:
                operands = [env[x] for x in op["args"]]
                k = op["op"]
                if k=="call":
                    v = run(op["attrs"]["function"],operands,path|{symbol})
                elif k=="const":
                    v = z.BitVecVal(op["attrs"]["value"],self.width)
                else:
                    a,bv = operands
                    v = a+bv if k=="int.add.wrap" else a-bv
                env[op["out"][0]["name"]] = v
            return env[b["term"]["values"][0]]
        result = run(name,[z.Extract(self.width-1,0,w) for w in words],set())
        return z.ZeroExt(64-self.width,result),count-1


def expand(core):
    before = Model(core)
    require(before.calls>0,"no public call")
    proofs = []
    steps = []
    while True:
        data = core.as_dict()
        sites = {f["name"]:[o["attrs"]["function"] for o in f["blocks"][0]["ops"] if o["op"]=="call"]
                 for f in data["functions"]}
        if not any(sites.values()):
            break
        targets = sorted({callee for names in sites.values() for callee in names if not sites[callee]})
        require(targets and len(steps)<7,"expansion depth")
        proposal = propose_leaf_call_expansion(core,callees=targets)
        proof = verify_leaf_call_expansion(core,proposal)
        require(proof["status"]=="verified","unverified witness")
        proofs.append(proof["verification_sha256"])
        steps.append(proposal)
        core = verify_program(proposal["candidate_core"])
        Model(core)
    data["functions"] = [fn for fn in data["functions"] if fn["name"]==before.symbol]
    flat = Model(verify_program(data))
    equivalent(before.words,before.value,flat.value)
    return flat,steps,proofs


def reduce(flat):
    # Explicit affine form in Z/(2**width). Only constants or unit multiplier accepted.
    block = flat.functions[0]["blocks"][0]
    forms = {p["name"]:(1,0) for p in block["params"]}
    mask = (1<<flat.width)-1
    for op in block["ops"]:
        args = [forms[x] for x in op["args"]]
        if op["op"]=="const":
            v = (0,op["attrs"]["value"])
        else:
            (a,b),(c,d) = args
            sign = 1 if op["op"]=="int.add.wrap" else -1
            v = (a+sign*c)&mask,(b+sign*d)&mask
        forms[op["out"][0]["name"]] = v
    mul,delta = forms[block["term"]["values"][0]]
    require(mul==int(bool(flat.words)),"not a translation")
    return delta


def assembly(model,delta,carrier=False):
    doc = model.core.as_dict()
    ty = "u32" if carrier else "u"+str(model.width)
    arg = "input:"+ty if model.words else ""
    lines = [f'hia-asm.v2 {doc["schema"]} {doc["module"]}',f"exports({model.symbol})",
             f"fn {model.symbol}({arg}) -> ({ty}) effects() entry(start)","block start(*)",
             f"  delta:{ty} = const {delta}"]
    value = "delta"
    if arg:
        lines.append(f"  total:{ty} = int.add.wrap(input,delta)")
        value = "total"
        if carrier and model.width==8:
            lines.extend(["  mask:u32 = const 255","  output:u32 = bit.and(total,mask)"])
            value = "output"
    return "\n".join([*lines,f"  ret({value})","end",""])


def check(source,raw):
    model = Model(assemble_program(raw))
    require((model.symbol,model.width,len(model.words))==(source.symbol,source.width,len(source.words)),
            "changed interface")
    require(len(model.functions)==1 and model.calls==0,"residual call")
    equivalent(source.words,source.value,model.value)
    return model
