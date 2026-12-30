# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate explicit register proposals outside the HIA assembler."""
from collections import Counter
from flow_core import Flow, flatten
from machine import require

BIN = {"int.add.wrap":"add","int.sub.wrap":"sub","int.mul.wrap":"mul","bit.and":"and",
       "bit.or":"ior","bit.xor":"xor","bool.and":"and","bool.or":"ior"}
CMP = {"compare."+v:"c"+v for v in ("eq","ne","lt","le","gt","ge")}
NEG = dict(clt="cge",cge="clt",ceq="cne",cne="ceq",cle="cgt",cgt="cle")


class Full(Exception):
    """No scratch register or excessive code. Keep the baseline available."""


def schedule(flow, reverse=False):
    """Reuse last uses and rematerialize single-use conditions just before selections."""
    b, = flow.fn["blocks"]
    ops = b["ops"]
    result, = b["term"]["values"]
    uses = Counter(x for op in ops for x in op["args"])
    uses[result] += 1
    flags = {}
    defs = {op["out"][0]["name"]:op for op in ops}
    for op in ops:
        if op["op"] == "select":
            name = op["args"][0]
            if uses[name]==1 and defs[name]["op"] in CMP:
                flags[name] = defs[name]

    lines = [f"HIAREG01 {flow.arity} {flow.symbol}"]
    values = {p["name"]:i+1 for i,p in enumerate(flow.fn["params"]) if uses[p["name"]]}
    def emit(op, d, *args):
        lines.append(" ".join([op,"r"+str(d),*("r"+str(a) for a in args)]))

    def literal(reg, value):
        lines.append(f"lit r{reg} {value:08x}")

    def free(*excluded):
        available = set(range(9))-set(values.values())-set(excluded)
        if not available:
            raise Full()
        return max(available) if reverse else min(available)

    for op in ops:
        name = op["out"][0]["name"]
        if name in flags:
            continue
        code = op["op"]
        actual = op["args"]
        predicate = None
        if code=="select" and actual[0] in flags:
            cond = flags[actual[0]]
            predicate = CMP[cond["op"]]
            actual = cond["args"] + actual[1:]
        args = [values[x] for x in actual]
        uses.subtract(actual)
        dead = {values[x] for x in actual if not uses[x]}
        if code=="const":
            d=free()
            literal(d, op["attrs"]["value"])
        elif code in BIN:
            a,b=args
            if BIN[code]!="sub" and b in dead and (a not in dead or (name==result and b==0)):
                a,b=b,a
            d=a if a in dead else free()
            if d!=a:
                emit("mov",d,a)
            emit(BIN[code],d,b)
        elif code=="bit.not":
            a,=args
            d=a if a in dead else free()
            if d!=a:
                emit("mov",d,a)
            emit("inv",d)
        elif code=="bool.not":
            a,=args
            d=free()
            literal(d,1)
            emit("xor",d,a)
        elif code in CMP:
            a,b=args
            emit("cmp",a,b)
            for x in actual:
                if not uses[x]:
                    values.pop(x,None)
            d=free()
            one=free(d)
            literal(d,0)
            literal(one,1)
            emit(CMP[code],d,one)
        elif code=="select":
            if predicate:
                a,b,t,f=args
                emit("cmp",a,b)
            else:
                test,t,f=args
                zero=free()
                literal(zero,0)
                emit("cmp",test,zero)
                predicate="cne"
            if t in dead and (f not in dead or (name==result and t==0)):
                predicate = NEG[predicate]
                t,f=f,t
            if f in dead:
                d=f
            else:
                for x in actual[:-2]:
                    if not uses[x] and values.get(x) not in (t,f):
                        values.pop(x,None)
                d=free()
                emit("mov",d,f)
            emit(predicate,d,t)
        else:
            raise ValueError("operation outside scheduler")
        for x in actual:
            if not uses[x]:
                values.pop(x,None)
        require(d not in values.values(), "live register overwritten")
        values[name]=d
    if values[result]:
        emit("mov",0,values[result])
    if len(lines)>129:
        raise Full()
    return "\n".join(lines+["ret",""])


def carry(flow):
    """Reuse flags when comparing a wrapping sum to one of its inputs."""
    block,=flow.fn["blocks"]
    defs={op["out"][0]["name"]:op for op in block["ops"]}
    vals={p["name"]:i+1 for i,p in enumerate(flow.fn["params"])}
    ret=defs.get(block["term"]["values"][0])
    if not ret or ret["op"]!="select":
        return
    flag,t,f=ret["args"]
    cmp=defs.get(flag)
    if not cmp or cmp["op"] not in ("compare.lt","compare.ge","compare.gt","compare.le"):
        return
    a,b=cmp["args"]
    if cmp["op"] in ("compare.gt","compare.le"):
        a,b=b,a
    if cmp["op"] in ("compare.ge","compare.le"):
        t,f=f,t
    add=defs.get(a)
    if not add or add["op"]!="int.add.wrap" or b not in add["args"]:
        return
    if not all(x in vals for x in add["args"]):
        return
    if not all(x in vals or x==a or defs.get(x,{}).get("op")=="const" for x in (t,f)):
        return
    x,y=(vals[v] for v in add["args"])
    live = {vals[name] for name in (t,f) if name in vals}
    lines = [f"HIAREG01 {flow.arity} {flow.symbol}"]
    if x in live:
        x,y=y,x
    if x in live:
        lines.append(f"mov r7 r{x}")
        x=7
    vals[a]=x
    if t==a:
        t,f=f,t
        cmov="clt"
    else:
        cmov="cge"
    if t!=a:
        if t in vals:
            lines.append(f"mov r0 r{vals[t]}")
        else:
            lines.append(f'lit r0 {defs[t]["attrs"]["value"]:08x}')
    lines.append(f"add r{x} r{y}")
    if t==a:
        lines.append(f"mov r0 r{x}")
    if f not in vals:
        lines.append(f'lit r8 {defs[f]["attrs"]["value"]:08x}')
        vals[f]=8
    lines.append(f"{cmov} r0 r{vals[f]}")
    return "\n".join(lines+["ret",""])


def propose(original):
    require(original.arity<=6,"requires one to six arguments")
    flow=Flow(flatten(original))
    result=[]
    fast=carry(flow)
    if fast:
        result.append(("carry",fast))
    for rev in (False,True):
        try:
            src=schedule(flow,rev)
            if not any(text==src for _,text in result):
                result.append(("reverse" if rev else "forward",src))
        except Full:
            pass
    return result
