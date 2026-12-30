# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Proof-check explicit call expansion, projection and straight-line rewrites."""
import operator

import z3 as z

from hepta.hia_agent_assembly import assemble_program, render_assembly
from hepta.hia_call_expansion import propose_leaf_call_expansion, verify_leaf_call_expansion
from hepta.hia_program import verify_program
from plan import prove, require

OPS = {"int.add.wrap":operator.add,"int.sub.wrap":operator.sub,"int.mul.wrap":operator.mul,
       "bit.and":operator.and_,"bit.or":operator.or_,"bit.xor":operator.xor}


def validate(core,single=False):
    data = core.as_dict()
    functions = data["functions"]
    require(data["schema"] in ("hepta.hia.program.v8","hepta.hia.program.v9") and
            data.get("exports")==[functions[0]["name"]],"first function is sole public export")
    require(1<=len(functions)<=8 and (not single or len(functions)==1),"function count")
    require(sum(len(b["ops"]) for f in functions for b in f["blocks"])<=256,"operation budget")
    for fn in functions:
        require(len(fn["blocks"])==1 and not fn["effects"] and fn["returns"]==["u32"] and
                1<=len(fn["params"])<=6 and all(p["type"]=="u32" for p in fn["params"]),"scalar profile")
        b, = fn["blocks"]
        require(b["id"]==fn["entry"] and b["params"]==fn["params"] and b["term"]["op"]=="ret" and
                len(b["ops"])<=64,"straight-line function")
        for op in b["ops"]:
            require(len(op["out"])==1 and op["out"][0]["type"]=="u32","single u32 definition")
            require(op["op"] in OPS or op["op"]=="const" or (op["op"]=="call" and not single),"operation")
    return data


def evaluate(data,args):
    # Independent of all proposer substitutions and of the operation trace checker.
    table = {fn["name"]:fn for fn in data["functions"]}
    reachable = set()
    count = 0

    def run(name,actual,seen):
        nonlocal count
        count += 1
        require(count<=128 and name not in seen,"acyclic call budget")
        reachable.add(name)
        block, = table[name]["blocks"]
        values = {p["name"]:a for p,a in zip(block["params"],actual,strict=True)}
        for op in block["ops"]:
            kind = op["op"]
            inputs = [values[a] for a in op["args"]]
            if kind=="const":
                value = z.BitVecVal(op["attrs"]["value"],32)
            elif kind=="call":
                value = run(op["attrs"]["function"],inputs,seen|{name})
            else:
                value = OPS[kind](*inputs)
            values[op["out"][0]["name"]] = value
        return values[block["term"]["values"][0]]

    value = run(data["exports"][0],[z.Extract(31,0,a) for a in args],set())
    require(reachable==set(table),"unreachable function")
    return z.ZeroExt(32,value),count-1


class Different(ValueError):
    def __init__(self,query):
        self.example = query["example"]
        super().__init__("return differs")


def equivalent(args,left,right):
    query = prove(args,left,right)
    if query["different"]!="unsat":
        raise Different(query)
    return query


def rewrite(fn):
    # No interprocedural assumption here. Each call is opaque and kept, in order.
    block, = fn["blocks"]
    names = {p["name"]:p["name"] for p in block["params"]}
    expressions, literals, cache = {},{},{}
    operations = []
    for op in block["ops"]:
        k = op["op"]
        dst = op["out"][0]["name"]
        actual = [names[a] for a in op["args"]]
        alt = None
        if k in OPS:
            a,b = actual
            la,lb = literals.get(a),literals.get(b)
            if la is not None and lb is not None:
                k,value,actual = "const",OPS[k](la,lb)&0xffffffff,[]
            elif k in ("int.sub.wrap","bit.xor") and a==b:
                k,value,actual = "const",0,[]
            elif k in ("bit.and","int.mul.wrap") and 0 in (la,lb):
                k,value,actual = "const",0,[]
            elif k in ("int.add.wrap","int.sub.wrap","bit.xor","bit.or") and lb==0:
                alt = a
            elif k in ("int.add.wrap","bit.xor","bit.or") and la==0:
                alt = b
            elif k in ("int.sub.wrap","bit.xor") and a in expressions:
                prev,inputs = expressions[a]
                inverse = "int.add.wrap" if k=="int.sub.wrap" else "bit.xor"
                if prev==inverse and inputs[1]==b:
                    alt = inputs[0]
        elif k=="const":
            value = op["attrs"]["value"]
        key = (k,tuple(actual),value if k=="const" else None)
        if k!="call" and alt is None:
            alt = cache.get(key)
        names[dst] = alt if alt is not None else dst
        if alt is not None:
            continue
        if k!="call":
            cache[key] = dst
        if k=="const":
            literals[dst] = value
        expressions[dst] = k,actual
        attrs = dict(value=value) if k=="const" else op["attrs"]
        operations.append(dict(op=k,args=actual,out=op["out"],attrs=attrs))

    result = names[block["term"]["values"][0]]
    live,kept = {result},[]
    for op in reversed(operations):
        if op["op"]=="call" or op["out"][0]["name"] in live:
            live.update(op["args"])
            kept.append(op)
    block["term"]["values"] = [result]
    block["ops"] = kept[::-1]


def simplify(core):
    data = core.as_dict()
    for fn in data["functions"]:
        rewrite(fn)
    return verify_program(data)


def projection(core):
    data = core.as_dict()
    require(all(op["op"]!="call" for fn in data["functions"] for b in fn["blocks"] for op in b["ops"]),
            "expansion incomplete")
    data["functions"] = data["functions"][:1]
    return verify_program(data)


def propose(core,lock_hash):
    source = validate(core)
    words = [z.BitVec("arg"+str(i),64) for i in range(len(source["functions"][0]["params"]))]
    _,calls = evaluate(source,words)
    require(calls>0,"no calls")
    work,steps = core,[]
    while True:
        data = validate(work)
        targets = {op["attrs"]["function"] for f in data["functions"]
                   for op in f["blocks"][0]["ops"] if op["op"]=="call"}
        if not targets:
            break
        leaves = [f["name"] for f in data["functions"] if f["name"] in targets and
                  all(op["op"]!="call" for op in f["blocks"][0]["ops"])]
        require(leaves and len(steps)<7,"leaf budget")
        step = propose_leaf_call_expansion(work,callees=leaves)
        steps.append(step)
        work = verify_program(step["candidate_core"])
    flat = projection(work)
    return dict(lock_sha256=lock_hash,core_sha256=core.sha256,steps=steps,
                local=render_assembly(simplify(core)),flat=render_assembly(flat),
                context=render_assembly(simplify(flat)))


def check(core,lock_hash,proposal):
    require(type(proposal) is dict and set(proposal)=={"lock_sha256","core_sha256","steps","local","flat","context"}
            and proposal["core_sha256"]==core.sha256 and proposal["lock_sha256"]==lock_hash,"source identity")
    original = validate(core)
    public = original["functions"][0]
    words = [z.BitVec("arg"+str(i),64) for i in range(len(public["params"]))]
    goal,calls = evaluate(original,words)
    require(calls>0,"no calls")
    work,proofs = core,[]
    steps = proposal["steps"]
    require(type(steps) is list and 1<=len(steps)<=7,"step count")
    for step in steps:
        receipt = verify_leaf_call_expansion(work,step)
        require(receipt["status"]=="verified","expansion witness")
        work = verify_program(step["candidate_core"])
        validate(work)
        proofs.append(dict(sha256=receipt["verification_sha256"],sites=step["sites"]))
    expected = projection(work)
    cores = {"original":core}
    checks = {}
    for key in ("local","flat","context"):
        raw = proposal[key]
        require(type(raw) is str and len(raw.encode())<=16384,"assembly bounds")
        candidate = assemble_program(raw)
        data = validate(candidate,single=key!="local")
        require(data["schema"]==original["schema"] and data["module"]==original["module"] and
                data["exports"]==original["exports"] and data["functions"][0]["params"]==public["params"],
                "public interface")
        if key=="local":
            # Only this deterministic pass is a fair no-inlining comparator.
            require(candidate.canonical_bytes==simplify(core).canonical_bytes,"single-function control")
        if key=="flat":
            require(candidate.canonical_bytes==expected.canonical_bytes,"projection")
        val,inner = evaluate(data,words)
        require(inner==(calls if key=="local" else 0),"internal calls")
        checks[key] = equivalent(words,goal,val)
        cores[key] = candidate
    return cores,words,goal,dict(symbol=public["name"],arity=len(words),calls=calls,
                                 steps=proofs,source_equivalence=checks)
