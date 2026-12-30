# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check baseline object versus Core, then proposed register machine return versus Core."""
from hashlib import sha256
import json
from pathlib import Path
import resource
import sys


def verify(bundle):
    idx = bundle["target"]
    need(type(idx) is int and 0 <= idx < 5,"target")
    doc = bundle["core"]
    graph = Graph(doc)
    name,n,off,body,ops = leaf.inspect(bytes.fromhex(bundle["candidate"]),idx,bundle["plan"])
    need(name==graph.name and graph.inputs==["u32"]*n and graph.output=="u32","interface")
    need(len(doc["functions"])==len(graph.funcs),"duplicate function")
    for f in doc["functions"]:
        need(len(f["blocks"])==len(set(b["id"] for b in f["blocks"])),"duplicate block")
    args = [z.BitVec(f"x{i}",32) for i in range(n)]
    full = [z.Concat(z.BitVec(f"hi{i}",32),v) for i,v in enumerate(args)]
    original = graph.result(args)
    traces,machine = model(bytes.fromhex(bundle["original"]),idx,name,full)
    covered = z.Or(*(condition for condition,_ in traces))
    wrong = z.Or(*(z.And(condition,val!=original) for condition,val in traces))
    need(query(z.Or(z.Not(covered),wrong),args) is None,"object vs core")
    proposed = values.result(ops,args,z)
    counter = query(original!=proposed,args)
    result = dict(status="proved",arity=n,export=name,z3=z.get_version_string(),
                  baseline=dict(machine=machine,core_steps=graph.steps,core_calls=graph.calls-1,
                                core_branches=graph.branches),
                  candidate=dict(machine=dict(peak_stack=0,steps=len(body)//4,calls=0,paths=1),
                                 plan_ops=len(ops)))
    if counter is not None:
        bindings = [(x,z.BitVecVal(v,32)) for x,v in zip(args,counter,strict=True)]
        expected,observed = [z.simplify(z.substitute(r,*bindings)).as_long() for r in (original,proposed)]
        need(expected!=observed and values.result(ops,counter)==observed,"counterexample")
        result.update(status="different",arguments=counter,expected=expected,observed=observed)
    return result


if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.dont_write_bytecode):
        raise SystemExit(2)
    for key,limit in [(resource.RLIMIT_AS,768<<20),(resource.RLIMIT_CPU,16),
                      (resource.RLIMIT_CORE,0),(resource.RLIMIT_FSIZE,0),
                      (resource.RLIMIT_NOFILE,64),(resource.RLIMIT_STACK,8<<20)]:
        resource.setrlimit(key,(limit,limit))
    raw = sys.stdin.buffer.read(2**21+1)
    if not 0 < len(raw) <= 2**21:
        raise SystemExit(2)
    import z3 as z
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import leaf,values
    from objects import require as need
    from machine import model
    from call_graph import Graph,query
    try:
        result = verify(json.loads(raw))
    except (KeyError,TypeError,ValueError,AssertionError,RecursionError,IndexError,ArithmeticError,z.Z3Exception):
        result = dict(status="unproved")
    result.update(request_id=sha256(raw).hexdigest())
    print(json.dumps(result,sort_keys=True))
