# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Require two independent Core-to-A64 checks before any source-to-source selection."""
from hashlib import sha256
import json
from pathlib import Path
import resource
import sys


def verify(bundle):
    idx = bundle["target"]
    need(type(idx) is int and 0 <= idx < 5,"target")
    specs = [Graph(doc) for doc in bundle["cores"]]
    old,new = specs
    need(old.name == new.name and old.inputs == new.inputs and old.output == new.output,"interface")
    n = len(old.inputs)
    need(1 <= n <= 6 and old.inputs == ["u32"]*n and old.output == "u32","pure u32")
    args = [z.BitVec(f"x{i}",32) for i in range(n)]
    # No promise about the unused high half of an incoming argument register.
    full = [z.Concat(z.BitVec(f"hi{i}",32),v) for i,v in enumerate(args)]
    results = []
    reports = []
    for doc,graph,artifact in zip(bundle["cores"],specs,bundle["objects"],strict=True):
        need(len(doc["functions"]) == len(graph.funcs),"duplicate function")
        for f in doc["functions"]:
            need(len(f["blocks"]) == len(set(b["id"] for b in f["blocks"])),"duplicate block")
        semantics = graph.result(args)
        traces,machine = model(bytes.fromhex(artifact),idx,graph.name,full)
        covered = z.Or(*(condition for condition,_ in traces))
        wrong = z.Or(*(z.And(condition,val != semantics) for condition,val in traces))
        need(query(z.Or(z.Not(covered),wrong),args) is None,"object vs core")
        reports.append(dict(machine=machine,core_steps=graph.steps,
                            core_calls=graph.calls-1,core_branches=graph.branches))
        results.append(semantics)
    counter = query(results[0]!=results[1],args)
    result = dict(status="proved",arity=n,export=old.name,z3=z.get_version_string(),
                  baseline=reports[0],candidate=reports[1])
    if counter is not None:
        bindings = [(x,z.BitVecVal(v,32)) for x,v in zip(args,counter,strict=True)]
        values = [z.simplify(z.substitute(r,*bindings)).as_long() for r in results]
        need(values[0] != values[1],"counterexample")
        result.update(status="different",arguments=counter,expected=values[0],observed=values[1])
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
    from objects import require as need
    from machine import model
    from call_graph import Graph,query
    try:
        result = verify(json.loads(raw))
    except (KeyError,TypeError,ValueError,AssertionError,RecursionError,IndexError,ArithmeticError,z.Z3Exception):
        result = dict(status="unproved")
    result.update(request_id=sha256(raw).hexdigest())
    print(json.dumps(result,sort_keys=True))
