# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One bounded proof request. Receives only local assembler products from the parent."""
from hashlib import sha256
import json
from pathlib import Path
import resource
import sys


def digest(raw):
    return sha256(raw).hexdigest()


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def classify(paths, expected, args, label):
    paths = list(paths)
    need(0 < len(paths) <= 128, "return count")
    covered = z.Or(*(condition for condition,_ in paths))
    solver = z.Solver()
    solver.set(timeout=3000)
    solver.add(z.Not(covered))
    need(solver.check() == z.unsat, "incomplete coverage")
    solver.reset()
    solver.set(timeout=3000)
    solver.add(z.Or(*(z.And(cond, result != expected) for cond,result in paths)))
    verdict = solver.check()
    need(verdict != z.unknown, "solver inconclusive")
    if verdict == z.unsat:
        return None
    model = solver.model()

    def evaluate(word):
        return model.eval(word, model_completion=True).as_long()

    for cond,result in paths:
        if z.is_true(model.eval(z.And(cond, result != expected), model_completion=True)):
            return dict(comparison=label, u32_arguments=[evaluate(v) for v in args],
                        observed=evaluate(result), expected=evaluate(expected))
    raise ValueError("missing witness")


def solve(request):
    core = bytes.fromhex(request["core"])
    candidate = bytes.fromhex(request["object"])
    original = bytes.fromhex(request["baseline_text"])
    plan = request["plan"].encode("ascii")
    target = request["target"]
    need(target in proofbook.TARGETS, "target")
    program = json.loads(core)
    function, = program["functions"]
    name, n, ops = fixtures.parts(plan)
    need(1 <= n <= 6 and len(ops) <= 128 and program["exports"] == [name]
         and function["name"] == name and len(function["params"]) == n
         and len(function["blocks"]) <= 32, "interface")
    for block in function["blocks"]:
        for item in block["ops"]:
            out, = item["out"]
            need(out["type"] in ("u32","bool"), "unsupported type")
            if item["op"] == "const":
                x = item["attrs"]["value"]
                need(out["type"] == "u32" and type(x) is int and 0 <= x < 2**32, "constant")
    args = [z.BitVec("a"+str(i), 32) for i in range(n)]
    words = [z.Concat(z.BitVec("upper"+str(i),32), v) for i,v in enumerate(args)]
    spec = coff.specification(ops,args)
    result = z.Extract(31,0,spec)
    where = proofbook.TARGETS.index(target)
    if where == 2:
        sysv = bytes.fromhex(request["sysv"])
        framed = len(coff.contents(candidate)) == 3
        body = coff.inspect(candidate,name,framed)
        coff.prove(register_check,sysv,body,name,n,framed,ops)
    else:
        decoder = [register_check,arm_read][where]
        value, _ = decoder.decode(candidate,name,words)
        body = decoder.inspect(candidate,name)
        need(classify([(z.BoolVal(True),value)],spec,args,"register") is None, "object")
    answer = dict(request_id=digest(raw), z3=z.get_version_string(), code_sha256=digest(body))
    witness = classify(proofbook.returns(function,args),result,args,"core_vs_proposal")
    if witness is not None:
        return dict(answer,status="different",witness=witness)
    paths = (arm_model.model(original,args) if where==1 else
             x86_model.machine(original,args,where==2))
    witness = classify(paths,result,args,"baseline_vs_proposal")
    if witness is not None:
        return dict(answer,status="different",witness=witness)
    return dict(answer,status="proved")


if __name__ == "__main__":
    need(sys.flags.isolated and sys.flags.dont_write_bytecode, "isolated worker")
    for key, value in ((resource.RLIMIT_AS,768 << 20), (resource.RLIMIT_CPU,12),
                       (resource.RLIMIT_CORE,0), (resource.RLIMIT_FSIZE,0),
                       (resource.RLIMIT_NOFILE,64), (resource.RLIMIT_STACK,8 << 20)):
        resource.setrlimit(key,(value,value))
    raw = sys.stdin.buffer.read(2**21+1)
    need(0 < len(raw) <= 2**21, "payload too large")
    import z3 as z
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import arm_model
    import arm_read
    import coff
    import fixtures
    import proofbook
    import register_check
    import x86_model
    try:
        answer = solve(json.loads(raw))
    except (ValueError, TypeError, KeyError, IndexError, AssertionError,
            RecursionError, ArithmeticError, z.Z3Exception):
        answer = dict(status="unproved",request_id=digest(raw))
    print(json.dumps(answer,sort_keys=True,separators=(",",":")))
