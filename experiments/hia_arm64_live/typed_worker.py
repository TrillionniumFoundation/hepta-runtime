# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check original calls, register plan, and both object texts on the same symbolic inputs."""
import json
from pathlib import Path
import resource
import sys


def run(request):
    graph = Graph(request["core"])
    n = len(graph.inputs)
    public, arity, ops = fixtures.parts(request["proposal"].encode())
    require(public == graph.name and n == arity and 1 <= n <= 6 and len(ops) <= 128, "entry")
    require(graph.inputs == ["u32"]*n and graph.output == "u32", "u32 interface")
    args = [z.BitVec(f"a{i}", 32) for i in range(n)]
    full = [z.Concat(z.BitVec(f"top{i}", 32), x) for i, x in enumerate(args)]
    original = bytes.fromhex(request["original"])
    proposed = bytes.fromhex(request["candidate"])
    expected = graph.result(args)
    paths, machine = model(original, public, full)
    covered = z.Or(*(c for c, _ in paths))
    different = z.Or(*(z.And(c, val != expected) for c, val in paths))
    require(query(z.Or(z.Not(covered), different), args) is None, "original vs core")
    plan = coff.specification(ops, args)
    native, _ = arm_read.decode(proposed, public, full)
    require(query(native != plan, args) is None, "candidate vs plan")
    actual = z.Extract(31, 0, native)
    mismatch = query(expected != actual, args)
    info = dict(status="proved", export=public, arity=n, z3=z.get_version_string(),
                request_id=digest(raw), original_machine=machine, calls=graph.calls-1,
                branches=graph.branches, steps=graph.steps)
    if mismatch is not None:
        bindings = [(arg, z.BitVecVal(x,32)) for arg, x in zip(args, mismatch, strict=True)]
        def evaluate(v):
            return z.simplify(z.substitute(v, *bindings)).as_long()
        info.update(status="different", arguments=mismatch, expected=evaluate(expected),
                    observed=evaluate(z.Extract(31, 0, plan)))
    return info


if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.dont_write_bytecode):
        raise SystemExit(2)
    for key, cap in ((resource.RLIMIT_AS, 768 << 20), (resource.RLIMIT_CPU, 13),
                     (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0),
                     (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_STACK, 8 << 20)):
        resource.setrlimit(key, (cap, cap))
    import z3 as z
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import arm_read
    import fixtures
    import coff
    from objects import require, digest
    from typed_model import model
    from call_graph import Graph, query
    raw = sys.stdin.buffer.read(2097153)
    require(0 < len(raw) <= 2097152, "length")
    try:
        answer = run(json.loads(raw))
    except (ValueError, TypeError, KeyError, IndexError, AssertionError,
            RecursionError, ArithmeticError, z.Z3Exception):
        answer = dict(status="unproved", request_id=digest(raw))
    print(json.dumps(answer, sort_keys=True, separators=(",", ":")))
