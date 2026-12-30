# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Translation validation for five fixed, pure HIA flow fixtures."""
import hashlib
import json
import sys
from pathlib import Path

import z3 as z


def need(condition, what):
    if not condition:
        raise ValueError(what)


def evaluate(op, env):
    args = [env[name] for name in op["args"]]
    if op["op"] == "const":
        v = op["attrs"]["value"]
        return z.BoolVal(v) if type(v) is bool else z.BitVecVal(v, 32)
    operations = {
        "int.mul.wrap": lambda a, b: a * b,
        "int.add.wrap": lambda a, b: a + b,
        "int.sub.wrap": lambda a, b: a - b,
        "bit.and": lambda a, b: a & b,
        "bit.or": lambda a, b: a | b,
        "bit.xor": lambda a, b: a ^ b,
        "bit.not": lambda a: ~a,
        "bool.and": z.And, "bool.or": z.Or, "bool.not": z.Not,
        "compare.eq": lambda a, b: a == b,
        "compare.ne": lambda a, b: a != b,
        "compare.lt": z.ULT, "compare.le": z.ULE,
        "compare.gt": z.UGT, "compare.ge": z.UGE,
        "select": z.If,
    }
    return operations[op["op"]](*args)


def check(query, answer, reason):
    solver = z.SolverFor("QF_BV")
    solver.set(timeout=30000)
    solver.add(query)
    status = solver.check()
    need(status == answer, (reason, str(status), solver.reason_unknown()))
    if status == z.sat:
        return solver.model()


def returns(function, inputs, limit=34):
    blocks = {b["id"]: b for b in function["blocks"]}
    work = [(function["entry"], inputs, z.BoolVal(True), 0)]
    results, overrun = [], []
    steps = 0
    while work:
        label, args, guard, depth = work.pop()
        steps += 1
        need(steps <= 128, "path budget")
        if depth >= limit:
            overrun.append(guard)
            continue
        block = blocks[label]
        env = {p["name"]: value for p, value in zip(block["params"], args, strict=True)}
        for op in block["ops"]:
            out, = op["out"]
            need(out["name"] not in env, "SSA")
            env[out["name"]] = evaluate(op, env)
        term = block["term"]

        def follow(edge, condition):
            # Parallel argument transfer, including swaps and back edges.
            actuals = [env[k] for k in edge["args"]]
            work.append((edge["target"], actuals, condition, depth + 1))

        if term["op"] == "ret":
            name, = term["values"]
            results.append((guard, env[name]))
        elif term["op"] == "jump":
            follow(term, guard)
        else:
            need(term["op"] == "branch", "terminator")
            condition = env[term["cond"]]
            follow(term["then"], z.And(guard, condition))
            follow(term["else"], z.And(guard, z.Not(condition)))
    need(results, "empty")
    return results, z.Or(*overrun)


def machine(words, inputs):
    # Decode read-back little-endian words independently of the plan parser.
    need(words[-1] == 0xd65f03c0, "ret x30")
    reg = dict(enumerate(inputs))
    flags = {}
    for w in words[:-1]:
        d, n, m, k = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 10 & 31
        if w & 0xffe0fc1f == 0x6b00001f:  # CMP Wn, Wm
            x, y = reg[n], reg[m]
            flags = {0: x == y, 1: x != y, 2: z.UGE(x, y), 3: z.ULT(x, y),
                     8: z.UGT(x, y), 9: z.ULE(x, y)}
            continue
        if w & 0xfffffc1f == 0x7200001f:  # TST Wn, #1
            t = reg[n] & 1
            flags = {0: t == 0, 1: t != 0}
            continue
        need(d < 10, "destination")
        if w & 0xffffffe0 == 0x12800000:
            reg[d] = z.BitVecVal(-1, 32)
            continue
        x, y = reg[n], reg[m]
        if w & 0xffe00c00 == 0x1a800000:
            value = z.If(flags[w >> 12 & 15], x, y)
        elif w & 0xffe08000 == 0x0b000000:
            value = x + (y << k)
        elif w & 0xffe08000 == 0x4b000000:
            value = x - (y << k)
        elif w & 0xffe0fc00 == 0x1b007c00:
            value = x * y
        elif w & 0xffe0fc00 == 0x4a000000:
            value = x ^ y
        elif w & 0xffe0fc00 == 0x2a000000:
            value = x | y
        elif w & 0xffe0fc00 == 0x0a200000:
            value = x & ~y
        else:
            raise ValueError(hex(w))
        reg[d] = value
    return reg[0]


def prove(case):
    key = case["key"]
    words = [int(w, 16) for w in case["words"]]
    inputs = [z.BitVec(p["name"], 32) for p in case["program"]["params"]]
    need(len(inputs) == case["arity"], "arity")
    exits, unfinished = returns(case["program"], inputs)
    check(unfinished, z.unsat, "no unfinished paths")
    check(z.Not(z.Or(*[g for g, _ in exits])), z.unsat, "total")
    if key == "loop":
        # One fewer block must leave at least one satisfiable path unfinished.
        _, short = returns(case["program"], inputs, limit=33)
        check(short, z.sat, "truncation control")

    def unequal(candidate):
        actual = machine(candidate, inputs)
        return z.Or(*[z.And(g, actual != expected) for g, expected in exits])

    check(unequal(words), z.unsat, "return equality " + key)
    mutant = words.copy()
    # Invert the final CSEL predicate or replace the last ADD by SUB.
    mutant[-2] ^= 0x40000000 if key == "edit" else 0x1000
    model = check(unequal(mutant), z.sat, "mutated " + key)
    witness = [model.eval(x, model_completion=True).as_long() for x in inputs]
    check(z.And(unequal(mutant), *[x == v for x, v in zip(inputs, witness)]),
          z.sat, "witness replay")
    print("HIA-FLOW", key, "unsat mismatch, total, bound; mutant", witness)
    return (f"theorem fixture_{key} : RegFrame.contract {len(inputs)} "
            f"[{','.join(case['words'])}] := RegFrame.sound (by decide +kernel)\n"
            f"#print axioms fixture_{key}\n")


def main():
    frame, dest = map(Path, sys.argv[1:])
    code = frame.read_bytes()
    need(hashlib.sha256(code).hexdigest() ==
         "091a697ef29e3a69668df017f1da351f3c337238d204b799ef85b94f97dfb518", "frame")
    raw = Path(__file__).with_name("bindings.json").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "5784d282b7b91eb47bfa97a5d06a5a2d301f231bb3fd2e633c5710ef7dc22b76", "binding")
    cases = json.loads(raw)["cases"]
    proofs = [prove(case) for case in cases]
    with dest.open("xb") as file:
        file.write(code + b"\nset_option maxHeartbeats 3000000\n" + "".join(proofs).encode())


if __name__ == "__main__":
    main()
