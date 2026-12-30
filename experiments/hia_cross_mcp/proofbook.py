# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline proof replay for a fixed corpus. Never executes an assembled object."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import z3 as z

HERE = Path(__file__).resolve().parent
CROSS = "0509d9849004970579408c8db52c07ac2cabf01924055b1827ee94ee96213d60"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc")


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(raw):
    return sha256(raw).hexdigest()


def op_value(op, args, attrs):
    if op == "const":
        return z.BitVecVal(attrs["value"], 32)
    if op == "select":
        return z.If(*args)
    if op == "bool.not":
        return z.Not(args[0])
    if op in ("bool.and", "bool.or"):
        return (z.And if op == "bool.and" else z.Or)(*args)
    if op == "bit.not":
        return ~args[0]
    a, b = args
    binary = {"int.add.wrap": a+b, "int.sub.wrap": a-b, "int.mul.wrap": a*b,
              "bit.and": a & b, "bit.or": a | b, "bit.xor": a ^ b,
              "compare.eq": a == b, "compare.ne": a != b, "compare.lt": z.ULT(a, b),
              "compare.le": z.ULE(a, b), "compare.gt": z.UGT(a, b), "compare.ge": z.UGE(a, b)}
    return binary[op]


def returns(fn, low):
    need(fn["effects"] == [] and fn["returns"] == ["u32"] and
         [p["type"] for p in fn["params"]] == ["u32"]*len(low), "interface")
    blocks = {b["id"]: b for b in fn["blocks"]}
    from arm_model import stop
    pending = [(fn["entry"], low, z.BoolVal(True), {})]
    while pending:
        label, values, path, seen = pending.pop()
        if stop(seen, label, path):
            continue
        seen = dict(seen)
        seen[label] = seen.get(label, 0) + 1
        block = blocks[label]
        bound = {p["name"]: v for p, v in zip(block["params"], values, strict=True)}
        for step in block["ops"]:
            out, = step["out"]
            bound[out["name"]] = op_value(step["op"], [bound[a] for a in step["args"]], step["attrs"])
        end = block["term"]
        if end["op"] == "ret":
            yield path, bound[end["values"][0]]
            continue
        if end["op"] == "jump":
            pending.append((end["target"], [bound[a] for a in end["args"]], path, seen))
            continue
        need(end["op"] == "branch", "expected branch")
        condition = bound[end["cond"]]
        for side, gate in (("then", condition), ("else", z.Not(condition))):
            edge = end[side]
            pending.append((edge["target"], [bound[a] for a in edge["args"]],
                            z.And(path, gate), seen))


def verdict(paths, expected):
    paths = list(paths)
    need(paths, "no results")
    solver = z.Solver()
    solver.set(timeout=5000)
    bad = [z.Not(z.Or(*[pc for pc, _ in paths]))]
    bad.extend(z.And(pc, value != expected) for pc, value in paths)
    solver.add(z.Or(*bad))
    return str(solver.check())


def run(root, image):
    exp = root / "experiments"
    sys.path[:0] = [str(HERE), str(root)] + [str(exp / ("hia_"+d)) for d in (
        "win64_source", "win64_coff", "portable_flow", "register_x64", "register_arm64")]
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from proposals import proposals
    import coff
    import x86_model as proof
    import fixtures
    import register_check
    import arm_read
    import arm_model

    def invoke(mode, target, data):
        req = (mode+" "+target+"\n").encode()+data
        p = subprocess.run([image], input=req, capture_output=True, env={"PATH": "", "LC_ALL": "C"},
                           timeout=20)
        need(not p.returncode and p.stdout and not p.stderr, (mode, target, data[:54]))
        return p.stdout

    need(digest(image.read_bytes()) == CROSS, "different HIA image")
    win_docs = json.loads((exp / "hia_win64_source/results.json").read_bytes())
    reference = {r["name"]: r for r in win_docs["items"] if r["arity"] > 0}
    need(len(reference) == 33, "ref data")
    book, controls = [], 0
    for raw, plan, source in proposals(exp / "hia_register_x64"):
        if plan is None:
            continue
        name, arity, ops = fixtures.parts(plan)
        ref = reference.pop(name)
        prog = assemble_program(raw)
        core = prog.as_dict()
        fn, = core["functions"]
        v1 = render_assembly(core).encode()
        need(core["exports"] == [name] and fn["name"] == name and digest(v1) == ref["v1_sha256"]
             and digest(raw) == ref["v2_sha256"] and digest(plan) == ref.get("plan_sha256", digest(plan)), "source binding")
        args = [z.BitVec(f"a{i}", 32) for i in range(arity)]
        words = [z.Concat(z.BitVec(f"h{i}", 32), v) for i, v in enumerate(args)]
        if name == "flow_difference":
            # The first proposal was incorrect. Require an actual witness before checking the fix.
            from fixtures import program
            bad = program(4, "flow_difference",
                         ["mov r5 r1", "xor r5 r2", "mov r0 r1", "add r0 r4",
                          "sub r4 r2", "cmp r5 r3", "cgt r0 r4"])
            alternate = z.Extract(31, 0, coff.specification(fixtures.parts(bad)[2], args))
            need(verdict(returns(fn, args), alternate) == "sat", "reject wrong first proposal")
        spec = coff.specification(ops, args)
        low = z.Extract(31, 0, spec)
        need(verdict(returns(fn, args), low) == "unsat", "Core vs plan")
        need(verdict(returns(fn, args), low+1) == "sat", "control")
        controls += 1
        targets = {}
        for index, target in enumerate(TARGETS):
            base = invoke("flow", target, raw)
            need(base == invoke("flow", target, v1) and digest(base) == ref["targets"][target], "flow")
            candidate = invoke("reg", target, plan)
            item = {"flow": digest(base), "reg": digest(candidate)}
            if index < 2:
                section = struct.unpack_from("<Q", base, 40)[0]+64
                offset, size = struct.unpack_from("<QQ", base, section+24)
                original = base[offset:offset+size]
                decoder = arm_read if index else register_check
                value, meta = decoder.decode(candidate, name, words)
                need(verdict([(z.BoolVal(True), value)], spec) == "unsat", "register return")
                body = decoder.inspect(candidate, name)
                header = f"HIAREG01 {arity} {name}\n".encode()
                record = invoke("check", target, header+candidate)
                need(record[64:] == candidate and struct.unpack_from("<8s4Q", record) ==
                     (b"HIAOKR01", arity, len(name), len(candidate), len(body)), "checker")
                item["receipt"] = digest(record)
                paths = arm_model.model(original, args) if index else proof.machine(original, args, False)
            else:
                original = coff.contents(base)[".text"][0]
                frame = len(coff.contents(candidate)) == 3
                body = coff.inspect(candidate, name, frame)
                if "plan_coff_sha256" in ref:
                    need(digest(candidate) == ref["plan_coff_sha256"], "Win64 register binding")
                coff.prove(register_check, sysv, body, name, arity, frame, ops)
                paths = proof.machine(original, args, True)
            if index == 0:
                sysv = candidate
            need(verdict(paths, low) == "unsat", "flow result")
            need(verdict(paths, low+1) == "sat", "return control")
            controls += 1
            item.update(flow_text=len(original), reg_text=len(body))
            targets[target] = item
        book.append(dict(name=name, arity=arity, origin=source, v1=digest(v1), v2=digest(raw),
                         core=digest(prog.canonical_bytes), plan=plan.decode(), targets=targets))
    need(not reference and controls == 132, "full corpus")
    return dict(assembler=CROSS, scope="u32 return, fixed source and plan only",
                different_result_controls=controls, refused_first_proposal="flow_difference", cases=book)


if __name__ == "__main__":
    print(json.dumps(run(*(Path(p).resolve(strict=True) for p in sys.argv[1:])), indent=2, sort_keys=True))
