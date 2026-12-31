# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reify five fixed Core functions and their actual words into Lean goals."""
import hashlib
import json
import sys
from pathlib import Path


PROOF = {"mix": "mix", "loop": "exchange", "logic": "logic",
         "late": "saturate", "edit": "edit"}


def need(cond, message):
    if not cond:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def item(op, env):
    a = [env[name] for name in op["args"]]
    kind = op["op"]
    if kind == "const":
        value = op["attrs"]["value"]
        need(type(value) is int and 0 <= value < 2**32, "constant")
        return str(value)
    need(not op["attrs"], "attributes")
    if kind == "select":
        test, yes, no = a
        return f"if {test} then {yes} else {no}"
    if kind == "bit.not" or kind == "bool.not":
        x, = a
        return ("~~~" if kind == "bit.not" else "!") + x
    x, y = a
    if kind in ("compare.lt", "compare.le", "compare.gt", "compare.ge"):
        if kind in ("compare.gt", "compare.le"):
            x, y = y, x
        inv = "!" if kind in ("compare.le", "compare.ge") else ""
        return f"{inv}({x}.ult {y})"
    op2 = {"int.add.wrap": "+", "int.mul.wrap": "*", "int.sub.wrap": "-",
           "bit.and": "&&&", "bit.or": "|||", "bit.xor": "^^^",
           "bool.and": "&&", "bool.or": "||",
           "compare.eq": "==", "compare.ne": "!="}
    return f"{x} {op2[kind]} {y}"


def reify(case):
    key, p, n = case["key"], case["program"], case["arity"]
    need(p["returns"] == ["u32"] and not p["effects"], "pure return")
    need([a["type"] for a in p["params"]] == ["u32"] * n, "input")
    blocks = {b["id"]: b for b in p["blocks"]}
    visited = set()
    count = 0

    def block(label, args, path, tab):
        nonlocal count
        if label in path:
            need(key == "loop" and label == "step" and path[-1] == "step", "cycle")
            x, y, k = args
            # The only recursive edge is justified by swapEquation in Returns.
            return [tab + f"swap {k}.toNat {x} {y}"]
        visited.add(label)
        b = blocks[label]
        env = {v["name"]: x for v, x in zip(b["params"], args, strict=True)}
        rows = []
        for op in b["ops"]:
            out, = op["out"]
            result, ty = "r" + str(count), {"u32": "W", "bool": "Bool"}[out["type"]]
            count += 1
            rows.append(tab + f"let {result} : {ty} := " + item(op, env))
            env[out["name"]] = result

        def edge(e, pad):
            # Read the whole old environment before assigning any parameter.
            values = [env[x] for x in e["args"]]
            return block(e["target"], values, path + [label], tab + pad)

        t = b["term"]
        if t["op"] == "ret":
            name, = t["values"]
            return rows + [tab + env[name]]
        if t["op"] == "jump":
            return rows + edge(t, "")
        need(t["op"] == "branch", "terminator")
        return (rows + [tab + f"if {env[t['cond']]} then"] + edge(t["then"], "  ")
                + [tab + "else"] + edge(t["else"], "  "))

    out = [f"def core_{key} (s : State) : W :="]
    out += [f"  let arg{i} := reg s {i}" for i in range(n)]
    out += block(p["entry"], [f"arg{i}" for i in range(n)], [], "  ")
    need(visited == set(blocks), "unvisited block")
    words = [int(x, 16) for x in case["words"]]
    body = b"".join(w.to_bytes(4, "little") for w in words)
    objects = case["objects"]
    need(len(objects) == 5 and all(o["text"] == digest(body) for o in objects), "text")
    literal = ", ".join(f"0x{x:08x}" for x in words)
    out += ["", f"theorem bound_{key} : realizes {n} [{literal}] core_{key} := by"]
    if key == "loop":
        out += ["  have entry : core_loop = loopSource := by",
                "    funext s",
                "    exact (swapEquation (reg s 2 &&& 31) (reg s 0) (reg s 1)).symm",
                "  rw [entry]"]
    out += ["  exact " + PROOF[key], f"#print axioms bound_{key}"]
    return "\n".join(out)


def join(frame, proof, binding):
    need(digest(frame) == "6bd8af59d599c2c480c9d8f12f9d6335be817541ae6a8417f6f3d99619e419e2",
         "Frame.lean")
    need(digest(proof) == "dbcee3926a9a88184afd3665da20820c3294955a324df98f4df4ec1db53576f1",
         "Returns.lean")
    need(digest(binding) == "3720648274fd8e121a46165c3dd6ba520fb97b08c1847b1570e37e3abdecbaf2",
         "bindings.json")
    cases = json.loads(binding)["cases"]
    need([c["key"] for c in cases] == list(PROOF), "case set")
    raw = proof.decode().replace("import Frame\n", "", 1)
    return ("\n\n".join([frame.decode(), raw, "namespace RegFrame.Value",
                         "set_option maxHeartbeats 2500000",
                         *map(reify, cases), "end RegFrame.Value"]) + "\n").encode()


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    dest, = sys.argv[1:]
    code = join(*[(here / name).read_bytes()
                  for name in ("Frame.lean", "Returns.lean", "bindings.json")])
    with Path(dest).open("xb") as out:
        out.write(code)
    print("HIA-FLAG-RETURNS", len(code), digest(code))
