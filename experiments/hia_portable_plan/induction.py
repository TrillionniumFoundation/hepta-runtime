# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite induction check for the pinned cover Core, independent of slot claims."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy


PLANNER = "f531d71507a7f1941ed29c3d672a530de975b0a4d5bfd7bb0e24ed9c5e56f073"
CORE = "8e87a8004581114b240ddbddba516a04767a07f5a3585c0630805981c34fc99b"
MASKS = tuple("m" + str(i) for i in range(8))
STATE = MASKS + ("candidate", "prior", "width")


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def symbolic(fn, label, values):
    """Expand one straight-line SSA block to expressions and outgoing edges."""
    block, = [b for b in fn["blocks"] if b["id"] == label]
    env = {p["name"]: v for p, v in zip(block["params"], values, strict=True)}

    def arguments(names):
        return tuple(env[k] for k in names)

    def edge(item):
        return item["target"], arguments(item["args"])

    safe = {"const", "bit.and", "bool.and", "compare.ne", "compare.lt", "compare.eq",
            "select", "int.add.wrap"}
    loads = []
    calls = []
    for instruction in block["ops"]:
        out, = instruction["out"]
        op, attrs = instruction["op"], instruction["attrs"]
        args = arguments(instruction["args"])
        if op == "buffer.load":
            need(fn["name"] == "f0" and label == "readMasks", "load control")
            loads.append(args)
        elif op == "buffer.len":
            need(fn["name"] == "f0" and label == "start", "length control")
        elif op == "call":
            calls.append(attrs["function"])
        else:
            need(op in safe or op == "int.cast", "pure instruction")
        if op == "const":
            value = attrs["value"]
            need(type(value) is int, "integer constant")
        elif op == "call":
            value = ("call", attrs["function"], *args)
        elif op == "int.cast":
            need(attrs == {"mode": "wrap"} and out["type"] == "u32", "widening cast")
            value = ("u32", *args)
        else:
            need(not attrs, "unexpected operation attributes")
            if op == "int.add.wrap":
                need(out["type"] == "u8", "candidate width")
            value = (op, *args)
        env[out["name"]] = value
    frame = fn["name"] == "f0" and label == "readMasks"
    cost = fn["name"] == "cover" and label == "cost"
    need(loads == ([("in", i) for i in range(8)] if frame else []), "all buffer reads")
    need(calls == (["cover"] if frame else ["size"] if cost else []), "call graph")
    term = block["term"]
    if term["op"] == "ret":
        answer, = arguments(term["values"])
        return "ret", answer
    if term["op"] == "jump":
        return "jump", edge(term)
    need(term["op"] == "branch", "control flow")
    return "branch", env[term["cond"]], edge(term["then"]), edge(term["else"])


def conjunction(term):
    if isinstance(term, tuple) and term[0] == "bool.and":
        _, left, right = term
        return conjunction(left) + conjunction(right)
    return [term]


def shape(program):
    functions = {f["name"]: f for f in program.as_dict()["functions"]}
    need(all(f["entry"] == "start" for f in functions.values()), "entry labels")
    need(functions["size"]["effects"] == [], "size effects")
    cover = functions["cover"]
    need([p["type"] for p in cover["params"]] == ["u8"]*8 and
         cover["returns"] == ["u8"] and cover["effects"] == [], "scalar boundary")
    # All buffer loads are below length 8, in order, on the exact-length path.
    frame = functions["f0"]
    need(symbolic(frame, "start", ("in", "out", "work")) ==
         ("branch", ("compare.eq", ("buffer.len", "in"), 8),
          ("readMasks", ("in",)), ("refuse", ())), "frame predicate")
    need(symbolic(frame, "refuse", ()) == ("ret", 0), "frame refusal")
    loads = tuple(("buffer.load", "in", i) for i in range(8))
    need(symbolic(frame, "readMasks", ("in",)) == ("ret", ("u32", ("call", "cover", *loads))),
         "frame projection")
    need(symbolic(cover, "start", MASKS) == ("jump", ("test", MASKS + (1, 0, 9))), "initial state")
    kind, condition, yes, no = symbolic(cover, "test", STATE)
    need(kind == "branch" and yes == ("cost", STATE) and no == ("step", STATE), "test branch")
    terms = conjunction(condition)
    need(terms == [("compare.ne", ("bit.and", m, "candidate"), 0) for m in MASKS],
         "eight independent conjuncts")
    jump, (target, accepted) = symbolic(cover, "cost", STATE)
    need(jump == "jump" and target == "step" and accepted[:9] == STATE[:9], "cost edge")
    branch, last, exit_edge, again = symbolic(cover, "step", STATE)
    need(branch == "branch" and exit_edge == ("done", ("prior",)) and
         again[0] == "test" and again[1][:8] == MASKS, "step edges")
    need(symbolic(cover, "done", ("answer",)) == ("ret", "answer"), "return")
    return terms[0], accepted[9:], last, again[1][8:]


def evaluate(expr, values, counts):
    if isinstance(expr, str):
        return values[expr]
    if type(expr) is int:
        return expr
    op, *args = expr
    if op == "call":
        name, arg = args
        need(name == "size", "unexpected callee")
        return counts[evaluate(arg, values, counts)]
    args = [evaluate(arg, values, counts) for arg in args]
    if op == "select":
        return args[1] if args[0] else args[2]
    a, b = args
    if op == "compare.eq":
        return a == b
    if op == "compare.ne":
        return a != b
    if op == "compare.lt":
        return a < b
    if op == "bit.and":
        return a & b
    if op == "int.add.wrap":
        return (a+b) & 255
    raise AssertionError(op)


def check(planner):
    need(planner.core.sha256 == CORE, "Core pin")
    term, update, last, back = shape(planner.core)
    counts = [planner.run(planner.core, "size", [i])["result"] for i in range(256)]
    positions = [{i for i, digit in enumerate(f"{value:08b}") if digit == "1"}
                 for value in range(256)]
    need(counts == list(map(len, positions)), "width computation")
    trace = bytearray(counts)
    # The eight conjuncts have identical structure up to the slot variable.
    # Check their common predicate on its complete two-byte domain, except
    # candidate zero which is never tested. No cross-slot assumption is needed.
    for candidate in range(1, 256):
        for slot in range(256):
            result = evaluate(term, {"m0": slot, "candidate": candidate}, counts)
            need(result is bool(positions[candidate] & positions[slot]), "intersection")
            trace.append(result)

    def width(value):
        return len(positions[value]) if value else 9

    # Invariant at the head of iteration c: prior is the minimum by
    # (width, mask) among accepted nonzero masks below c, or 0 if empty.
    # Every such prior and both outcomes are checked, including combinations
    # that particular masks could never induce.
    transitions = 0
    for candidate in range(1, 256):
        for prior in range(candidate):
            state = dict(candidate=candidate, prior=prior, width=width(prior))
            for accept in (0, 1):
                expected = min([prior, candidate] if accept else [prior], key=lambda k: (width(k), k))
                chosen, bound = ((evaluate(x, state, counts) for x in update)
                                 if accept else (prior, width(prior)))
                need((chosen, bound) == (expected, width(expected)), "minimum and tie break")
                step = dict(candidate=candidate, prior=chosen, width=bound)
                done = evaluate(last, step, counts)
                need(done is (candidate == 255), "termination")
                if not done:
                    need(tuple(evaluate(x, step, counts) for x in back) ==
                         (candidate+1, chosen, bound), "next state")
                trace.extend((candidate, prior, accept, chosen))
                transitions += 1
    need(transitions == 65280, "transition count")
    need(sha256(trace).hexdigest() ==
         "134c7f10d91a861b260451e59eb8d82c34219dc36a74d852c02f6885b02c7721", "independent trace")
    return dict(schema="hepta.runtime.offline-cover-induction.v1", core_sha256=CORE,
                kernel_entry="cover", frame_entry="f0", input_domain="eight arbitrary u8 masks",
                slot_conjuncts=8, predicate_pairs=255*256, size_inputs=len(counts),
                candidates=255, state_transitions=transitions, trace_sha256=sha256(trace).hexdigest(),
                trace_bytes=len(trace), invariant="minimum (bit count, unsigned mask) or zero",
                native_code_checked=False, host_policy_checked=False, device_evidence_checked=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    args = parser.parse_args()
    file = Path(__file__).resolve().with_name("plan.py")
    need(not file.is_symlink() and sha256(file.read_bytes()).hexdigest() == PLANNER, "planner pin")
    api = runpy.run_path(str(file))
    planner = api["Planner"](args.hepta.resolve(strict=True))
    return check(planner)


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
