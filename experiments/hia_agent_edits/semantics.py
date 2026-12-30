# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A bounded proposal search. A proposal still requires independent live object checks."""
import z3 as z

from hepta.hia_agent_assembly import render_assembly
from policy import Proofs
from machine import decode
from source import Program, reference
from local import require, rewrite


def check_goal(goal):
    require(type(goal) is dict and goal.get("kind") in ("review", "preserve", "affine"), "unknown goal")
    require(set(goal) == ({"kind", "coefficients", "bias"} if goal["kind"] == "affine" else {"kind"}),
            "unexpected goal fields")


def scalar(verified):
    """Adapt admitted v1 or v2 text to the existing independent Core interpreter."""
    doc = verified.as_dict()
    require(doc["schema"] == "hepta.hia.program.v8" and len(doc["functions"]) == 1, "expected one v8 function")
    fn, = doc["functions"]
    require(len(fn["blocks"]) == 1 and not fn["effects"] and 1 <= len(fn["params"]) <= 8
            and fn["returns"] in (["u8"], ["u32"]), "expected a pure scalar export")
    block, = fn["blocks"]
    require(block["term"]["op"] == "ret" and len(block["ops"]) <= 48
            and all(op["op"] in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap", "const")
                    for op in block["ops"]), "outside scalar model")
    names = tuple(p["name"] for p in fn["params"])
    width = int(fn["returns"][0][1:])
    program = Program(render_assembly(verified), doc["module"], fn["name"], width,
                      names, (), block["term"]["values"][0])
    words = [z.BitVec("word" + str(i), 64) for i in range(len(names))]
    value, identity = reference(program, words)
    require(identity["core_sha256"] == verified.sha256, "changed canonical Core")
    return program, words, value


class Goal:
    def __init__(self, goal, verified):
        self.goal = goal
        self.proofs = Proofs(False)
        self.strict = goal["kind"] != "review"
        if not self.strict:
            return
        self.program, self.words, self.original = scalar(verified)
        self.width = width = self.program.width
        self.target = self.original
        if goal["kind"] == "affine":
            coefficients, bias = goal["coefficients"], goal["bias"]
            require(type(coefficients) is list and len(coefficients) == len(self.words)
                    and all(type(v) is int and 0 <= v < 1 << width for v in [bias, *coefficients]),
                    "one in-range coefficient per parameter and an in-range bias required")
            expression = z.BitVecVal(bias, width)
            for coefficient, word in zip(coefficients, self.words, strict=True):
                expression += coefficient * z.Extract(width - 1, 0, word)
            self.target = z.ZeroExt(64 - width, expression)

    def compare(self, left, right):
        return self.proofs.compare(left, right, self.words, self.width)

    def value(self, checked):
        program, _, value = scalar(checked)
        require(program.interface == self.program.interface, "unexpected ABI change")
        return value

    def evidence(self, verified, obj):
        if not self.strict:
            return dict(behavior="not_checked")
        value = self.value(verified)
        output, measurement = decode(obj, self.program.symbol, self.width, self.words)
        link = self.compare(value, output)
        require(link["different"] == "unsat", "decoded object disagrees with Core")
        return dict(behavior="scalar_return_only", bits=self.width, object_layout=measurement,
                    core_to_machine=link, core_to_goal=self.compare(value, self.target),
                    machine_to_goal=self.compare(output, self.target))

    def propose(self, base):
        """One selected scalar site. Bounded guesses, then all-input Core comparison."""
        if not self.strict or len(base["sites"]) != 1:
            return None
        site, = base["sites"]
        fields, op = site["fields"], site["operation"]
        candidates = []
        if op["op"] == "const" and "attrs" in fields and self.goal["kind"] == "affine":
            substitutions = [(v, z.BitVecVal(0, 64)) for v in self.words]
            current = z.simplify(z.substitute(self.original, *substitutions)).as_long()
            delta = self.goal["bias"] - current
            for sign in (1, -1):
                new = (op["attrs"]["value"] + sign * delta) % (1 << self.width)
                candidates.append(dict(attrs=dict(value=new)))
        if "op" in fields and op["op"] in ("int.add.wrap", "int.sub.wrap"):
            alternate = "int.sub.wrap" if op["op"] == "int.add.wrap" else "int.add.wrap"
            candidates.append(dict(op=alternate))
        if "args" in fields and len(op["args"]) == 2:
            candidates.append(dict(args=op["args"][::-1]))
        for changes in candidates:
            if all(op[k] == v for k, v in changes.items()):
                continue
            edits = [dict(site=0, changes=changes)]
            _, checked, _, _ = rewrite(base, edits)
            result = self.compare(self.value(checked), self.target)
            if result["different"] == "unsat":
                return dict(edits=edits, core_to_goal=result, machine_checked=False)
        return None
