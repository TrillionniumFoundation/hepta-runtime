# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A return-value model for total u32/boolean acyclic Core. No traps or side effects."""
import operator
import z3 as z
from machine import require
from hepta.hia_agent_assembly import assemble_program_with_map


OPS = {
    "int.add.wrap":operator.add, "int.sub.wrap":operator.sub, "int.mul.wrap":operator.mul,
    "bit.and":operator.and_, "bit.or":operator.or_, "bit.xor":operator.xor, "bit.not":operator.invert,
    "compare.lt":z.ULT, "compare.le":z.ULE, "compare.gt":z.UGT, "compare.ge":z.UGE,
    "compare.eq":operator.eq, "compare.ne":operator.ne,
    "bool.not":z.Not, "bool.and":z.And, "bool.or":z.Or, "select":z.If,
}


class Flow:
    def __init__(self, source):
        require(type(source) is str and 1 <= len(source.encode()) <= 16384, "source size")
        self.verified = assemble_program_with_map(source)[0]
        doc = self.verified.as_dict()
        require(doc["schema"] in ("hepta.hia.program.v8", "hepta.hia.program.v9")
                and len(doc["functions"]) == 1, "one v8 or v9 function")
        fn, = doc["functions"]
        self.source, self.fn, self.doc = source, fn, doc
        self.symbol = fn["name"]
        self.arity = len(fn["params"])
        require(doc.get("exports") == [self.symbol] and 1 <= self.arity <= 8
                and all(p["type"] == "u32" for p in fn["params"])
                and fn["returns"] == ["u32"] and not fn["effects"], "pure u32 export")
        self.interface = (self.symbol, self.arity)
        self.blocks = {b["id"]:b for b in fn["blocks"]}
        require(len(self.blocks) <= 16 and sum(len(b["ops"]) for b in self.blocks.values()) <= 64,
                "block or operation budget")
        for b in self.blocks.values():
            require(b["term"]["op"] in ("ret", "jump", "branch"), "control outside subset")
            for op in b["ops"]:
                require(op["op"] in OPS or op["op"] == "const" and op["out"][0]["type"] == "u32",
                        "not a total scalar operation")

    def evaluate(self, words):
        visited = set()
        budget = 256
        def walk(label, values, seen):
            nonlocal budget
            budget -= 1
            require(label not in seen and budget >= 0, "cycle or Core path budget")
            visited.add(label)
            block = self.blocks[label]
            scope = {p["name"]:v for p,v in zip(block["params"], values, strict=True)}
            for op in block["ops"]:
                ty, = op["out"]
                value = (z.BitVecVal(op["attrs"]["value"], 32) if op["op"] == "const" else
                         OPS[op["op"]](*(scope[name] for name in op["args"])))
                scope[ty["name"]] = value
            def edge(t):
                return walk(t["target"], [scope[i] for i in t["args"]], seen | {label})
            term = block["term"]
            if term["op"] == "ret":
                return scope[term["values"][0]]
            if term["op"] == "jump":
                return edge(term)
            return z.If(scope[term["cond"]], edge(term["then"]), edge(term["else"]))

        val = walk(self.fn["entry"], [z.Extract(31,0,w) for w in words], set())
        require(visited == set(self.blocks), "dead block outside model")
        return z.ZeroExt(32, val)


def flatten(flow):
    """Generate a proposal by cloning total paths with substitution and commoning by value number.
    All values are references, never expanded strings. The returned program still needs checking.
    """
    fn = flow.fn
    parameters = [p["name"] for p in fn["params"]]
    names = set(parameters)
    known, ops = {}, {}
    def emit(kind, ty, refs, literal=None):
        if kind == "select" and refs[1] == refs[2]:
            return refs[1]
        key = (kind, ty, tuple(refs), literal)
        if key not in known:
            require(len(ops) < 256, "value-number budget")
            name = "temp"+str(len(ops))
            while name in names:
                name += "a"
            known[key] = name
            names.add(name)
            ops[name] = key
        return known[key]

    pending = 256
    def visit(label, actuals, seen):
        nonlocal pending
        pending -= 1
        require(label not in seen and pending >= 0, "proposal path budget")
        block = flow.blocks[label]
        env = dict(zip([p["name"] for p in block["params"]], actuals, strict=True))
        for inst in block["ops"]:
            ref, = inst["out"]
            env[ref["name"]] = emit(inst["op"], ref["type"], [env[a] for a in inst["args"]],
                                    inst["attrs"].get("value"))
        def next_block(e):
            return visit(e["target"], [env[a] for a in e["args"]], seen | {label})
        term = block["term"]
        if term["op"] == "ret":
            return env[term["values"][0]]
        if term["op"] == "jump":
            return next_block(term)
        return emit("select", "u32", [env[term["cond"]], next_block(term["then"]), next_block(term["else"])])

    result = visit(fn["entry"], parameters, set())
    live = {result}
    for name, (_,_,args,_) in reversed(ops.items()):
        if name in live:
            live.update(args)
    params = ",".join(name+":u32" for name in parameters)
    lines = [f'hia-asm.v2 {flow.doc["schema"]} {flow.doc["module"]}', f"exports({flow.symbol})",
             f"fn {flow.symbol}({params}) -> (u32) effects() entry(start)", "block start(*)"]
    for name, (kind,ty,args,value) in ops.items():
        if name in live:
            tail = f" {value}" if kind == "const" else "("+",".join(args)+")"
            lines.append(f"  {name}:{ty} = {kind}{tail}")
    lines.extend([f"  ret({result})", "end", ""])
    return "\n".join(lines)
