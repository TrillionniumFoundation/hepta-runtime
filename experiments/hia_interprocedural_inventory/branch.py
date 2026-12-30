# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Supplementary tracked test literal. It is not counted among the .hepta files."""
import ast
from hashlib import sha256
from pathlib import Path

import z3 as z

from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program import verify_program
from hepta.hia_call_expansion import propose_leaf_call_expansion,verify_leaf_call_expansion
from plan import require
from rules import equivalent,Different

PATH = "tests/test_hia_machine_source_map.py"
PIN = "f776a8b275852299362cbdd4dc99e120f228fbd86ff1cc7cc135d8a1108d8652"
CONTEXT = """hia-asm.v2 hepta.hia.program.v9 branches
exports(choose)
fn choose(x:u32,flag:bool) -> (u32) effects() entry(entry)
block entry(*)
  one:u32 = const 1
  inc:u32 = int.add.wrap(x,one)
  twice:u32 = int.add.wrap(inc,inc)
  out:u32 = select(flag,inc,twice)
  ret(out)
end
"""
CARRIER = CONTEXT.replace("flag:bool","word:u32").replace("  out:u32", """  bit:u32 = bit.and(word,one)
  flag:bool = compare.eq(bit,one)
  out:u32""")


class Branch:
    width = 32
    def __init__(self,core):
        self.core = core
        doc = core.as_dict()
        self.functions = doc["functions"]
        self.table = {f["name"]:f for f in self.functions}
        self.symbol, = doc["exports"]
        self.words = list(z.BitVecs("arg0 arg1",64))
        require(self.symbol=="choose" and [p["type"] for p in self.table["choose"]["params"]]==["u32","bool"],
                "branch interface")
        require(all(f["returns"]==["u32"] and not f["effects"] for f in self.functions),"branch result")
        self.value,self.calls = self.evaluate(self.symbol,self.words)

    def evaluate(self,symbol,words):
        calls = 0
        def run(name,actual,seen):
            nonlocal calls
            calls += 1
            require(name not in seen and calls<=4,"branch calls")
            fn = self.table[name]
            blocks = {b["id"]:b for b in fn["blocks"]}
            def walk(label,args,path):
                require(label not in path and len(path)<=3,"branch depth")
                block = blocks[label]
                values = {p["name"]:a for p,a in zip(block["params"],args,strict=True)}
                for op in block["ops"]:
                    refs = [values[a] for a in op["args"]]
                    if op["op"]=="const":
                        result = z.BitVecVal(op["attrs"]["value"],32)
                    elif op["op"]=="call":
                        result = run(op["attrs"]["function"],refs,seen|{name})
                    elif op["op"]=="int.add.wrap":
                        result = refs[0]+refs[1]
                    else:
                        require(op["op"]=="select","branch operation")
                        result = z.If(*refs)
                    values[op["out"][0]["name"]] = result
                term = block["term"]
                if term["op"]=="ret":
                    return values[term["values"][0]]
                require(term["op"]=="branch","branch term")
                def edge(side):
                    return walk(side["target"],[values[k] for k in side["args"]],path|{label})
                return z.If(values[term["cond"]],edge(term["then"]),edge(term["else"]))
            return walk(fn["entry"],actual,set())
        args = [z.Extract(31,0,words[0])]
        if len(words)>1:
            args.append((words[1]&1)!=0)
        return z.ZeroExt(32,run(symbol,args,set())),calls-1


def prepare(root):
    nodes = ast.parse((Path(root)/PATH).read_bytes()).body
    node, = [x for x in nodes if isinstance(x,ast.Assign) and isinstance(x.targets[0],ast.Name)
             and x.targets[0].id=="FLOW"]
    raw = ast.literal_eval(node.value).encode()
    require(sha256(raw).hexdigest()==PIN,"branch source pin")
    original = Branch(assemble_program(raw))
    step = propose_leaf_call_expansion(original.core,callees=["helper"])
    check = verify_leaf_call_expansion(original.core,step)
    require(check["status"]=="verified","branch witness")
    data = step["candidate_core"]
    data["functions"] = [fn for fn in data["functions"] if fn["name"]==original.symbol]
    flat = Branch(verify_program(data))
    folded = Branch(assemble_program(CONTEXT))
    for candidate in (flat,folded):
        equivalent(original.words,original.value,candidate.value)
    try:
        bad = Branch(assemble_program(CONTEXT.replace("flag,inc,twice","flag,twice,inc")))
        equivalent(original.words,original.value,bad.value)
    except Different as exc:
        counterexample = exc.example
    else:
        raise ValueError("swapped arms accepted")
    return raw,original,flat,folded,CONTEXT,CARRIER,counterexample,[step],[check["verification_sha256"]]
