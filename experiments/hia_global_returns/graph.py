# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check an explicit multi-function to single-function proposal before target selection."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import z3 as z


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


class Graph:
    def __init__(self,raw):
        from hepta.hia_program import verify_program
        from hepta.hia_agent_assembly import assemble_program
        need(type(raw) is bytes and 0<len(raw)<=65536,"source bytes")
        self.program=verify_program(raw) if raw.lstrip().startswith(b"{") else assemble_program(raw)
        obj=self.program.as_dict()
        need(obj["schema"] in ("hepta.hia.program.v8","hepta.hia.program.v9"),"version")
        self.funcs={f["name"]:f for f in obj["functions"]}
        need(1<=len(self.funcs)<=32 and len(obj.get("exports",[]))==1,"one export")
        self.name=obj["exports"][0]
        self.entry=self.funcs[self.name]
        self.inputs=[p["type"] for p in self.entry["params"]]
        self.output,=self.entry["returns"]
        for f in self.funcs.values():
            need(not f["effects"] and len(f["params"])<=6 and len(f["blocks"])<=32 and
                 len(f["returns"])==1 and f["returns"][0] in ("bool","u8","u32"),"function")
            for b in f["blocks"]:
                need(all(p["type"] in ("bool","u8","u32") for p in b["params"]),"parameter")
                need(b["term"]["op"] in ("branch","jump","ret"),"terminator")
                for op in b["ops"]:
                    dst,=op["out"]
                    need(dst["type"] in ("bool","u8","u32") and op["op"] in OPS,"pure operation")
        self.steps=self.calls=0
        self.branches=0

    def tick(self):
        self.steps+=1
        need(self.steps<=2048,"symbolic work limit")

    def call(self,name,values,stack=()):
        need(name not in stack and len(stack)<16,"call cycle or depth")
        f=self.funcs[name]
        blocks={b["id"]:b for b in f["blocks"]}
        self.calls+=1
        def block(label,actual,seen):
            self.tick()
            need(label not in seen and len(seen)<32,"cyclic control flow")
            b=blocks[label]
            env={p["name"]:v for p,v in zip(b["params"],actual,strict=True)}
            for op in b["ops"]:
                self.tick()
                args=[env[s] for s in op["args"]]
                out,=op["out"]
                key=op["op"]
                attr=op["attrs"]
                if key=="call":
                    val=self.call(attr["function"],args,stack+(name,))
                elif key=="const":
                    val=constant(attr["value"],out["type"])
                else:
                    val=OPS[key](*args)
                need(kind(val)==out["type"],"expression sort")
                env[out["name"]]=val
            term=b["term"]
            def edge(e):
                return block(e["target"],[env[s] for s in e["args"]],seen+(label,))
            if term["op"]=="jump":
                return edge(term)
            if term["op"]=="branch":
                self.branches+=1
                return z.If(env[term["cond"]],edge(term["then"]),edge(term["else"]))
            value,=term["values"]
            return env[value]
        return block(f["entry"],values,())

    def result(self,words):
        args=[narrow(word,ty) for word,ty in zip(words,self.inputs,strict=True)]
        value=self.call(self.name,args)
        need(kind(value)==self.output,"result sort")
        return widen(value)


OPS={"const":None, "call":None, "int.add.wrap":lambda a,b:a+b,
     "int.sub.wrap":lambda a,b:a-b, "int.mul.wrap":lambda a,b:a*b,
     "bit.and":lambda a,b:a&b, "bit.or":lambda a,b:a|b, "bit.xor":lambda a,b:a^b,
     "bit.not":lambda a:~a, "bool.not":z.Not, "bool.or":z.Or, "bool.and":z.And,
     "compare.eq":lambda a,b:a==b, "compare.ne":lambda a,b:a!=b,
     "compare.lt":z.ULT, "compare.gt":z.UGT, "compare.le":z.ULE, "compare.ge":z.UGE,
     "select":z.If}


def kind(x):
    if z.is_bool(x):
        return "bool"
    need(z.is_bv(x) and x.size() in (8,32),"width")
    return "u"+str(x.size())


def constant(v,ty):
    if ty=="bool":
        need(type(v) is bool,"boolean")
        return z.BoolVal(v)
    n={"u8":8,"u32":32}[ty]
    need(type(v) is int and 0<=v<1<<n,"literal")
    return z.BitVecVal(v,n)


def narrow(word,ty):
    if ty=="u32":
        return word
    if ty=="u8":
        return z.Extract(7,0,word)
    need(ty=="bool","type")
    return z.Extract(0,0,word)==1


def widen(v):
    if z.is_bool(v):
        return z.If(v,z.BitVecVal(1,32),z.BitVecVal(0,32))
    return v if v.size()==32 else z.ZeroExt(32-v.size(),v)


def query(diff,args):
    s=z.SolverFor("QF_BV")
    s.set(timeout=4000)
    s.add(diff)
    status=s.check()
    need(status!=z.unknown,"inconclusive")
    if status==z.unsat:
        return None
    m=s.model()
    return [m.eval(x,model_completion=True).as_long() for x in args]


def equivalent(source,proposal):
    src=Graph(source)
    leaf=Graph(proposal)
    n=len(src.inputs)
    adapter=src.inputs!=["u32"]*n or src.output!="u32"
    name="lift_"+src.name if adapter else src.name
    need(leaf.name==name and leaf.inputs==["u32"]*n and leaf.output=="u32"
         and len(leaf.funcs)==1,"explicit public interface")
    args=[z.BitVec("x"+str(i),32) for i in range(n)]
    expected=src.result(args)
    got=leaf.result(args)
    mismatch=query(expected!=got,args)
    info=dict(source_sha256=digest(source),proposal_sha256=digest(proposal),
              checked_core_sha256=digest(src.program.canonical_bytes),input_types=src.inputs,
              output_type=src.output,export=src.name,symbol=name,adapter=adapter,
              calls=src.calls-1,branches=src.branches,steps=src.steps,
              solver=z.get_version_string())
    if mismatch is not None:
        def evaluate(x):
            binds=[(v,z.BitVecVal(i,32)) for v,i in zip(args,mismatch,strict=True)]
            return z.simplify(z.substitute(x,*binds) if binds else x).as_long()
        info.update(action="Reject",arguments=mismatch,expected=evaluate(expected),observed=evaluate(got))
        return info,None
    info.update(action="ProvedReturn")
    return info,(args,expected)


def verify_text(text,target,args,expected):
    import arm_model
    import x86_model
    if target.startswith("x86_64-"):
        paths=x86_model.machine(text,args,target=="x86_64-pc-windows-msvc")
    else:
        paths=arm_model.model(text,args)
    rows=list(paths)
    need(1<=len(rows)<=128,"machine result count")
    uncovered=z.Not(z.Or(*(c for c,_ in rows)))
    different=z.Or(*(z.And(c,v!=expected) for c,v in rows))
    need(query(z.Or(uncovered,different),args) is None,"machine vs graph")
    return len(rows)


def select_for(client,source,leaf,target,plans,minimum):
    from choose import select
    info,valid=equivalent(source,leaf)
    if valid is None:
        return info,None
    need(type(minimum) is int and 1<=minimum<=1<<20 and type(plans) is list,"budget")
    args,expected=valid
    baseline,ordinary,text=client.fetch(dict(target=target,mode="flow",source=leaf.decode()))
    info["flow_paths"]=verify_text(text,target,args,expected)
    info.update(target=target,flow_sha256=digest(ordinary),flow_text=len(text),speed_measured=False)
    if not plans:
        info.update(decision="CheckedFlow",selected_sha256=digest(ordinary),selected_text=len(text))
        return info,ordinary
    need(args,"no register plan for zero-argument function")
    record,data=select(client,dict(target=target,source=leaf.decode(),minimum_saving=minimum,plans=plans))
    need(record["baseline_sha256"]==info["flow_sha256"],"baseline changed")
    if record["index"] is None:
        need(ordinary==data,"flow changed")
    else:
        note=record["attempts"][record["index"]]
        need(note["proof"]=="live_u32_return" and digest(data)==note["candidate_sha256"],
             "unbound register result")
    info.update(decision=record["action"],selected_sha256=digest(data),selected_text=record["selected_bytes"],
                selection=record)
    return info,data


def setup(h,six,home):
    sys.path[:0]=[str(home),str(six),str(h)]
    from client import Client
    return Client(home,home)


def main():
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument("hepta",type=Path)
    p.add_argument("six",type=Path)
    p.add_argument("home",type=Path)
    p.add_argument("--object",action="store_true")
    a=p.parse_args()
    raw=sys.stdin.buffer.read(1048577)
    need(0<len(raw)<=1048576,"request limit")
    def unique(pairs):
        d=dict(pairs)
        need(len(d)==len(pairs),"duplicate field")
        return d
    r=json.loads(raw,object_pairs_hook=unique)
    need(type(r) is dict and set(r)=={"original","flow","target","plans","minimum_saving"},"keys")
    need(all(type(r[k]) is str for k in ("original","flow","target")),"strings")
    with setup(*(v.resolve(strict=True) for v in (a.hepta,a.six,a.home))) as client:
        report,obj=select_for(client,r["original"].encode(),r["flow"].encode(),r["target"],
                              r["plans"],r["minimum_saving"])
    if a.object:
        if obj is None:
            raise SystemExit(2)
        sys.stdout.buffer.write(obj)
    else:
        print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
