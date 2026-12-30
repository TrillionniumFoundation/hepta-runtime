# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Static production and proof checks on the nine scalar call files and one existing branch test."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

import z3 as z

HERE = Path(__file__).resolve().parent
PINS = {"planner.py":"96835705cee976351b150fa79f09396971e02026f2fe7c0112dc4ee063e7b49c",
        "rules.py":"e37b5a9458996e0db3b694a64125d45e20aaabdde9b85d25fc4e828c3e2d3d18",
        "links.py":"79f24f9d27efe21265b16ce8a819c5d5d485f198af0f336710d4f0081152b188"}


def require(value,reason):
    if not value:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def arm_static(raw,symbol):
    # Nullary constant only. Check all seven words, including SP moves and store/load.
    from baseline_read import inspect
    body = inspect(raw,symbol)
    require(len(body)==28,"A64 constant length")
    code = struct.unpack("<7I",body)
    require(code[0]==0xd10903ff and code[3:]==(0xb90043e9,0xb94043e0,0x910903ff,0xd65f03c0),"SP and return")
    a,b = code[1:3]
    require(a&0xffe0001f==0x52800009 and b&0xffe0001f==0x72a00009,"MOVZ and MOVK")
    return z.BitVecVal(((a>>5)&65535)|(((b>>5)&65535)<<16),64),dict(text_bytes=len(body))


def choose(versions,objects,rollback=False,cap=65536):
    best = "original"
    for name in ("flat","folded","reg"):
        if name in versions and versions[name]["text_bytes"]<=cap and \
                versions[name]["text_bytes"]<versions[best]["text_bytes"]:
            best = name
    active = "original" if rollback else best
    obj = objects[active]
    require(digest(obj)==versions[active]["object"],"selection")
    return active,obj


def truth(model):
    from hepta.hia_program_runtime import execute_program
    if not model.words:
        rows = [None]
    elif model.width==8:
        rows = list(range(256))
    else:
        rows = [0,1,2,3,0x80000000,0x7fffffff,0xfffffffe,0xffffffff]
        rows += [(i*0x5851f42d+12345)&0xffffffff for i in range(248)]
    if len(model.words)==2:
        for x in rows:
            for flag in (False,True):
                outcome = execute_program(model.core,model.symbol,[x,flag])
                goal = z.substitute(model.value,(model.words[0],z.BitVecVal(x,64)),
                                    (model.words[1],z.BitVecVal(int(flag),64)))
                require(outcome["status"]=="returned" and outcome["values"]==[z.simplify(goal).as_long()],"branch VM")
        return 2*len(rows)
    for x in rows:
        result = execute_program(model.core,model.symbol,[] if x is None else [x])
        goal = model.value if x is None else z.substitute(model.value,(model.words[0],z.BitVecVal(x,64)))
        require(result["status"]=="returned" and result["values"]==[z.simplify(goal).as_long()],"VM")
    return len(rows)


def item(raw,env,policy):
    import affine,ordinary,plan,baseline
    import arm_read,baseline_read,register_check
    from rules import equivalent,Different
    from hepta.hia_program import verify_program
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    from flow_core import Flow
    from invoke import confirm
    if raw is None:
        import branch
        raw,original,flat,folded,source,carrier,wrong,steps,proofs = branch.prepare(env.hepta_root)
        is_json,core,delta = False,original.core,None
    else:
        is_json = raw.lstrip().startswith(b"{")
        core = verify_program(json.loads(raw)) if is_json else assemble_program(raw)
        original = affine.Model(core)
        flat,steps,proofs = affine.expand(core)
        delta = affine.reduce(flat)
        source = affine.assembly(original,delta)
        folded = affine.check(original,source)
        try:
            affine.check(original,affine.assembly(original,delta^1))
        except Different as exc:
            wrong = exc.example
        else:
            raise ValueError("incorrect constant")
        carrier = affine.assembly(original,delta,True)
    words,goal = original.words,original.value
    x64,arm,objects = {},{},{}
    for name,program in (("original",original),("flat",flat),("folded",folded)):
        asm = render_assembly(program.core)
        require(assemble_program(asm).canonical_bytes==program.core.canonical_bytes,"round trip")
        obj = plan.compile_source(env.hia,asm)
        if name=="original":
            proc = subprocess.run([env.hia],input=(b"HBJ1" if is_json else b"")+raw,
                                  env={"PATH":"","LC_ALL":"C"},capture_output=True,timeout=15)
            require(not proc.returncode and not proc.stderr and proc.stdout==obj,"original bytes")
        if name=="folded":
            require(obj==plan.compile_source(env.hia,source),"v2 folded bytes")
        actual,stats = ordinary.decode(obj,program)
        if name=="original":
            initial = actual
        x64[name]=dict(**stats,object=digest(obj),proof=equivalent(words,goal,actual),
                       machine=equivalent(words,initial,actual))
        objects[name] = obj

    # The u32 transport is private. Both physical decoders must establish that
    # all bits above an original u8 argument are irrelevant and the result is zero extended.
    lowered = assemble_program(carrier)
    aobj = baseline.ordinary(lowered.canonical_bytes)
    profile = [[1,0],[1,0xffffffff]]
    if len(words)==2:
        profile = [[1,0,0],[1,0xffffffff,1]]
    if words:
        equivalent(words,goal,Flow(carrier).evaluate(words))
        value,cost = baseline_read.decode(aobj,original.symbol,words,profile)
    else:
        value,cost = arm_static(aobj,original.symbol)
    arm["folded"] = dict(text_bytes=cost["text_bytes"],object=digest(aobj),proof=equivalent(words,goal,value))
    objects["arm_folded"] = aobj
    if words:
        for target in (baseline.X64,baseline.ARM):
            job = dict(source=carrier,target=target,profile=profile,objective="text_bytes")
            result = policy.call("hia_register_plan",job)
            confirm(job,result,env)
            require(result["action"]=="Replace","register plan unavailable")
            obj = b64decode(result["object_base64"],validate=True)
            candidate, = [c for c in result["candidates"] if c["name"]==result["selected"]]
            if target==baseline.ARM:
                require(result["baseline"]["object_sha256"]==digest(aobj),"ARM baseline")
                actual,stats = arm_read.decode(obj,original.symbol,words)
                versions,key = arm,"arm_reg"
            else:
                actual,stats = register_check.decode(obj,original.symbol,words)
                versions,key = x64,"reg"
            versions["reg"] = dict(text_bytes=stats["text_bytes"],object=digest(obj),
                                   plan=candidate["plan"],proof=equivalent(words,goal,actual),
                                   machine=equivalent(words,initial,actual),
                                   receipt=candidate["native_check"]["receipt_sha256"])
            objects[key] = obj

    active,output = choose(x64,objects)
    for decision in (choose(x64,objects,rollback=True),choose(x64,objects,cap=1)):
        require(decision==("original",objects["original"]),"restore exact x86-64 object")
    return dict(source=digest(raw),core=core.sha256,symbol=original.symbol,width=original.width,
                arity=len(words),proofs=proofs,sites=[s["sites"] for s in steps],vm_rows=truth(original),
                value=delta,folded=source,transport=carrier,incorrect_proposal=wrong,x64=x64,arm=arm,
                selected=active,selected_sha256=digest(output)),objects


def main():
    inter,runtime,out = [Path(sys.argv.pop(1)).resolve() for _ in range(3)]
    for name,pin in PINS.items():
        require(digest((inter/name).read_bytes())==pin,"interprocedural dependency")
    sys.path[:0]=[str(HERE),str(inter)]
    import planner
    _,env = planner.start()
    data = (HERE/"inventory.json").read_bytes()
    require(digest(data)=="0ceb37d24ebb589d127bec319b76e287fed2c551a1b14a1abc204fb848e13810","inventory")
    inventory = json.loads(data)
    result = []
    identities = []
    out.mkdir(mode=0o700)
    client = planner.Policy(env)
    try:
        for label,root in (("Hepta",env.hepta_root),("hepta-runtime",runtime)):
            for name,pin in sorted(inventory[label]["candidates"].items()):
                raw = (root/name).read_bytes()
                require(digest(raw)==pin,"fixture pin")
                row,objects = item(raw,env,client)
                for tag,obj in objects.items():
                    file = f"case{len(result)}_{tag}.o"
                    identities.append(f"{digest(obj)}  {file}\n")
                    (out/file).write_bytes(obj)
                result.append(dict(repository=label,path=name,**row))
        import branch
        row,objects = item(None,env,client)
        for tag,obj in objects.items():
            file = f"case{len(result)}_{tag}.o"
            identities.append(f"{digest(obj)}  {file}\n")
            (out/file).write_bytes(obj)
        result.append(dict(repository="Hepta",path=branch.PATH+"#FLOW",**row))
    finally:
        count = client.close()
    require(len(result)==10 and len(identities)==56,"inventory")
    (out/"objects.sha256").write_text("".join(identities))
    print(json.dumps(dict(rpc=count,cases=result),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
