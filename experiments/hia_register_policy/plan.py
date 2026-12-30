# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""An agent tool for proposing and checking HIA register schedules in a single local request."""
import argparse
from base64 import b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import z3 as z

HERE=Path(__file__).resolve().parent
PIN="35184be981f40b2e82d543fea90045cfcaec00928233817bf3504af07cbf7040"
SEEDS={"5bc24e4c9d15015e0d18a2395b8eb04381cc5c096b205a9cee50da2e3166c8fe",
       "e4ff3f3972a052a4e970d83ae7d7e51a434264fa495b41531f80c828bcc5b1c9"}


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return sha256(data).hexdigest()


def compile_source(exe,source):
    p=subprocess.run([exe], input=source.encode(), capture_output=True,env={"PATH":"","LC_ALL":"C"},
                     timeout=15,check=False)
    require(not p.stderr and (p.returncode==0 and 1<=len(p.stdout)<=65536 or
                              p.returncode in (2,3) and not p.stdout),"assembler failure")
    return p.stdout


def prove(words,left,right):
    s=z.SolverFor("QF_BV")
    s.set(timeout=8000)
    s.add(left!=right)
    check=s.check()
    require(check in (z.sat,z.unsat),"inconclusive")
    result=dict(different=str(check),formula_sha256=sha(s.sexpr().encode()))
    if check==z.sat:
        model=s.model()
        def v(x):
            return model.eval(x,model_completion=True).as_long()
        result["example"]=dict(arguments=[v(w)&0xffffffff for w in words],
                               left=v(left),right=v(right))
    return result


def request(job,env):
    from flow_core import Flow
    from flow_machine import decode_flow
    from register_check import decode
    from schedules import propose,Full
    require(type(job) is dict and {"source","objective","profile"}<=set(job)
            and set(job)<={"source","objective","profile","proposals","rollback","source_sha256","max_text"},
            "job fields")
    raw=job["source"]
    require(type(raw) is str and len(raw.encode())<=16384,"source envelope")
    digest=sha(raw.encode())
    require(job.get("source_sha256",digest)==digest,"stale source")
    obj=job["objective"]
    limit=job.get("max_text",4096)
    rollback=job.get("rollback",False)
    require(obj in ("text_bytes","weighted_instructions") and type(limit) is int
            and 1<=limit<=65536 and type(rollback) is bool, "invalid policy")
    f=Flow(raw)
    require(f.arity<=6,"register backend requires 1-6 parameters")
    words=[z.BitVec("arg"+str(i),64) for i in range(f.arity)]
    goal=f.evaluate(words)
    profile=job["profile"]
    proposals=job.get("proposals",[])
    require(type(profile) is list and 1<=len(profile)<=64 and type(proposals) is list
            and len(proposals)<=4, "profile or proposal limits")
    weight=0
    for row in profile:
        require(type(row) is list and len(row)==1+f.arity and all(type(k) is int
                and 0<=k<=0xffffffff for k in row) and 1<=row[0]<=1000000,"profile row")
        weight+=row[0]
    require(all(type(t) is str and t.isascii() and len(t)<=4096 for t in proposals),"plan envelope")
    baseline=compile_source(env.hia,raw)
    require(baseline,"unavailable baseline")
    ref,cost,layout=decode_flow(baseline,f.symbol,words)
    check=prove(words,goal,ref)
    require(check["different"]=="unsat","baseline disagrees with Core")
    def count(row):
        pairs=[(w,z.BitVecVal(x,64)) for w,x in zip(words,row[1:],strict=True)]
        return row[0]*z.simplify(z.substitute(cost,*pairs)).as_long()
    layout["weighted_instructions"]=sum(count(row) for row in profile)
    best=(layout[obj],"baseline",baseline,None)
    rows=[]
    plans=[("external"+str(i),src) for i,src in enumerate(proposals)]
    try:
        plans.extend(propose(f))
    except (Full,ValueError):
        pass
    for name,text in plans:
        row=dict(name=name,plan=text,plan_sha256=sha(text.encode()))
        rows.append(row)
        if not text.startswith(f"HIAREG01 {f.arity} {f.symbol}\n"):
            row.update(status="wrong_interface")
            continue
        artifact=compile_source(env.reg,text)
        if not artifact:
            row.update(status="invalid_plan")
            continue
        actual,stats=decode(artifact,f.symbol,words)
        stats["weighted_instructions"]=stats["instructions"]*weight
        row.update(object_sha256=sha(artifact),cost=stats,core=prove(words,goal,actual),
                   machine=prove(words,ref,actual))
        if any(row[key]["different"]!="unsat" for key in ("core","machine")):
            require(compile_source(env.hia,raw)==baseline,"restore after rejection")
            row.update(status="different",restored=sha(baseline))
        elif stats["text_bytes"]>limit:
            row.update(status="too_large")
        elif stats[obj]>=layout[obj]:
            row.update(status="no_improvement")
        else:
            row.update(status="eligible")
            if stats[obj]<best[0]:
                best=(stats[obj],name,artifact,text)
    _,selected,chosen,text=best
    confirmed=compile_source(env.reg,text) if text else compile_source(env.hia,raw)
    require(confirmed==chosen,"selection changed")
    active=chosen
    if rollback:
        require(compile_source(env.hia,raw)==baseline,"rollback failed")
        active=baseline
    return dict(source_sha256=digest,core_sha256=f.verified.sha256,objective=obj,
                profile_sha256=sha(json.dumps(profile,separators=(",",":")).encode()),
                baseline=dict(object_sha256=sha(baseline),cost=layout,core=check),
                candidates=rows,selected=selected,selected_sha256=sha(chosen),rollback=rollback,
                active_sha256=sha(active),object_base64=b64encode(active).decode(),
                changed=baseline!=active,executed=False,installed=False)


def paths():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hepta-root",type=Path,required=True)
    p.add_argument("--hia",type=Path,required=True)
    p.add_argument("--reg",type=Path,required=True)
    p.add_argument("--checker",type=Path)
    p.add_argument("--experiments",type=Path,default=HERE.parent)
    p.add_argument("--replay",action="store_true")
    args=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
            and not any(k.startswith("HEPTA_HIA_") for k in os.environ),"use python -IB, clear selectors")
    require(z.get_version_string()=="4.15.4","expected z3-solver 4.15.4.0")
    args.hia=args.hia.resolve(strict=True)
    args.reg=args.reg.resolve(strict=True)
    require(sha(args.hia.read_bytes()) in SEEDS and sha(args.reg.read_bytes())==PIN,"assembler pin")
    root=args.hepta_root.resolve(strict=True)
    checker=args.checker or root/"experiments/hia_register_x64"
    exp=args.experiments.resolve(strict=True)
    sys.path[:0]=list(map(str,(HERE,checker,root,exp/"hia_flow_policy",exp/"hia_x64_policy")))
    return args


if __name__=="__main__":
    from_env=paths()
    if from_env.replay:
        from replay import tests
        result=tests(from_env,request)
    else:
        from hepta.hia_program_tools import decode_json
        raw=sys.stdin.buffer.read(131073)
        require(len(raw)<=131072,"request too large")
        result=request(decode_json(raw),from_env)
    print(json.dumps(result,sort_keys=True,indent=2,allow_nan=False))
