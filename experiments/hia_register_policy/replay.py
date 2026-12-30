# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""End-to-end choice tests using live HIA assembler calls."""
from pathlib import Path
from collections import Counter
from base64 import b64decode
from hashlib import sha256
import json

HERE=Path(__file__).resolve().parent


def require(ok,detail):
    if not ok:
        raise ValueError(detail)


def synth(n,op,idx):
    params=",".join(f"x{i}:u32" for i in range(n))
    return f"""hia-asm.v2 hepta.hia.program.v8 family{idx}
exports(compute{idx})
fn compute{idx}({params}) -> (u32) effects() entry(init)
block init(*)
  scalar:u32 = const {idx}
  first:u32 = int.add.wrap(x0,scalar)
  last:u32 = bit.xor(x{n-1},scalar)
  less:bool = compare.{op}(first,last)
  branch less small(first,last) large(first,last)
block small(m:u32,n:u32)
  h:u32 = bit.and(m,n)
  z:u32 = bit.or(h,m)
  ret(z)
block large(a:u32,b:u32)
  gap:u32 = int.sub.wrap(a,b)
  inv:u32 = bit.not(gap)
  ret(inv)
end
"""


def tests(env,request):
    original=json.loads((HERE/"job.json").read_text())
    fixtures=json.loads((env.experiments/"hia_flow_policy/fixtures.json").read_text())
    decisions={}
    checks=Counter()
    def run(name,source,n,expect=True,**kwargs):
        job=dict(source=source,objective="text_bytes",profile=[[1,*range(n)],[5,*([4294967295]*n)]])
        job.update(kwargs)
        result=request(job,env)
        require(result["changed"]==expect and not result["executed"] and not result["installed"],name)
        data=b64decode(result["object_base64"],validate=True)
        require(sha256(data).hexdigest()==result["active_sha256"],"response")
        require(result["baseline"]["core"]["different"]=="unsat","baseline proof")
        checks["unsat"]+=1
        statuses=Counter()
        for c in result["candidates"]:
            statuses[c["status"]]+=1
            for k in ("core","machine"):
                if k in c:
                    checks[c[k]["different"]]+=1
                    if c["status"]=="eligible":
                        require(c[k]["different"]=="unsat",c)
            if c["status"]=="different":
                require(c["restored"]==result["baseline"]["object_sha256"],"restore")
        before=result["baseline"]["cost"]["text_bytes"]
        after=next((c["cost"]["text_bytes"] for c in result["candidates"]
                    if c["name"]==result["selected"]),before)
        decisions[name]=dict(selected=result["selected"], before=before, after=after,
                             changed=result["changed"],active=result["active_sha256"],statuses=dict(statuses))
        return result

    s=original["source"]
    wrong=original["proposals"][0]
    first=run("pick",s,2,proposals=[wrong,wrong.replace("clt","xyz"),wrong.replace("01 2","01 3")],
              objective=original["objective"],profile=original["profile"])
    require([c["status"] for c in first["candidates"][:3]]==
            ["different","invalid_plan","wrong_interface"],"refusals")
    require(first["selected"]=="carry" and first["active_sha256"]==
            "9026ca9401e045c99ee3cf7766713af5aa41fd0e0f490840ebff1a93f27743dc","saturation")
    run("budget",s,2,False,max_text=10)
    run("rollback",s,2,False,rollback=True)
    for kind,n in [("mix",2),("nested",2)]:
        run(kind,fixtures[kind],n)
    for n in range(1,7):
        for k,op in enumerate(("gt","lt","eq","ne","ge","le")):
            i=6*(n-1)+k
            run("family"+str(i),synth(n,op,i),n)
    for i,condition in enumerate(("lt(sum,a)","ge(sum,b)","gt(b,sum)","le(a,sum)")):
        for k,out in enumerate(("a","b","sum")):
            variant=s.replace("lt(sum,a)",condition).replace("overflow() done(sum)",
                      f"overflow() done({out})").replace("flow_saturate",f"probing{i}_{k}")
            run(f"carry{i}_{k}",variant,2)
    invalid=[dict(profile=[]),dict(profile=[[True,1,2]]),dict(source_sha256="a"*64),
             dict(source=fixtures["loop"]),dict(source=fixtures["eighth"]),
             dict(rollback=1),dict(proposals=[wrong]*5),dict(max_text=0),dict(objective="speed")]
    for delta in invalid:
        try:
            request(dict(original,**delta),env)
        except ValueError:
            continue
        raise ValueError("accepted invalid request")
    return dict(checks=dict(checks), jobs=len(decisions), changed=sum(int(k["changed"])
                for k in decisions.values()), invalid=len(invalid), decisions=decisions)
