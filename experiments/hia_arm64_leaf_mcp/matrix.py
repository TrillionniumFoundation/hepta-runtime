# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise selection, counterexamples, explicit refusal and readback over MCP stdio."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"hia_arm64_standalone"))
import scenarios

# Deliberate schedules for the existing 16 HIA contexts. No automatic transformation.
ARITH = [
    ["add w0 w0 w1","add.lsl w0 w0 w0 1","add.i w0 w0 10"],
    ["lit w0 22"],
    ["add w0 w0 w1","lit w2 255","lit w3 64","madd w0 w0 w2 w3"],
    ["add w0 w0 w1","add.i w0 w0 2"],
    ["add w0 w0 w1","add.lsl w0 w0 w0 4","add.i w0 w0 64"],
    ["add w0 w0 w1","neg w0 w0"],
    ["add w0 w0 w1","lit w2 7","lit w3 14","madd w0 w0 w2 w3"],
    ["add w0 w0 w1","add.lsl w0 w0 w0 3","add.i w0 w0 200"],
    ["add w0 w0 w1","lit w2 19","lit w3 12","madd w0 w0 w2 w3"],
    ["add w0 w0 w1","lsl w0 w0 2"],
]


def schedule(name,i):
    if i<10:
        ops = ARITH[i]
    else:
        k = int(name.split("_")[-1])
        op = "sub.i w0 w0 1" if k==4294967295 else f"add.i w0 w0 {k}"
        ops = ["tst.1 w1",op,"add w2 w0 w0","sel.eq w0 w2 w0"]
    return "\n".join([f"HIAREG02 2 {name}",*ops,"ret",""])


def matrix(kit,index,save=None):
    sys.path.insert(0,str(kit))
    import client
    from client import digest,check
    with client.Client() as c:
        target = c.description["arm64_platforms"]["targets"][index]
        example = c.description["proposals"]["example"]
        control = dict(c.description["leaf"]["example"],target=target)
        detail = {}
        count = 0

        def read(tool,args):
            record = c.call(client.NAMES[tool],args)
            obj,text = c.read(record,"artifact"),c.read(record,"text")
            off = record["areas"]["text"]["offset"]
            check(record["target"]==target and not record["artifact_execution"] and
                  not record["decision"]["speed_measured"] and obj[off:off+len(text)]==text,"readback")
            return record,obj,text

        for i,(name,source,other,_) in enumerate(scenarios.cases(example)):
            plan = schedule(name,i)
            test = dict(control,source=source,plan=plan)
            before,old,body = read("build",dict(source=source,target=target))
            alt,high,_ = read("build",dict(source=other,target=target))
            info,new,short = read("leaf",test)
            d = info["decision"]
            check(d["action"]=="SelectCandidate" and d["proof"]=="pure_u32_return" and
                  d["savings"]["text_bytes"]==len(body)-len(short) and
                  d["savings"]["artifact_bytes"]==len(old)-len(new) and d["savings"]["stack_bytes"]>0
                  and d["baseline_sha256"]==digest(old) and d["candidate_sha256"]==digest(new)
                  and info["source_sha256"]==digest(plan.encode()),(name,d))
            count += 1
            actions = {"text":d["reason"]}
            for key,change,reason in [
                 ("object",dict(objective="artifact_bytes"),"proved_saving"),
                 ("stack",dict(objective="stack_bytes"),"proved_saving"),
                 ("high",dict(source=other),"proved_saving"),
                 ("base",dict(objective="baseline"),"explicit_baseline"),
                 ("size",dict(minimum_saving=len(body)-len(short)+1),"below_threshold"),
                 ("wrong",dict(plan=plan.replace("ret\n","add.i w0 w0 1\nret\n")),"counterexample")]:
                record,selected,text = read("leaf",{**test,**change})
                count += 1
                q = record["decision"]
                yes = reason=="proved_saving"
                check(q["action"]==("SelectCandidate" if yes else "KeepBaseline") and q["reason"]==reason
                      and selected==(new if yes else old) and text==(short if yes else body),(name,key,q))
                proof = q["verification"]
                if key=="wrong":
                    check(proof["status"]=="different" and proof["expected"]!=proof["observed"],"counter")
                else:
                    check(proof["status"]=="proved","proof")
                actions[key] = reason
            detail[name] = dict(actions=actions,plan=plan,before=digest(old),after=digest(high),leaf=digest(new),
                                bytes=d["bytes"],instruction_bytes=len(short),proof=d["verification"])
            if save:
                with (save/f"{i}.o").open("xb") as f:
                    f.write(new)
        for plan in ["HIAREG02 2 pair\nmov w0 w9\nret\n",control["plan"].replace("pair","other"),
                     control["plan"].replace(" 2 "," 3 "),"HIAREG02 2 pair\nsel.eq w1 w0 w1\nret\n"]:
            item,obj,_ = read("leaf",dict(control,plan=plan))
            check(item["decision"]["action"]=="KeepBaseline" and digest(obj)==detail["pair"]["before"],"controls")
        for change in [dict(target="cli"),dict(minimum_saving=True),dict(objective="time"),dict(other=1)]:
            c.call(client.NAMES["leaf"],{**control,**change},reject=True)
        check(len(detail)==16 and count==112,"matrix")
        return dict(target=target,verified_calls=count,pages=c.pages,cases=detail,controls=8,execution=False)


if __name__=="__main__":
    record = matrix(Path(sys.argv[1]).resolve(strict=True),int(sys.argv[2]),
                    Path(sys.argv[3]).resolve(strict=True) if len(sys.argv)>3 else None)
    print(json.dumps(record,sort_keys=True,indent=2))
